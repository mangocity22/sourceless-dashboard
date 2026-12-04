from flask import Flask, Response, render_template, request, jsonify, redirect, url_for, session, abort, g
from datetime import datetime, timezone, timedelta
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash
import csv
import hashlib
import hmac
import io
import os
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import uuid

# --- ENVIRONMENT & SECRETS CONFIGURATION ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from db import DashboardStore
from redis_cache import FleetRedisCache
from remote_playbooks import PLAYBOOKS, validate_playbook_request
from totp_auth import (
    build_otpauth_uri,
    generate_recovery_codes,
    generate_totp_secret,
    hash_recovery_codes,
    render_qr_svg,
    verify_and_consume_recovery_code,
    verify_totp,
)

ENV_FILE = "/etc/sourceless-dashboard.env"


def load_env(filepath):
    """Parses key-value pairs from environment file."""
    env_vars = {}
    if os.path.exists(filepath):
        with open(filepath, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, val = line.split("=", 1)
                    env_vars[key.strip()] = val.strip().strip('"').strip("'")
    return env_vars


env_data = load_env(ENV_FILE)


def get_cfg(key, default=None):
    return env_data.get(key) or os.environ.get(key) or default


def get_bucharest_tz():
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo("Europe/Bucharest")
    except ImportError:
        return timezone(timedelta(hours=2))


def get_local_time():
    return datetime.now(get_bucharest_tz()).strftime("%Y-%m-%d %H:%M:%S")


app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static"),
)

ADMIN_USER = get_cfg("DASHBOARD_ADMIN_USER", "admin")
ADMIN_PASS_RAW = get_cfg("DASHBOARD_ADMIN_PASS", "Sourceless2026!")
LOGIN_GATE_ROUTE = get_cfg("LOGIN_GATE_ROUTE", "/auth-console-gate")
CLIENT_SECRET = get_cfg("DASHBOARD_CLIENT_SECRET", "SourcelessClientAuth2026SecretKey!")
IDLE_TIMEOUT_SECONDS = max(300, int(get_cfg("DASHBOARD_IDLE_TIMEOUT_SECONDS", "1800")))
REGISTER_RATE_LIMIT_MAX = max(1, int(get_cfg("REGISTER_RATE_LIMIT_MAX", "10")))
REGISTER_RATE_LIMIT_WINDOW = max(60, int(get_cfg("REGISTER_RATE_LIMIT_WINDOW", "3600")))
ALLOW_NEW_ENROLLMENTS = get_cfg("DASHBOARD_ALLOW_NEW_ENROLLMENTS", "1") != "0"

if ADMIN_PASS_RAW == "Sourceless2026!":
    if get_cfg("DASHBOARD_STRICT_ENV", "") == "1":
        raise RuntimeError("DASHBOARD_ADMIN_PASS must be set in /etc/sourceless-dashboard.env when DASHBOARD_STRICT_ENV=1")
    sys.stderr.write("[SECURITY WARNING] DASHBOARD_ADMIN_PASS is using default fallback value.\n")

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Strict"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=12)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
TOTP_PENDING_TTL_SECONDS = 600

# Directory & File Paths
DATA_DIR = "/opt/sourceless-dashboard" if os.path.isdir("/opt/sourceless-dashboard") else BASE_DIR
CA_DIR = os.path.join(DATA_DIR, "certs")


def compute_asset_version():
    """Return a short content hash of static assets for Cloudflare/browser cache busting."""
    h = hashlib.sha256()
    static_dir = os.path.join(BASE_DIR, "static")
    for rel in ("console.css", "console.js", "mesh.js", "auth-totp.js"):
        fpath = os.path.join(static_dir, rel)
        if os.path.isfile(fpath):
            with open(fpath, "rb") as fh:
                h.update(fh.read())
    return h.hexdigest()[:10]


ASSET_VERSION = compute_asset_version()


@app.context_processor
def inject_global_template_vars():
    return {"asset_version": ASSET_VERSION}


CA_KEY = os.path.join(CA_DIR, "ca.key")
CA_CRT = os.path.join(CA_DIR, "ca.crt")
DB_FILE = os.path.join(DATA_DIR, "db_clienti.json")
AUDIT_FILE = os.path.join(DATA_DIR, "audit_log.json")
YARA_FILE = os.path.join(DATA_DIR, "yara_alerts.json")
USERS_FILE = os.path.join(DATA_DIR, "users.json")

ONLINE_THRESHOLD_SECONDS = 90
SUPPORT_WAITING_TIMEOUT_SECONDS = 180
MAX_AUDIT_ENTRIES = 100000
MAX_YARA_ENTRIES = 2000
ENROLL_BLOCKED_AUDIT_COOLDOWN_SECONDS = 300
_enroll_blocked_lock = threading.Lock()
_enroll_blocked_last_logged = {}

FLEET_CACHE_TTL_SECONDS = 2.0
DATABASE_URL = get_cfg("DATABASE_URL", "")
REDIS_URL = get_cfg("REDIS_URL", "")


def should_log_enroll_blocked(hwid, client_ip):
    """Rate-limit repeated enroll_blocked audit entries per device/IP without altering 409 rejection."""
    now = time.time()
    key = (hwid, client_ip)
    with _enroll_blocked_lock:
        last_ts = _enroll_blocked_last_logged.get(key)
        if last_ts is not None and (now - last_ts) < ENROLL_BLOCKED_AUDIT_COOLDOWN_SECONDS:
            return False
        if len(_enroll_blocked_last_logged) > 512:
            cutoff = now - ENROLL_BLOCKED_AUDIT_COOLDOWN_SECONDS
            stale_keys = [k for k, ts in _enroll_blocked_last_logged.items() if ts < cutoff]
            for stale_key in stale_keys:
                _enroll_blocked_last_logged.pop(stale_key, None)
        _enroll_blocked_last_logged[key] = now
        return True

ALLOWED_REMOTE_CMDS = {
    "check_update",
    "set_channel_stable",
    "set_channel_testing",
    "reboot_device",
}
REASON_REQUIRED_CMDS = {"reboot_device", "set_channel_stable", "set_channel_testing"}

os.makedirs(CA_DIR, exist_ok=True)
HWID_REGEX = re.compile(r"^[a-zA-Z0-9\-]{16,64}$")
USERNAME_REGEX = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
UPTIME_RE = re.compile(r"^(?:(\d+)d\s+)?(\d+)h\s+(\d+)m$")

store = DashboardStore(DATA_DIR, database_url=DATABASE_URL)
store.migrate_from_sqlite(os.path.join(DATA_DIR, "sourceless.db"))
store.migrate_legacy_json(
    {"clients": DB_FILE, "audit": AUDIT_FILE, "yara": YARA_FILE, "users": USERS_FILE},
    get_local_time(),
)
fleet_cache = FleetRedisCache(
    redis_url=REDIS_URL,
    heartbeat_ttl=300,
    pgsync_ttl=300,
    fleet_cache_ttl=FLEET_CACHE_TTL_SECONDS,
)
app.secret_key = get_cfg("DASHBOARD_SECRET_KEY") or store.get_or_create_secret(
    "session_secret", lambda: secrets.token_hex(32)
)

SOURCELESS_LOGO_SVG = """
<svg viewBox="0 0 256 256" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
  <defs>
    <linearGradient id="slGrad" x1="18.72" y1="127.7" x2="237.97" y2="127.7" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="#a7ff52"/>
      <stop offset="1" stop-color="#6051ed"/>
    </linearGradient>
  </defs>
  <path fill="url(#slGrad)" d="M128.35,250.66c-4.04,0-8.08-1.04-11.68-3.12l-86.27-49.81c-7.2-4.16-11.68-11.91-11.68-20.23v-99.61c0-8.32,4.48-16.07,11.68-20.23L116.67,7.86c7.2-4.16,16.15-4.16,23.36,0l86.27,49.81c7.2,4.16,11.68,11.91,11.68,20.23v99.61c0,8.32-4.47,16.07-11.68,20.23l-86.27,49.81c-3.6,2.08-7.64,3.12-11.68,3.12ZM128.35,7.85c-3.5,0-7,.9-10.12,2.7L31.96,60.36c-6.24,3.61-10.12,10.32-10.12,17.53v99.61c0,7.21,3.88,13.93,10.12,17.53l86.27,49.81c6.24,3.6,14,3.61,20.24,0l86.27-49.81c6.24-3.61,10.12-10.32,10.12-17.53v-99.61c0-7.21-3.88-13.93-10.12-17.53L138.47,10.55c-3.12-1.8-6.62-2.7-10.12-2.7ZM130.89,135.33c-1.58.17-2.72,1.6-2.55,3.18.17,1.58,1.6,2.72,3.18,2.55,1.58-.17,2.72-1.6,2.55-3.18s-1.6-2.72-3.18-2.55ZM148.27,147.75c-1.58.17-2.72,1.6-2.55,3.18s1.6,2.72,3.18,2.55c1.58-.17,2.72-1.6,2.55-3.18-.17-1.58-1.6-2.72-3.18-2.55ZM136.11,165.51l-20.02,4.25c-.26.05-.53.09-.79.09-1.78,0-3.39-1.24-3.77-3.07-.43-2.09.89-4.13,2.98-4.57l23.58-4.99c1.83-.38,3.07-2,3.07-3.79,0-.26-.04-.53-.09-.79-.45-2.1-2.5-3.43-4.58-2.98l-23.58,4.99c-2.09.43-4.13-.89-4.58-2.98h0c-.43-2.1.89-4.15,2.98-4.58l9.5-2.02c1.04-.21,1.9-.83,2.43-1.66.6-.91.81-2.07.46-3.22-.58-1.96-2.69-3.04-4.69-2.62l-44.9,9.51,17.51-64.39-29.62-32.92-23.62,86.86,14.03,15.04,15.83,16.99,14.91,15.98,54.57-11.56c1.83-.37,3.07-1.99,3.07-3.77,0-.26-.02-.53-.09-.81-.43-2.09-2.48-3.41-4.58-2.98ZM125.75,120.69c1.58-.17,2.72-1.6,2.55-3.18s-1.6-2.72-3.18-2.55c-1.58.17-2.72,1.6-2.55,3.18.17,1.58,1.6,2.72,3.18,2.55ZM108.31,108.27c1.58-.17,2.72-1.6,2.55-3.18-.17-1.58-1.6-2.72-3.18-2.55-1.58.17-2.72,1.6-2.55,3.18.17,1.58,1.6,2.72,3.18,2.55ZM120.58,89.88l20.02-4.25c.26-.05.53-.09.79-.09,1.78,0,3.39,1.24,3.77,3.07.43,2.09-.89,4.13-2.98,4.57l-23.58,4.99c-1.83.38-3.07,2-3.07,3.79,0,.26.04.53.09.79.45,2.1,2.5,3.43,4.58,2.98l23.58-4.99c2.09-.43,4.13.89,4.58,2.98h0c.43,2.1-.89,4.15-2.98,4.58l-9.5,2.02c-1.04.21-1.9.83-2.43,1.66-.6.91-.81,2.07-.46,3.22.58,1.96,2.69,3.04,4.69,2.62l44.9-9.51-17.51,64.39,29.62,32.92,23.62-86.86-14.03-15.04-15.83-16.99-14.91-15.98-54.57,11.56c-1.83.37-3.07,1.99-3.07,3.77,0,.26.02.53.09.81.43,2.09,2.48,3.41,4.58,2.98Z"/>
</svg>
"""


def is_valid_hwid(hwid):
    return bool(hwid and isinstance(hwid, str) and HWID_REGEX.match(hwid))


def is_live_iso_hostname(hostname):
    hn = (hostname or "").strip().lower()
    return hn.startswith("localhost-live") or hn in ("live-iso", "sourceless-live")


def get_client_ip():
    cf_ip = request.headers.get("CF-Connecting-IP")
    if cf_ip:
        return cf_ip.strip()
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "0.0.0.0"


# --- RATE LIMITING ---
MAX_ATTEMPTS = 5
LOCKOUT_TIME_SECONDS = 900


def is_ip_blocked(ip):
    return store.is_ip_blocked(ip, MAX_ATTEMPTS)


def record_failed_attempt(ip):
    store.record_failed_attempt(ip, MAX_ATTEMPTS, LOCKOUT_TIME_SECONDS)


def reset_failed_attempts(ip):
    store.reset_failed_attempts(ip)


def compute_device_unlock_key(hwid, unlock_secret, for_dt=None):
    """Computes a 1-hour UTC rolling HMAC-SHA256 unlock key scoped strictly to one device."""
    dt = (for_dt or datetime.now(timezone.utc)).astimezone(timezone.utc)
    bucket = dt.strftime("%Y-%m-%d-%H")
    digest = (
        hmac.new(
            str(unlock_secret).encode("utf-8"),
            f"{hwid}:{bucket}".encode("utf-8"),
            hashlib.sha256,
        )
        .hexdigest()[:10]
        .upper()
    )
    return f"{digest[:5]}-{digest[5:]}", dt.strftime("%Y-%m-%d %H:00 UTC")


def seed_primary_admin():
    """Ensures the primary administrator from env always exists and matches env credentials."""
    with store.write_tx():
        existing = store.get_user(ADMIN_USER)
        session_ver = int(existing.get("session_version", 1) or 1) if existing else 1
        if existing and check_password_hash(existing.get("password_hash", ""), ADMIN_PASS_RAW):
            pwd_hash = existing["password_hash"]
        else:
            pwd_hash = generate_password_hash(ADMIN_PASS_RAW)
            if existing:
                session_ver += 1
        store.upsert_user(
            {
                "username": ADMIN_USER,
                "full_name": existing.get("full_name", "Lead Administrator") if existing else "Lead Administrator",
                "role": "admin",
                "password_hash": pwd_hash,
                "active": True,
                "protected": True,
                "created_at": existing.get("created_at", get_local_time()) if existing else get_local_time(),
                "created_by": "system",
                "last_login": existing.get("last_login", "") if existing else "",
                "totp_secret": existing.get("totp_secret", "") if existing else "",
                "totp_enabled": existing.get("totp_enabled", False) if existing else False,
                "recovery_codes": existing.get("recovery_codes", "[]") if existing else "[]",
                "session_version": session_ver,
            }
        )


seed_primary_admin()


def current_actor():
    if session.get("logged_in"):
        u = getattr(g, "current_user", None)
        if u:
            return (
                u.get("username", ADMIN_USER),
                u.get("full_name") or u.get("username", ADMIN_USER),
                u.get("role", "support"),
            )
        return (
            session.get("username", ADMIN_USER),
            session.get("display_name", session.get("username", ADMIN_USER)),
            session.get("role", "support"),
        )
    return "SYSTEM", "Telemetry Agent", "system"


def append_audit(
    event_type,
    hwid,
    hostname,
    ip,
    detail,
    severity="info",
    category="system",
    reason="",
    actor=None,
    actor_name=None,
    actor_role=None,
):
    if actor is None:
        actor, actor_name, actor_role = current_actor()
    client_rec = (
        store.get_client(hwid)
        if hwid and hwid not in ("CONSOLE", "TEAM", "SYSTEM")
        else None
    )
    client_label = (client_rec or {}).get("client_name") or hostname or hwid or "System"
    entry = {
        "id": uuid.uuid4().hex[:10],
        "time": get_local_time(),
        "ts": round(time.time(), 2),
        "actor": actor,
        "actor_name": actor_name or actor,
        "actor_role": actor_role or "system",
        "category": category,
        "type": event_type,
        "severity": severity,
        "hwid": hwid or "SYSTEM",
        "hostname": hostname or "Console",
        "client_label": client_label,
        "ip": ip or "127.0.0.1",
        "detail": detail,
        "reason": (reason or "").strip(),
    }
    store.insert_audit(entry, trim=True, max_entries=MAX_AUDIT_ENTRIES)


def append_yara_alert(hwid, filename, rule, path, quarantine_path):
    client = store.get_client(hwid) or {}
    entry = {
        "id": uuid.uuid4().hex[:10],
        "time": get_local_time(),
        "ts": round(time.time(), 2),
        "hwid": hwid,
        "hostname": client.get("hostname", "Unknown"),
        "client_label": client.get("client_name") or client.get("hostname") or hwid,
        "filename": filename,
        "rule": rule,
        "path": path,
        "quarantine_path": quarantine_path,
    }
    store.insert_yara_alert(entry, max_entries=MAX_YARA_ENTRIES)


def compute_last_seen_ts(info):
    ts = info.get("last_seen_ts")
    if isinstance(ts, (int, float)) and ts > 0:
        return float(ts)
    last_seen_str = info.get("last_seen", "")
    if last_seen_str:
        try:
            dt = datetime.strptime(last_seen_str, "%Y-%m-%d %H:%M:%S")
            return dt.replace(tzinfo=get_bucharest_tz()).timestamp()
        except Exception:
            pass
    return 0.0


def clamp_pct(val):
    try:
        return max(0, min(100, int(float(val))))
    except Exception:
        return None


def parse_uptime_minutes(uptime_str):
    if not uptime_str:
        return None
    m = UPTIME_RE.match(str(uptime_str).strip())
    if not m:
        return None
    days = int(m.group(1) or 0)
    hours = int(m.group(2) or 0)
    mins = int(m.group(3) or 0)
    return (days * 1440) + (hours * 60) + mins


def auto_close_support_session(client_dict, hwid, reason_text, persist=True):
    """Reset active or pending remote support state and record an audit entry."""
    now_ts = time.time()
    client_dict["support_state"] = "idle"
    client_dict["rustdesk_id"] = "N/A"
    client_dict["rustdesk_pw"] = "N/A"
    client_dict["support_updated_ts"] = now_ts
    if client_dict.get("pending_cmd") == "start_support":
        client_dict["pending_cmd"] = ""
    if persist:
        store.update_client_fields(
            hwid,
            support_state="idle",
            rustdesk_id="N/A",
            rustdesk_pw="N/A",
            support_updated_ts=now_ts,
            pending_cmd=client_dict.get("pending_cmd", ""),
        )
    append_audit(
        "support_auto_closed",
        hwid,
        client_dict.get("hostname", hwid),
        client_dict.get("ip", ""),
        reason_text,
        "info",
        category="support",
        actor="SYSTEM",
        actor_name="Fleet Watchdog",
        actor_role="system",
        reason=reason_text,
    )


def require_reason(data, min_len=6):
    reason = str((data or {}).get("reason", "")).strip()
    if len(reason) < min_len or len(reason) > 400:
        return None, (
            jsonify({"error": f"Justification reason is required (between {min_len} and 400 characters)."}),
            400,
        )
    return reason, None


def filter_audit_entries(args):
    return store.query_audit(
        q=args.get("q") or "",
        actor=args.get("actor") or "",
        category=args.get("category") or "",
        severity=args.get("severity") or "",
        hwid=args.get("hwid") or "",
        days_raw=args.get("days") or "",
        limit=args.get("limit") or "250",
    )


def csv_safe_cell(val):
    s = "" if val is None else str(val)
    if s and s[0] in ("=", "+", "-", "@"):
        return "'" + s
    return s


# Generate Root CA certificate and key safely without shell=True
if not os.path.exists(CA_KEY) or not os.path.exists(CA_CRT):
    subprocess.run(["openssl", "genrsa", "-out", CA_KEY, "4096"], check=False)
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-new",
            "-nodes",
            "-key",
            CA_KEY,
            "-sha256",
            "-days",
            "3650",
            "-out",
            CA_CRT,
            "-subj",
            "/CN=Sourceless-Root-CA/O=Sourceless-OS",
        ],
        check=False,
    )


# --- AUTH, RBAC, CSRF & SECURITY HEADERS ---
def get_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


def _auth_reject(api_msg, status=401):
    if request.path.startswith("/api/") or request.is_json or request.method == "POST":
        return jsonify({"error": api_msg}), status
    return redirect(LOGIN_GATE_ROUTE)


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get("logged_in"):
            return _auth_reject("Session expired")

        now_ts = time.time()
        last_ts = float(session.get("last_activity_ts") or 0.0)
        if last_ts <= 0.0 or (now_ts - last_ts) > IDLE_TIMEOUT_SECONDS:
            session.clear()
            return _auth_reject("Session expired due to inactivity")

        uname = session.get("username")
        u = store.get_user(uname)
        if not u or not u.get("active", True):
            session.clear()
            return _auth_reject("Operator account disabled")

        if int(session.get("session_version") or 0) != int(u.get("session_version") or 1):
            session.clear()
            return _auth_reject("Session revoked")

        if not u.get("totp_enabled") or not u.get("totp_secret"):
            session.pop("logged_in", None)
            session["pending_2fa_user"] = u["username"]
            session["pending_2fa_name"] = u.get("full_name") or u["username"]
            session["pending_2fa_role"] = u.get("role", "support")
            session["pending_2fa_ts"] = now_ts
            session["pending_totp_secret"] = generate_totp_secret()
            session["csrf_token"] = secrets.token_hex(32)
            if request.path.startswith("/api/") or request.is_json or request.method == "POST":
                return jsonify({"error": "2FA enrollment required"}), 401
            return redirect(url_for("totp_setup"))

        if request.headers.get("X-Background-Poll") != "1" and (now_ts - last_ts) >= 30.0:
            session["last_activity_ts"] = now_ts

        g.current_user = u
        session["role"] = u.get("role", "support")
        session["display_name"] = u.get("full_name") or u["username"]
        return f(*args, **kwargs)

    return decorated_function


def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        u = getattr(g, "current_user", None)
        if not u or u.get("role") != "admin":
            return jsonify({"error": "Administrator privileges required for this action"}), 403
        return f(*args, **kwargs)

    return decorated_function


def csrf_protected(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        expected = session.get("csrf_token", "")
        provided = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        if not expected or not provided or not secrets.compare_digest(expected, provided):
            return jsonify({"error": "Invalid or missing CSRF token"}), 403
        return f(*args, **kwargs)

    return decorated_function


@app.before_request
def dynamic_cookie_security():
    is_https = request.is_secure or request.headers.get("X-Forwarded-Proto", "").lower() == "https"
    app.config["SESSION_COOKIE_SECURE"] = is_https


@app.after_request
def apply_security_headers(response):
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    is_https = request.is_secure or request.headers.get("X-Forwarded-Proto", "").lower() == "https"
    if is_https:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.path.startswith("/static/"):
        if request.args.get("v") == ASSET_VERSION:
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        else:
            response.headers["Cache-Control"] = "no-cache, must-revalidate"
    else:
        response.headers["Cache-Control"] = "no-store, max-age=0"
    if request.method in ("POST", "PUT", "DELETE", "PATCH") and request.path != "/api/report":
        fleet_cache.invalidate_fleet_snapshot()
    return response


# --- AUTH & VIEW ROUTES ---
@app.route("/login")
def legacy_login():
    abort(404)


def _pending_2fa_user():
    uname = session.get("pending_2fa_user")
    ts = float(session.get("pending_2fa_ts") or 0.0)
    if not uname or (time.time() - ts) > TOTP_PENDING_TTL_SECONDS:
        for k in ("pending_2fa_user", "pending_2fa_name", "pending_2fa_role", "pending_2fa_ts", "pending_totp_secret"):
            session.pop(k, None)
        return None
    return uname


def _complete_2fa_login(user_rec, client_ip, method_label="totp"):
    username = user_rec["username"]
    display_name = user_rec.get("full_name") or username
    role = user_rec.get("role", "support")
    with store.write_tx():
        store.update_user_fields(username, last_login=get_local_time())
    for k in ("pending_2fa_user", "pending_2fa_name", "pending_2fa_role", "pending_2fa_ts", "pending_totp_secret"):
        session.pop(k, None)
    fleet_cache.reset_rate_limit(f"login_user:{username.lower()}")
    session["logged_in"] = True
    session.permanent = True
    session["username"] = username
    session["display_name"] = display_name
    session["role"] = role
    session["session_version"] = int(user_rec.get("session_version") or 1)
    session["last_activity_ts"] = time.time()
    session["csrf_token"] = secrets.token_hex(32)
    append_audit(
        "operator_login",
        "CONSOLE",
        "Console",
        client_ip,
        f"Operator '{username}' ({role}) authenticated via {method_label}",
        "ok",
        category="auth",
        actor=username,
        actor_name=display_name,
        actor_role=role,
    )


@app.route(LOGIN_GATE_ROUTE, methods=["GET", "POST"])
def login():
    client_ip = get_client_ip()
    csrf_token = get_csrf_token()

    if is_ip_blocked(client_ip):
        return render_template(
            "login.html",
            error="Too many failed attempts. Temporarily locked out.",
            csrf_token=csrf_token,
            logo_svg=SOURCELESS_LOGO_SVG,
        ), 429

    error = None
    if request.method == "POST":
        form_csrf = request.form.get("csrf_token", "")
        if not form_csrf or not secrets.compare_digest(csrf_token, form_csrf):
            error = "Security token mismatch. Please refresh and try again."
        else:
            user_input = (request.form.get("username") or "").strip()
            pass_input = request.form.get("password") or ""
            user_rl_key = f"login_user:{user_input.lower()}" if user_input else ""
            if user_rl_key and fleet_cache.is_rate_limited(user_rl_key, MAX_ATTEMPTS):
                return render_template(
                    "login.html",
                    error="Too many failed attempts for this operator. Temporarily locked out.",
                    csrf_token=csrf_token,
                    logo_svg=SOURCELESS_LOGO_SVG,
                ), 429

            user_rec = store.get_user(user_input)
            valid_user = bool(
                user_rec
                and user_rec.get("active", True)
                and check_password_hash(user_rec.get("password_hash", ""), pass_input)
            )

            if valid_user:
                reset_failed_attempts(client_ip)
                if user_rl_key:
                    fleet_cache.reset_rate_limit(user_rl_key)
                session.clear()
                session["pending_2fa_user"] = user_rec["username"]
                session["pending_2fa_name"] = user_rec.get("full_name") or user_rec["username"]
                session["pending_2fa_role"] = user_rec.get("role", "support")
                session["pending_2fa_ts"] = time.time()
                session["csrf_token"] = secrets.token_hex(32)
                if user_rec.get("totp_enabled") and user_rec.get("totp_secret"):
                    return redirect(url_for("totp_verify"))
                session["pending_totp_secret"] = generate_totp_secret()
                return redirect(url_for("totp_setup"))

            record_failed_attempt(client_ip)
            if user_rl_key:
                fleet_cache.check_and_incr_rate_limit(user_rl_key, MAX_ATTEMPTS, LOCKOUT_TIME_SECONDS)
            append_audit(
                "login_failed",
                "CONSOLE",
                "Console",
                client_ip,
                f"Failed login attempt for username '{user_input or 'unknown'}'",
                "warn",
                category="auth",
                actor=user_input or "ANONYMOUS",
                actor_name=user_input or "Unknown",
                actor_role="anonymous",
            )
            error = "Invalid username, passphrase, or disabled account."

    return render_template("login.html", error=error, csrf_token=csrf_token, logo_svg=SOURCELESS_LOGO_SVG)


@app.route("/auth/2fa/setup", methods=["GET", "POST"])
def totp_setup():
    pending_user = _pending_2fa_user()
    if not pending_user:
        return redirect(LOGIN_GATE_ROUTE)

    client_ip = get_client_ip()
    user_rl_key = f"login_user:{pending_user.lower()}"
    if is_ip_blocked(client_ip) or fleet_cache.is_rate_limited(user_rl_key, MAX_ATTEMPTS):
        return render_template(
            "totp_setup.html",
            username=pending_user,
            qr_svg="",
            manual_secret="",
            recovery_codes=None,
            error="Too many failed verification attempts. Temporarily locked out.",
            csrf_token=get_csrf_token(),
            logo_svg=SOURCELESS_LOGO_SVG,
        ), 429

    user_rec = store.get_user(pending_user)
    if not user_rec or not user_rec.get("active", True):
        session.clear()
        return redirect(LOGIN_GATE_ROUTE)
    if user_rec.get("totp_enabled") and user_rec.get("totp_secret"):
        return redirect(url_for("totp_verify"))

    secret = session.get("pending_totp_secret") or generate_totp_secret()
    session["pending_totp_secret"] = secret
    csrf_token = get_csrf_token()
    otpauth_uri = build_otpauth_uri(secret, pending_user)
    qr_svg = render_qr_svg(otpauth_uri)
    manual_secret = " ".join(secret[i : i + 4] for i in range(0, len(secret), 4))
    error = None

    if request.method == "POST":
        form_csrf = request.form.get("csrf_token", "")
        code = (request.form.get("code") or "").strip()
        if not form_csrf or not secrets.compare_digest(csrf_token, form_csrf):
            error = "Security token mismatch. Please refresh and try again."
        elif not verify_totp(secret, code):
            record_failed_attempt(client_ip)
            fleet_cache.check_and_incr_rate_limit(user_rl_key, MAX_ATTEMPTS, LOCKOUT_TIME_SECONDS)
            error = "Invalid 6-digit authenticator code. Verify your device clock is synchronized."
        else:
            reset_failed_attempts(client_ip)
            raw_codes = generate_recovery_codes(8)
            hashed_json = hash_recovery_codes(raw_codes)
            with store.write_tx():
                store.update_user_fields(
                    pending_user,
                    totp_secret=secret,
                    totp_enabled=True,
                    recovery_codes=hashed_json,
                )
                append_audit(
                    "operator_2fa_enabled",
                    "CONSOLE",
                    "Console",
                    client_ip,
                    f"Operator '{pending_user}' enrolled mandatory TOTP 2FA",
                    "ok",
                    category="auth",
                    actor=pending_user,
                    actor_name=user_rec.get("full_name") or pending_user,
                    actor_role=user_rec.get("role", "support"),
                )
            _complete_2fa_login(user_rec, client_ip, method_label="2FA setup")
            return render_template(
                "totp_setup.html",
                username=pending_user,
                recovery_codes=raw_codes,
                csrf_token=session["csrf_token"],
                logo_svg=SOURCELESS_LOGO_SVG,
            )

    return render_template(
        "totp_setup.html",
        username=pending_user,
        qr_svg=qr_svg,
        manual_secret=manual_secret,
        recovery_codes=None,
        error=error,
        csrf_token=csrf_token,
        logo_svg=SOURCELESS_LOGO_SVG,
    )


@app.route("/auth/2fa/verify", methods=["GET", "POST"])
def totp_verify():
    pending_user = _pending_2fa_user()
    if not pending_user:
        return redirect(LOGIN_GATE_ROUTE)

    client_ip = get_client_ip()
    csrf_token = get_csrf_token()
    user_rl_key = f"login_user:{pending_user.lower()}"
    if is_ip_blocked(client_ip) or fleet_cache.is_rate_limited(user_rl_key, MAX_ATTEMPTS):
        return render_template(
            "totp_verify.html",
            username=pending_user,
            error="Too many failed attempts. Temporarily locked out.",
            csrf_token=csrf_token,
            logo_svg=SOURCELESS_LOGO_SVG,
        ), 429

    user_rec = store.get_user(pending_user)
    if not user_rec or not user_rec.get("active", True):
        session.clear()
        return redirect(LOGIN_GATE_ROUTE)
    if not user_rec.get("totp_enabled") or not user_rec.get("totp_secret"):
        session["pending_totp_secret"] = generate_totp_secret()
        return redirect(url_for("totp_setup"))

    error = None
    if request.method == "POST":
        form_csrf = request.form.get("csrf_token", "")
        code = (request.form.get("code") or "").strip()
        if not form_csrf or not secrets.compare_digest(csrf_token, form_csrf):
            error = "Security token mismatch. Please refresh and try again."
        elif verify_totp(user_rec["totp_secret"], code):
            reset_failed_attempts(client_ip)
            _complete_2fa_login(user_rec, client_ip, method_label="TOTP 2FA")
            return redirect(url_for("dashboard"))
        else:
            matched_rc, updated_json = verify_and_consume_recovery_code(
                user_rec.get("recovery_codes", "[]"), code
            )
            if matched_rc:
                reset_failed_attempts(client_ip)
                with store.write_tx():
                    store.update_user_fields(pending_user, recovery_codes=updated_json)
                    append_audit(
                        "operator_recovery_code_used",
                        "CONSOLE",
                        "Console",
                        client_ip,
                        f"Operator '{pending_user}' authenticated using a single-use recovery code",
                        "warn",
                        category="auth",
                        actor=pending_user,
                        actor_name=user_rec.get("full_name") or pending_user,
                        actor_role=user_rec.get("role", "support"),
                    )
                _complete_2fa_login(user_rec, client_ip, method_label="2FA recovery code")
                return redirect(url_for("dashboard"))

            record_failed_attempt(client_ip)
            fleet_cache.check_and_incr_rate_limit(user_rl_key, MAX_ATTEMPTS, LOCKOUT_TIME_SECONDS)
            append_audit(
                "login_2fa_failed",
                "CONSOLE",
                "Console",
                client_ip,
                f"Failed 2FA verification for operator '{pending_user}'",
                "warn",
                category="auth",
                actor=pending_user,
                actor_name=user_rec.get("full_name") or pending_user,
                actor_role=user_rec.get("role", "support"),
            )
            error = "Invalid verification or recovery code."

    return render_template(
        "totp_verify.html",
        username=pending_user,
        error=error,
        csrf_token=csrf_token,
        logo_svg=SOURCELESS_LOGO_SVG,
    )


@app.route("/logout", methods=["POST"])
def logout():
    if session.get("logged_in") or session.get("pending_2fa_user"):
        expected = session.get("csrf_token", "")
        provided = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
        if not expected or not provided or not secrets.compare_digest(expected, provided):
            return jsonify({"error": "Invalid or missing CSRF token"}), 403
    if session.get("logged_in"):
        uname = session.get("username", ADMIN_USER)
        u = store.get_user(uname) or {}
        append_audit(
            "operator_logout",
            "CONSOLE",
            "Console",
            get_client_ip(),
            f"Operator '{uname}' signed out",
            "info",
            category="auth",
            actor=uname,
            actor_name=u.get("full_name") or session.get("display_name", uname),
            actor_role=u.get("role") or session.get("role", "support"),
        )
    session.clear()
    return redirect(LOGIN_GATE_ROUTE)


@app.route("/")
@login_required
def dashboard():
    u = g.current_user
    return render_template(
        "dashboard.html",
        csrf_token=get_csrf_token(),
        logo_svg=SOURCELESS_LOGO_SVG,
        current_user={
            "username": u["username"],
            "display_name": u.get("full_name") or u["username"],
            "role": u.get("role", "support"),
        },
    )


# --- HEALTH & CONSOLE DATA APIs ---
def _is_health_privileged():
    is_loopback = (
        request.remote_addr in ("127.0.0.1", "::1")
        and not request.headers.get("CF-Connecting-IP")
        and not request.headers.get("X-Forwarded-For")
    )
    if is_loopback:
        return True
    if not session.get("logged_in"):
        return False
    last_ts = float(session.get("last_activity_ts") or 0.0)
    if last_ts <= 0.0 or (time.time() - last_ts) > IDLE_TIMEOUT_SECONDS:
        return False
    u = store.get_user(session.get("username"))
    return bool(
        u
        and u.get("active", True)
        and u.get("totp_enabled")
        and u.get("role") == "admin"
        and int(session.get("session_version") or 0) == int(u.get("session_version") or 1)
    )


@app.route("/api/health")
def api_health():
    if not _is_health_privileged():
        return jsonify({"status": "ok"}), 200
    return jsonify(
        {
            "status": "ok",
            "db_mode": store.get_journal_mode(),
            "redis": fleet_cache.status_label(),
            "clients": store.count_clients(),
        }
    ), 200


@app.route("/api/data")
@login_required
def api_data():
    now_ts = time.time()
    u = g.current_user
    current_user_payload = {
        "username": u["username"],
        "display_name": u.get("full_name") or u["username"],
        "role": u.get("role", "support"),
    }

    cached = fleet_cache.get_fleet_snapshot()
    if cached is not None:
        resp = dict(cached)
        resp["current_user"] = current_user_payload
        return jsonify(resp)

    clients = store.list_clients()
    live_hbs = fleet_cache.get_heartbeats_bulk(list(clients.keys()))
    for hwid, hb in live_hbs.items():
        info = clients.get(hwid)
        if not info:
            continue
        db_seen_ts = float(info.get("last_seen_ts") or 0.0)
        if hb.get("last_seen_ts", 0.0) >= db_seen_ts:
            if hb.get("last_seen"):
                info["last_seen"] = hb["last_seen"]
            info["last_seen_ts"] = hb["last_seen_ts"]
            if hb.get("ram_percent") is not None:
                info["ram_percent"] = hb["ram_percent"]
            if hb.get("disk_percent") is not None:
                info["disk_percent"] = hb["disk_percent"]
            if hb.get("uptime"):
                info["uptime"] = hb["uptime"]
            if hb.get("ip"):
                info["ip"] = hb["ip"]

    expired_sessions = []
    for hwid, info in clients.items():
        seen_ts = compute_last_seen_ts(info)
        support_ts = float(info.get("support_updated_ts") or 0.0)
        s_state = info.get("support_state", "idle")
        effective_ts = max(seen_ts, support_ts)

        if s_state == "approved" and effective_ts > 0 and (now_ts - effective_ts) > ONLINE_THRESHOLD_SECONDS:
            expired_sessions.append(
                (hwid, info, "Remote support session auto-closed (device went offline / shut down)")
            )
        elif s_state == "waiting" and support_ts > 0 and (now_ts - support_ts) > SUPPORT_WAITING_TIMEOUT_SECONDS:
            expired_sessions.append(
                (hwid, info, "Pending remote support request expired (no response or device offline)")
            )

    if expired_sessions:
        with store.write_tx():
            for hwid, info, reason_text in expired_sessions:
                auto_close_support_session(info, hwid, reason_text, persist=True)

    public_clients = {}
    online_count = 0
    secure_count = 0
    pending_updates = 0

    for hwid, info in clients.items():
        seen_ts = compute_last_seen_ts(info)
        is_online = seen_ts > 0 and (now_ts - seen_ts) <= ONLINE_THRESHOLD_SECONDS
        if is_online:
            online_count += 1
        if not info.get("revoked") and info.get("status") == "Integru":
            secure_count += 1
        if info.get("update_status") == "pending_restart":
            pending_updates += 1

        is_live_iso = is_live_iso_hostname(info.get("hostname", ""))
        unlock_ver = int(info.get("unlock_secret_version") or 0)
        unlock_synced_ver = int(info.get("unlock_secret_synced_version") or 0)
        sanitized = {k: v for k, v in info.items() if k not in ("token", "unlock_secret")}
        sanitized["last_seen_ts"] = seen_ts
        sanitized["online"] = is_online
        sanitized["is_live_iso"] = is_live_iso
        sanitized["unlock_secret_version"] = unlock_ver
        sanitized["unlock_key_synced"] = bool(info.get("unlock_secret") and unlock_ver > 0 and unlock_synced_ver == unlock_ver)
        public_clients[hwid] = sanitized

    total = len(public_clients)
    orgs = sorted(
        {
            (c.get("organization") or "").strip()
            for c in public_clients.values()
            if (c.get("organization") or "").strip()
        }
    )
    offline_live_iso = sum(
        1 for c in public_clients.values() if c["is_live_iso"] and not c["online"]
    )
    stats = {
        "total": total,
        "online": online_count,
        "secure": secure_count,
        "compromised": total - secure_count,
        "pending_updates": pending_updates,
        "yara_alerts": store.count_yara_alerts(),
        "offline_live_iso": offline_live_iso,
    }
    recent_yara = store.list_yara_alerts(60)

    snapshot = {
        "clienti": public_clients,
        "stats": stats,
        "organizations": orgs,
        "yara_alerts": recent_yara,
    }
    fleet_cache.set_fleet_snapshot(snapshot)

    response_payload = dict(snapshot)
    response_payload["current_user"] = current_user_payload
    return jsonify(response_payload)


@app.route("/api/audit")
@login_required
def api_audit():
    entries, actors = filter_audit_entries(request.args)
    return jsonify({"entries": entries, "actors": actors, "total_matching": len(entries)})


@app.route("/api/audit/export.csv")
@login_required
def export_audit_csv():
    args = dict(request.args)
    args["limit"] = "5000"
    entries, _ = filter_audit_entries(args)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Timestamp",
            "Operator",
            "Display Name",
            "Role",
            "Category",
            "Action",
            "Severity",
            "Target HWID",
            "Target Device",
            "IP Address",
            "Details",
            "Operator Justification",
        ]
    )
    for ev in entries:
        writer.writerow(
            [
                csv_safe_cell(ev.get("time", "")),
                csv_safe_cell(ev.get("actor", "")),
                csv_safe_cell(ev.get("actor_name", "")),
                csv_safe_cell(ev.get("actor_role", "")),
                csv_safe_cell(ev.get("category", "")),
                csv_safe_cell(ev.get("type", "")),
                csv_safe_cell(ev.get("severity", "")),
                csv_safe_cell(ev.get("hwid", "")),
                csv_safe_cell(ev.get("client_label", "")),
                csv_safe_cell(ev.get("ip", "")),
                csv_safe_cell(ev.get("detail", "")),
                csv_safe_cell(ev.get("reason", "")),
            ]
        )

    actor, actor_name, actor_role = current_actor()
    append_audit(
        "audit_exported",
        "CONSOLE",
        "Console",
        get_client_ip(),
        f"Exported {len(entries)} audit log rows to CSV",
        "info",
        category="auth",
        actor=actor,
        actor_name=actor_name,
        actor_role=actor_role,
    )

    return Response(
        buf.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=sourceless-audit-log.csv"},
    )


# --- TEAM MANAGEMENT ROUTES (ADMIN ONLY) ---
@app.route("/api/team")
@login_required
@admin_required
def api_team():
    members = []
    for u in store.list_users():
        members.append(
            {
                "username": u.get("username"),
                "full_name": u.get("full_name", ""),
                "role": u.get("role", "support"),
                "active": bool(u.get("active", True)),
                "protected": bool(u.get("protected", False)),
                "totp_enabled": bool(u.get("totp_enabled", False)),
                "created_at": u.get("created_at", ""),
                "created_by": u.get("created_by", ""),
                "last_login": u.get("last_login", ""),
            }
        )
    members.sort(key=lambda m: (0 if m["protected"] else 1, m["username"]))
    return jsonify({"members": members})


@app.route("/api/team/add", methods=["POST"])
@login_required
@admin_required
@csrf_protected
def api_team_add():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    full_name = str(data.get("full_name", "")).strip()[:64]
    role = str(data.get("role", "support")).strip().lower()
    password = str(data.get("password", ""))
    reason, err = require_reason(data)
    if err:
        return err

    if not USERNAME_REGEX.match(username):
        return jsonify({"error": "Username must be 3-32 characters (letters, digits, _, ., -)."}), 400
    if role not in ("admin", "support"):
        return jsonify({"error": "Role must be 'admin' or 'support'."}), 400
    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters long."}), 400

    with store.write_tx():
        if store.get_user(username):
            return jsonify({"error": "Username already exists."}), 409
        actor, _, _ = current_actor()
        store.upsert_user(
            {
                "username": username,
                "full_name": full_name or username,
                "role": role,
                "password_hash": generate_password_hash(password),
                "active": True,
                "protected": False,
                "created_at": get_local_time(),
                "created_by": actor,
                "last_login": "",
            }
        )
        append_audit(
            "operator_created",
            "TEAM",
            username,
            get_client_ip(),
            f"Created {role} operator account '{username}' ({full_name or username})",
            "ok",
            category="team",
            reason=reason,
        )
    return jsonify({"status": "ok"})


@app.route("/api/team/toggle/<target_user>", methods=["POST"])
@login_required
@admin_required
@csrf_protected
def api_team_toggle(target_user):
    data = request.get_json(silent=True) or {}
    reason, err = require_reason(data)
    if err:
        return err

    with store.write_tx():
        rec = store.get_user(target_user)
        if not rec:
            return jsonify({"error": "Operator not found."}), 404
        if rec.get("protected") or target_user == ADMIN_USER:
            return jsonify({"error": "Primary administrator account cannot be disabled."}), 400
        new_active = not bool(rec.get("active", True))
        fields_to_update = {"active": new_active}
        if not new_active:
            fields_to_update["session_version"] = int(rec.get("session_version") or 1) + 1
        store.update_user_fields(target_user, **fields_to_update)
        append_audit(
            "operator_enabled" if new_active else "operator_disabled",
            "TEAM",
            target_user,
            get_client_ip(),
            f"{'Enabled' if new_active else 'Disabled'} operator account '{target_user}'",
            "warn" if not new_active else "ok",
            category="team",
            reason=reason,
        )
    return jsonify({"status": "ok", "active": new_active})


@app.route("/api/team/reset_password/<target_user>", methods=["POST"])
@login_required
@admin_required
@csrf_protected
def api_team_reset_password(target_user):
    data = request.get_json(silent=True) or {}
    new_password = str(data.get("password", ""))
    reason, err = require_reason(data)
    if err:
        return err
    if len(new_password) < 8:
        return jsonify({"error": "Password must be at least 8 characters long."}), 400

    with store.write_tx():
        rec = store.get_user(target_user)
        if not rec:
            return jsonify({"error": "Operator not found."}), 404
        if rec.get("protected") or target_user == ADMIN_USER:
            return jsonify({"error": "Primary administrator password is managed via environment config."}), 400
        store.update_user_fields(
            target_user,
            password_hash=generate_password_hash(new_password),
            session_version=int(rec.get("session_version") or 1) + 1,
        )
        append_audit(
            "operator_password_reset",
            "TEAM",
            target_user,
            get_client_ip(),
            f"Reset passphrase for operator '{target_user}'",
            "warn",
            category="team",
            reason=reason,
        )
    return jsonify({"status": "ok"})


@app.route("/api/team/reset_2fa/<target_user>", methods=["POST"])
@login_required
@admin_required
@csrf_protected
def api_team_reset_2fa(target_user):
    data = request.get_json(silent=True) or {}
    reason, err = require_reason(data)
    if err:
        return err

    with store.write_tx():
        rec = store.get_user(target_user)
        if not rec:
            return jsonify({"error": "Operator not found."}), 404
        if rec.get("protected") or target_user == ADMIN_USER:
            return jsonify({"error": "Primary administrator 2FA reset must be run via CLI on CT 104."}), 400
        store.update_user_fields(
            target_user,
            totp_secret="",
            totp_enabled=False,
            recovery_codes="[]",
            session_version=int(rec.get("session_version") or 1) + 1,
        )
        append_audit(
            "operator_2fa_reset",
            "TEAM",
            target_user,
            get_client_ip(),
            f"Reset TOTP 2FA binding for operator '{target_user}'",
            "warn",
            category="team",
            reason=reason,
        )
    return jsonify({"status": "ok"})


@app.route("/api/team/delete/<target_user>", methods=["POST"])
@login_required
@admin_required
@csrf_protected
def api_team_delete(target_user):
    data = request.get_json(silent=True) or {}
    reason, err = require_reason(data)
    if err:
        return err

    with store.write_tx():
        rec = store.get_user(target_user)
        if not rec:
            return jsonify({"error": "Operator not found."}), 404
        if rec.get("protected") or target_user == ADMIN_USER or target_user == session.get("username"):
            return jsonify({"error": "Primary or active session administrator cannot be deleted."}), 400
        store.delete_user(target_user)
        append_audit(
            "operator_deleted",
            "TEAM",
            target_user,
            get_client_ip(),
            f"Deleted operator account '{target_user}'",
            "critical",
            category="team",
            reason=reason,
        )
    return jsonify({"status": "ok"})


# --- DEVICE ACTION ROUTES (WITH MANDATORY JUSTIFICATION) ---
@app.route("/reinstate/<hwid>", methods=["POST"])
@login_required
@csrf_protected
def reinstate_client(hwid):
    if not is_valid_hwid(hwid):
        return jsonify({"error": "Invalid HWID"}), 400
    data = request.get_json(silent=True) or {}
    reason, err = require_reason(data)
    if err:
        return err

    with store.write_tx():
        client = store.get_client(hwid)
        if not client:
            return jsonify({"error": "Client not found"}), 404
        store.update_client_fields(hwid, pending_reinstate=True, status="Integru")
        append_audit(
            "tamper_reinstated",
            hwid,
            client.get("hostname", hwid),
            get_client_ip(),
            "Operator cleared tamper seal and reinstated device integrity",
            "warn",
            category="security",
            reason=reason,
        )
    return jsonify({"status": "ok"})


@app.route("/delete_client/<hwid>", methods=["POST"])
@login_required
@admin_required
@csrf_protected
def delete_client(hwid):
    if not is_valid_hwid(hwid):
        return jsonify({"error": "Invalid HWID"}), 400
    data = request.get_json(silent=True) or {}
    reason, err = require_reason(data)
    if err:
        return err

    with store.write_tx():
        removed = store.delete_client(hwid)
        if removed:
            fleet_cache.delete_heartbeat(hwid)
            append_audit(
                "device_deleted",
                hwid,
                removed.get("hostname", hwid),
                get_client_ip(),
                "Deleted device record from fleet database",
                "critical",
                category="access",
                reason=reason,
            )
            return jsonify({"status": "ok"})
    return jsonify({"error": "Client not found"}), 404


@app.route("/request_support/<hwid>", methods=["POST"])
@login_required
@csrf_protected
def request_support(hwid):
    if not is_valid_hwid(hwid):
        return jsonify({"error": "Invalid HWID"}), 400
    data = request.get_json(silent=True) or {}
    reason, err = require_reason(data)
    if err:
        return err

    with store.write_tx():
        client = store.get_client(hwid)
        if not client:
            return jsonify({"error": "Client not found"}), 404
        store.update_client_fields(
            hwid,
            pending_cmd="start_support",
            support_state="waiting",
            support_updated_ts=time.time(),
        )
        append_audit(
            "support_requested",
            hwid,
            client.get("hostname", hwid),
            get_client_ip(),
            "Dispatched interactive RustDesk support authorization prompt",
            "info",
            category="support",
            reason=reason,
        )
    return jsonify({"status": "ok"})


@app.route("/stop_support/<hwid>", methods=["POST"])
@login_required
@csrf_protected
def stop_support(hwid):
    if not is_valid_hwid(hwid):
        return jsonify({"error": "Invalid HWID"}), 400
    data = request.get_json(silent=True) or {}
    reason = str(data.get("reason", "")).strip()[:400]
    with store.write_tx():
        client = store.get_client(hwid)
        if client:
            store.update_client_fields(
                hwid,
                pending_cmd="stop_support",
                support_state="idle",
                rustdesk_id="N/A",
                rustdesk_pw="N/A",
                support_updated_ts=time.time(),
            )
            append_audit(
                "support_stopped",
                hwid,
                client.get("hostname", hwid),
                get_client_ip(),
                "Terminated or reset remote support session",
                "info",
                category="support",
                reason=reason or "Session closed or rejected reset",
            )
    return jsonify({"status": "ok"})


@app.route("/update_meta/<hwid>", methods=["POST"])
@login_required
@csrf_protected
def update_meta(hwid):
    if not is_valid_hwid(hwid):
        return jsonify({"error": "Invalid HWID"}), 400
    data = request.get_json(silent=True) or {}
    client_name = str(data.get("client_name", ""))[:80].strip()
    organization = str(data.get("organization", ""))[:80].strip()
    notes = str(data.get("notes", ""))[:500].strip()
    with store.write_tx():
        client = store.get_client(hwid)
        if not client:
            return jsonify({"error": "Client not found"}), 404
        store.update_client_fields(
            hwid,
            client_name=client_name,
            organization=organization,
            notes=notes,
        )
        append_audit(
            "meta_updated",
            hwid,
            client.get("hostname", hwid),
            get_client_ip(),
            f"Updated device metadata (label: '{client_name or 'Unassigned'}', org: '{organization or 'None'}')",
            "info",
            category="access",
        )
    return jsonify({"status": "ok"})


@app.route("/api/bulk_cmd", methods=["POST"])
@login_required
@csrf_protected
def api_bulk_cmd():
    data = request.get_json(silent=True) or {}
    cmd = str(data.get("cmd", "")).strip()
    if cmd not in ALLOWED_REMOTE_CMDS:
        return jsonify({"error": "Unsupported command"}), 400
    raw_hwids = data.get("hwids")
    if not isinstance(raw_hwids, list) or not raw_hwids or len(raw_hwids) > 200:
        return jsonify({"error": "Select between 1 and 200 devices."}), 400

    reason, err = require_reason(data)
    if err:
        return err

    seen = set()
    targets = []
    for raw in raw_hwids:
        if is_valid_hwid(raw) and raw not in seen:
            seen.add(raw)
            targets.append(raw)
    if not targets:
        return jsonify({"error": "No valid device HWIDs provided."}), 400

    queued = 0
    skipped = 0
    client_ip = get_client_ip()
    with store.write_tx():
        for hwid in targets:
            client = store.get_client(hwid)
            if not client or client.get("revoked"):
                skipped += 1
                continue
            if cmd == "reboot_device" and client.get("support_state") in ("approved", "waiting"):
                auto_close_support_session(
                    client,
                    hwid,
                    "Remote support session auto-closed (bulk remote reboot initiated)",
                    persist=True,
                )
            store.update_client_fields(hwid, pending_cmd=cmd)
            append_audit(
                "bulk_remote_command",
                hwid,
                client.get("hostname", hwid),
                client_ip,
                f"Bulk remote command queued: {cmd}",
                "warn" if cmd in REASON_REQUIRED_CMDS else "info",
                category="updates",
                reason=reason,
            )
            queued += 1

    return jsonify({"status": "ok", "queued": queued, "skipped": skipped})


@app.route("/api/cleanup_live_iso", methods=["POST"])
@login_required
@admin_required
@csrf_protected
def api_cleanup_live_iso():
    data = request.get_json(silent=True) or {}
    reason, err = require_reason(data)
    if err:
        return err

    now_ts = time.time()
    removed = 0
    with store.write_tx():
        clients = store.list_clients()
        live_hbs = fleet_cache.get_heartbeats_bulk(list(clients.keys()))
        for hwid, info in clients.items():
            if not is_live_iso_hostname(info.get("hostname", "")):
                continue
            hb_ts = float((live_hbs.get(hwid) or {}).get("last_seen_ts") or 0.0)
            seen_ts = max(compute_last_seen_ts(info), hb_ts)
            is_online = seen_ts > 0 and (now_ts - seen_ts) <= ONLINE_THRESHOLD_SECONDS
            if not is_online:
                if store.delete_client(hwid):
                    fleet_cache.delete_heartbeat(hwid)
                    removed += 1
        append_audit(
            "live_iso_cleaned",
            "CONSOLE",
            "Console",
            get_client_ip(),
            f"Removed {removed} offline Live ISO device record(s)",
            "info",
            category="access",
            reason=reason,
        )
    return jsonify({"status": "ok", "removed": removed})


@app.route("/allow_reenroll/<hwid>", methods=["POST"])
@login_required
@admin_required
@csrf_protected
def allow_reenroll(hwid):
    if not is_valid_hwid(hwid):
        return jsonify({"error": "Invalid HWID"}), 400
    data = request.get_json(silent=True) or {}
    reason, err = require_reason(data)
    if err:
        return err

    with store.write_tx():
        client = store.get_client(hwid)
        if not client:
            return jsonify({"error": "Client not found"}), 404
        store.update_client_fields(hwid, allow_reenroll=True)
        append_audit(
            "reenroll_approved",
            hwid,
            client.get("hostname", hwid),
            get_client_ip(),
            "Approved one-time HWID re-enrollment",
            "warn",
            category="access",
            reason=reason,
        )
    return jsonify({"status": "ok"})


@app.route("/device_cmd/<hwid>", methods=["POST"])
@login_required
@csrf_protected
def device_cmd(hwid):
    if not is_valid_hwid(hwid):
        return jsonify({"error": "Invalid HWID"}), 400
    data = request.get_json(silent=True) or {}
    cmd = str(data.get("cmd", "")).strip()
    if cmd not in ALLOWED_REMOTE_CMDS:
        return jsonify({"error": "Unsupported command"}), 400

    reason = str(data.get("reason", "")).strip()[:400]
    if cmd in REASON_REQUIRED_CMDS:
        reason, err = require_reason(data)
        if err:
            return err

    with store.write_tx():
        client = store.get_client(hwid)
        if not client:
            return jsonify({"error": "Client not found"}), 404
        if cmd == "reboot_device" and client.get("support_state") in ("approved", "waiting"):
            auto_close_support_session(
                client,
                hwid,
                "Remote support session auto-closed (remote reboot initiated)",
                persist=True,
            )
        store.update_client_fields(hwid, pending_cmd=cmd)
        append_audit(
            "remote_command",
            hwid,
            client.get("hostname", hwid),
            get_client_ip(),
            f"Queued remote command: {cmd}",
            "warn" if cmd in REASON_REQUIRED_CMDS else "info",
            category="updates",
            reason=reason,
        )
    return jsonify({"status": "ok"})


@app.route("/toggle_revoke/<hwid>", methods=["POST"])
@login_required
@admin_required
@csrf_protected
def toggle_revoke(hwid):
    if not is_valid_hwid(hwid):
        return jsonify({"error": "Invalid HWID"}), 400
    data = request.get_json(silent=True) or {}
    reason, err = require_reason(data)
    if err:
        return err

    with store.write_tx():
        client = store.get_client(hwid)
        if not client:
            return jsonify({"error": "Client not found"}), 404
        new_val = not bool(client.get("revoked", False))
        store.update_client_fields(hwid, revoked=new_val)
        append_audit(
            "device_revoked" if new_val else "device_restored",
            hwid,
            client.get("hostname", hwid),
            get_client_ip(),
            "Device access revoked by administrator" if new_val else "Device access restored by administrator",
            "critical" if new_val else "ok",
            category="access",
            reason=reason,
        )
    return jsonify({"status": "ok", "revoked": new_val})


@app.route("/clear_yara_alerts", methods=["POST"])
@login_required
@admin_required
@csrf_protected
def clear_yara_alerts():
    data = request.get_json(silent=True) or {}
    reason, err = require_reason(data)
    if err:
        return err

    with store.write_tx():
        count = store.clear_yara_alerts()
        append_audit(
            "yara_cleared",
            "CONSOLE",
            "Console",
            get_client_ip(),
            f"Cleared {count} YARA threat alert record(s)",
            "warn",
            category="yara",
            reason=reason,
        )
    return jsonify({"status": "ok"})


@app.route("/api/device/<hwid>/unlock_key", methods=["POST"])
@login_required
@csrf_protected
def api_device_unlock_key(hwid):
    if not is_valid_hwid(hwid):
        return jsonify({"error": "Invalid HWID"}), 400
    data = request.get_json(silent=True) or {}
    reason, err = require_reason(data)
    if err:
        return err

    with store.write_tx():
        client = store.get_client(hwid)
        if not client:
            return jsonify({"error": "Client not found"}), 404
        unlock_secret = client.get("unlock_secret", "")
        unlock_ver = int(client.get("unlock_secret_version") or 0)
        synced_ver = int(client.get("unlock_secret_synced_version") or 0)
        if not unlock_secret or unlock_ver <= 0:
            unlock_secret = secrets.token_hex(32)
            unlock_ver = max(1, unlock_ver + 1)
            synced_ver = 0
            store.update_client_fields(
                hwid,
                unlock_secret=unlock_secret,
                unlock_secret_version=unlock_ver,
                unlock_secret_synced_version=0,
            )
        unlock_key, valid_utc_hour = compute_device_unlock_key(hwid, unlock_secret)
        is_synced = bool(unlock_ver > 0 and synced_ver == unlock_ver)
        append_audit(
            "unlock_key_revealed",
            hwid,
            client.get("hostname", hwid),
            get_client_ip(),
            f"Revealed 1-hour offline unlock key (v{unlock_ver}, {'synced' if is_synced else 'pending device sync'})",
            "warn",
            category="security",
            reason=reason,
        )

    return jsonify(
        {
            "unlock_key": unlock_key,
            "valid_utc_hour": valid_utc_hour,
            "synced": is_synced,
            "version": unlock_ver,
        }
    ), 200


@app.route("/api/device/<hwid>/rotate_unlock_key", methods=["POST"])
@login_required
@admin_required
@csrf_protected
def api_device_rotate_unlock_key(hwid):
    if not is_valid_hwid(hwid):
        return jsonify({"error": "Invalid HWID"}), 400
    data = request.get_json(silent=True) or {}
    reason, err = require_reason(data)
    if err:
        return err

    with store.write_tx():
        client = store.get_client(hwid)
        if not client:
            return jsonify({"error": "Client not found"}), 404
        new_ver = int(client.get("unlock_secret_version") or 0) + 1
        store.update_client_fields(
            hwid,
            unlock_secret=secrets.token_hex(32),
            unlock_secret_version=new_ver,
            unlock_secret_synced_version=0,
        )
        append_audit(
            "unlock_key_rotated",
            hwid,
            client.get("hostname", hwid),
            get_client_ip(),
            f"Rotated device unlock secret to v{new_ver} (queued for next device sync)",
            "warn",
            category="security",
            reason=reason,
        )

    return jsonify({"status": "ok", "version": new_ver}), 200


# --- REMOTE COMMAND CONSOLE ENDPOINTS ---
JOB_ID_REGEX = re.compile(r"^[a-fA-F0-9_-]{6,64}$")


@app.route("/api/remote/playbooks")
@login_required
def api_remote_playbooks():
    u = g.current_user
    return jsonify(
        {
            "playbooks": PLAYBOOKS,
            "can_shell": (u.get("role") == "admin"),
        }
    ), 200


@app.route("/api/device/<hwid>/console_session", methods=["POST"])
@login_required
@csrf_protected
def api_device_console_session(hwid):
    if not is_valid_hwid(hwid):
        return jsonify({"error": "Invalid HWID"}), 400
    data = request.get_json(silent=True) or {}
    action = str(data.get("action") or "open").strip().lower()
    if action not in ("open", "close"):
        return jsonify({"error": "Invalid session action"}), 400

    client = store.get_client(hwid)
    if not client:
        return jsonify({"error": "Client not found"}), 404
    if client.get("revoked"):
        return jsonify({"error": "Device is revoked"}), 403

    u = g.current_user
    actor_name = u.get("full_name") or u["username"]
    if action == "open":
        fleet_cache.push_remote_notice(
            hwid,
            "SourceLess Remote Maintenance",
            f"Support operator {actor_name} opened a remote command session on this device.",
            ttl=120,
        )
        fleet_cache.mark_remote_console_active(hwid, True, ttl=180)
        append_audit(
            "remote_console_opened",
            hwid,
            client.get("hostname", hwid),
            get_client_ip(),
            f"Operator '{u['username']}' opened Remote Command Console for device",
            "info",
            category="remote",
        )
    else:
        fleet_cache.push_remote_notice(
            hwid,
            "SourceLess Remote Maintenance",
            f"Support operator {actor_name} closed the remote command session.",
            ttl=120,
        )
        fleet_cache.mark_remote_console_active(hwid, False)
        append_audit(
            "remote_console_closed",
            hwid,
            client.get("hostname", hwid),
            get_client_ip(),
            f"Operator '{u['username']}' closed Remote Command Console for device",
            "info",
            category="remote",
        )
    return jsonify({"status": "ok", "action": action}), 200


@app.route("/api/device/<hwid>/jobs", methods=["GET", "POST"])
@login_required
def api_device_jobs(hwid):
    if not is_valid_hwid(hwid):
        return jsonify({"error": "Invalid HWID"}), 400

    if request.method == "GET":
        client = store.get_client(hwid)
        if not client:
            return jsonify({"error": "Client not found"}), 404
        jobs = store.list_remote_jobs(hwid, limit=30)
        return jsonify({"jobs": jobs}), 200

    expected = session.get("csrf_token", "")
    provided = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
    if not expected or not provided or not secrets.compare_digest(expected, provided):
        return jsonify({"error": "Invalid or missing CSRF token"}), 403

    data = request.get_json(silent=True) or {}
    reason, err = require_reason(data, min_len=4)
    if err:
        return err

    u = g.current_user
    actor = u["username"]
    actor_name = u.get("full_name") or actor
    actor_role = u.get("role", "support")

    mode = str(data.get("mode") or "playbook").strip().lower()
    if mode not in ("playbook", "shell"):
        return jsonify({"error": "Invalid execution mode"}), 400

    playbook_id = ""
    params = {}
    command_text = ""
    run_as = "root"
    label = ""
    severity = "info"
    try:
        max_seconds = int(data.get("max_seconds") or 1800)
    except (TypeError, ValueError):
        max_seconds = 1800
    max_seconds = max(60, min(3600, max_seconds))

    if mode == "playbook":
        spec, cleaned_params, pb_err = validate_playbook_request(
            data.get("playbook_id"), data.get("params")
        )
        if pb_err:
            return jsonify({"error": pb_err}), 400
        playbook_id = spec["id"]
        params = cleaned_params
        run_as = spec.get("run_as", "root")
        label = spec["label"]
        severity = spec.get("severity", "info")
        if params:
            param_summary = ", ".join(f"{k}={v}" for k, v in params.items())
            label = f"{label} ({param_summary})"
    else:
        if actor_role != "admin":
            return jsonify({"error": "Administrator privileges required for custom shell commands."}), 403
        command_text = str(data.get("command_text") or "").strip()
        if not command_text:
            return jsonify({"error": "Command text cannot be empty."}), 400
        if len(command_text) > 4000:
            return jsonify({"error": "Command text exceeds 4000 characters."}), 400
        run_as = str(data.get("run_as") or "root").strip().lower()
        if run_as not in ("root", "user"):
            run_as = "root"
        short_cmd = command_text.splitlines()[0][:64]
        label = f"Shell ({run_as}): {short_cmd}"
        severity = "warn"

    with store.write_tx():
        client = store.get_client(hwid)
        if not client:
            return jsonify({"error": "Client not found"}), 404
        if client.get("revoked"):
            return jsonify({"error": "Cannot execute commands on a revoked device."}), 403

        now_ts = time.time()
        job = store.create_remote_job(
            {
                "id": uuid.uuid4().hex[:16],
                "hwid": hwid,
                "actor": actor,
                "actor_name": actor_name,
                "actor_role": actor_role,
                "mode": mode,
                "playbook_id": playbook_id,
                "label": label,
                "command_text": command_text,
                "params": params,
                "run_as": run_as,
                "max_seconds": max_seconds,
                "status": "queued",
                "reason": reason,
                "created_at": get_local_time(),
                "created_ts": now_ts,
                "updated_ts": now_ts,
            }
        )
        detail = (
            f"Queued remote shell ({run_as}): {command_text[:200]}"
            if mode == "shell"
            else f"Queued remote playbook '{playbook_id}': {label}"
        )
        append_audit(
            "remote_job_queued",
            hwid,
            client.get("hostname", hwid),
            get_client_ip(),
            detail,
            severity,
            category="remote",
            reason=reason,
        )

    return jsonify({"job": job}), 201


@app.route("/api/device/<hwid>/jobs/<job_id>/cancel", methods=["POST"])
@login_required
@csrf_protected
def api_device_job_cancel(hwid, job_id):
    if not is_valid_hwid(hwid) or not JOB_ID_REGEX.match(str(job_id or "")):
        return jsonify({"error": "Invalid HWID or Job ID"}), 400

    with store.write_tx():
        client = store.get_client(hwid)
        if not client:
            return jsonify({"error": "Client not found"}), 404
        job = store.request_cancel_remote_job(job_id, hwid)
        if not job:
            return jsonify({"error": "Job not found"}), 404
        append_audit(
            "remote_job_cancelled",
            hwid,
            client.get("hostname", hwid),
            get_client_ip(),
            f"Requested cancellation for remote job '{job.get('label') or job_id}' ({job_id})",
            "warn",
            category="remote",
        )
    return jsonify({"job": job}), 200


@app.route("/api/client/job_update", methods=["POST"])
def client_job_update():
    client_ip = get_client_ip()
    allowed, _, _ = fleet_cache.check_and_incr_rate_limit(f"job_update_ip:{client_ip}", 120, 60)
    if not allowed:
        return jsonify({"error": "Rate limit exceeded"}), 429

    data = request.get_json(silent=True) or {}
    hwid = data.get("hwid")
    job_id = str(data.get("job_id") or "").strip()
    if not is_valid_hwid(hwid) or not JOB_ID_REGEX.match(job_id):
        return jsonify({"error": "Invalid HWID or job_id"}), 400

    client = store.get_client(hwid)
    expected_token = client.get("token") if client else None
    if not expected_token or not secrets.compare_digest(
        request.headers.get("X-Sourceless-Token", ""), expected_token
    ):
        return jsonify({"error": "Unauthorized"}), 401

    status = str(data.get("status") or "running").strip().lower()
    output = data.get("output")
    truncated = bool(data.get("truncated", False))
    exit_code = data.get("exit_code")

    job, became_terminal = store.update_remote_job_progress(
        job_id,
        hwid,
        status=status,
        output=output,
        truncated=truncated,
        exit_code=exit_code,
    )
    if not job:
        return jsonify({"error": "Job not found"}), 404

    if became_terminal:
        sev = "ok" if job["status"] == "done" else "warn"
        append_audit(
            "remote_job_finished",
            hwid,
            client.get("hostname", hwid),
            client_ip,
            f"Remote job '{job.get('label') or job_id}' finished with status '{job['status']}' (exit={job.get('exit_code')})",
            sev,
            category="remote",
            actor="DEVICE",
            actor_name=client.get("hostname", hwid),
            actor_role="device",
        )

    return jsonify({"status": "ok", "cancel_requested": bool(job.get("cancel_requested"))}), 200


# --- DEVICE CLIENT ENDPOINTS ---
@app.route("/api/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    hwid = data.get("hwid")
    csr_pem = data.get("csr")
    client_ip = get_client_ip()

    allowed, _, _ = fleet_cache.check_and_incr_rate_limit(
        f"register_ip:{client_ip}",
        REGISTER_RATE_LIMIT_MAX,
        REGISTER_RATE_LIMIT_WINDOW,
    )
    if not allowed:
        return jsonify({"error": "Too many enrollment requests. Try again later."}), 429

    if not is_valid_hwid(hwid):
        return jsonify({"error": "Invalid or missing HWID"}), 400

    with store.write_tx():
        existing = store.get_client(hwid)
        if not existing and not ALLOW_NEW_ENROLLMENTS:
            return jsonify({"error": "New device enrollment is currently locked by administrator."}), 403
        is_live_handoff = bool(existing and is_live_iso_hostname(existing.get("hostname", "")))
        if existing and existing.get("token") and not existing.get("allow_reenroll", False) and not is_live_handoff:
            provided_secret = request.headers.get("X-Sourceless-Secret", "")
            if not secrets.compare_digest(provided_secret, CLIENT_SECRET):
                if should_log_enroll_blocked(hwid, client_ip):
                    append_audit(
                        "enroll_blocked",
                        hwid,
                        existing.get("hostname", "Unknown"),
                        client_ip,
                        "Blocked unauthorized re-enrollment attempt on already registered HWID",
                        "critical",
                        category="security",
                        actor="DEVICE",
                        actor_name=existing.get("hostname", hwid),
                        actor_role="device",
                    )
                return jsonify({"error": "Device already enrolled. Admin re-enrollment approval required."}), 409

    device_token = str(uuid.uuid4())
    signed_cert = ""

    if (
        isinstance(csr_pem, str)
        and len(csr_pem) <= 8192
        and "-----BEGIN CERTIFICATE REQUEST-----" in csr_pem
        and "-----END CERTIFICATE REQUEST-----" in csr_pem
    ):
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                csr_file = os.path.join(tmpdir, "client.csr")
                crt_file = os.path.join(tmpdir, "client.crt")
                with open(csr_file, "w", encoding="utf-8") as f:
                    f.write(csr_pem)

                res = subprocess.run(
                    [
                        "openssl",
                        "x509",
                        "-req",
                        "-in",
                        csr_file,
                        "-CA",
                        CA_CRT,
                        "-CAkey",
                        CA_KEY,
                        "-CAcreateserial",
                        "-out",
                        crt_file,
                        "-days",
                        "3650",
                        "-sha256",
                    ],
                    shell=False,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if res.returncode == 0 and os.path.exists(crt_file):
                    with open(crt_file, "r", encoding="utf-8") as f:
                        signed_cert = f.read()
        except Exception:
            pass

    unlock_secret = secrets.token_hex(32)
    with store.write_tx():
        prev = store.get_client(hwid) or {}
        unlock_secret_version = int(prev.get("unlock_secret_version") or 0) + 1
        was_live_iso = bool(prev and is_live_iso_hostname(prev.get("hostname", "")))
        store.upsert_client(
            hwid,
            {
                "hostname": "" if was_live_iso else prev.get("hostname", ""),
                "client_name": prev.get("client_name", ""),
                "organization": prev.get("organization", ""),
                "notes": prev.get("notes", ""),
                "ip": client_ip if was_live_iso else prev.get("ip", client_ip),
                "status": "Inscris" if was_live_iso else prev.get("status", "Inscris"),
                "support_state": "idle",
                "support_updated_ts": 0.0,
                "pending_cmd": "none",
                "pending_reinstate": False,
                "rustdesk_id": "N/A",
                "rustdesk_pw": "N/A",
                "last_seen": prev.get("last_seen", get_local_time()),
                "last_seen_ts": time.time(),
                "allow_reenroll": False,
                "revoked": prev.get("revoked", False),
                "os_version": prev.get("os_version", ""),
                "update_channel": prev.get("update_channel", "stable"),
                "update_status": prev.get("update_status", ""),
                "selinux": "" if was_live_iso else prev.get("selinux", ""),
                "lockdown": "" if was_live_iso else prev.get("lockdown", ""),
                "yara_active": prev.get("yara_active", True),
                "ram_percent": prev.get("ram_percent"),
                "disk_percent": prev.get("disk_percent"),
                "uptime": "" if was_live_iso else prev.get("uptime", ""),
                "token": device_token,
                "unlock_secret": unlock_secret,
                "unlock_secret_version": unlock_secret_version,
                "unlock_secret_synced_version": 0,
            },
        )
        device_label = "New Device" if was_live_iso else (prev.get("hostname") or "New Device")
        append_audit(
            "device_enrolled",
            hwid,
            device_label,
            client_ip,
            (
                "Transitioned from Live ISO to permanent OS enrollment; certificate and token issued"
                if was_live_iso
                else "Device certificate and telemetry token issued"
            ),
            "ok",
            category="access",
            actor="DEVICE",
            actor_name=device_label,
            actor_role="device",
        )

    return jsonify(
        {
            "status": "registered",
            "token": device_token,
            "certificate": signed_cert,
            "unlock_secret": unlock_secret,
            "unlock_secret_version": unlock_secret_version,
        }
    )


@app.route("/api/client/submit_credentials", methods=["POST"])
def submit_credentials():
    client_ip = get_client_ip()
    allowed, _, _ = fleet_cache.check_and_incr_rate_limit(f"submit_creds_ip:{client_ip}", 30, 60)
    if not allowed:
        return jsonify({"error": "Rate limit exceeded"}), 429

    data = request.get_json(silent=True) or {}
    hwid = data.get("hwid")

    if not is_valid_hwid(hwid):
        return jsonify({"error": "Invalid HWID"}), 400

    with store.write_tx():
        client = store.get_client(hwid)
        expected_token = client.get("token") if client else None
        if not expected_token or not secrets.compare_digest(request.headers.get("X-Sourceless-Token", ""), expected_token):
            return jsonify({"error": "Unauthorized"}), 401

        if client:
            current_state = client.get("support_state")
            hostname = client.get("hostname", hwid)
            now_ts = time.time()
            fields = {
                "last_seen": get_local_time(),
                "last_seen_ts": now_ts,
                "support_updated_ts": now_ts,
            }

            if current_state != "waiting" and data.get("status") == "approved":
                fields["pending_cmd"] = "stop_support"
                fields["support_state"] = "idle"
                fields["rustdesk_id"] = "N/A"
                fields["rustdesk_pw"] = "N/A"
                store.update_client_fields(hwid, **fields)
            elif data.get("status") == "approved":
                fields["rustdesk_id"] = data.get("rustdesk_id") or "N/A"
                fields["rustdesk_pw"] = data.get("rustdesk_pw") or "N/A"
                fields["support_state"] = "approved"
                store.update_client_fields(hwid, **fields)
                append_audit(
                    "support_approved",
                    hwid,
                    hostname,
                    get_client_ip(),
                    "Local user approved remote support credentials",
                    "ok",
                    category="support",
                    actor="DEVICE",
                    actor_name=hostname,
                    actor_role="device",
                )
            else:
                fields["support_state"] = "rejected"
                fields["rustdesk_id"] = "Rejected"
                fields["rustdesk_pw"] = "N/A"
                store.update_client_fields(hwid, **fields)
                append_audit(
                    "support_rejected",
                    hwid,
                    hostname,
                    get_client_ip(),
                    "Local user declined remote support prompt",
                    "warn",
                    category="support",
                    actor="DEVICE",
                    actor_name=hostname,
                    actor_role="device",
                )

            return jsonify({"status": "ok"}), 200

    return jsonify({"error": "Client not found"}), 404


@app.route("/api/client/yara_alert", methods=["POST"])
def client_yara_alert():
    client_ip = get_client_ip()
    allowed, _, _ = fleet_cache.check_and_incr_rate_limit(f"yara_alert_ip:{client_ip}", 30, 60)
    if not allowed:
        return jsonify({"error": "Rate limit exceeded"}), 429

    data = request.get_json(silent=True) or {}
    hwid = data.get("hwid")

    if not is_valid_hwid(hwid):
        return jsonify({"error": "Invalid HWID"}), 400

    with store.write_tx():
        client = store.get_client(hwid)
        expected_token = client.get("token") if client else None
        if not expected_token or not secrets.compare_digest(request.headers.get("X-Sourceless-Token", ""), expected_token):
            return jsonify({"error": "Unauthorized"}), 401

        filename = str(data.get("filename", "unknown"))[:160]
        rule = str(data.get("rule", "UnknownRule"))[:120]
        path = str(data.get("path", ""))[:300]
        quarantine_path = str(data.get("quarantine_path", ""))[:300]
        hostname = client.get("hostname", hwid)

        append_yara_alert(hwid, filename, rule, path, quarantine_path)
        append_audit(
            "yara_threat",
            hwid,
            hostname,
            get_client_ip(),
            f"YARA quarantined '{filename}' (matched rule: {rule})",
            "critical",
            category="yara",
            actor="DEVICE",
            actor_name=hostname,
            actor_role="device",
        )

    return jsonify({"status": "recorded"}), 200


@app.route("/api/report", methods=["POST"])
def report_status():
    data = request.get_json(silent=True) or {}
    hwid = data.get("hwid")
    hostname = data.get("hostname")
    status = data.get("status")
    client_ip = get_client_ip()

    if not is_valid_hwid(hwid):
        return jsonify({"error": "Invalid HWID"}), 400

    current_client = store.get_client(hwid) or {}
    expected_token = current_client.get("token") if hwid else None
    if not expected_token or not secrets.compare_digest(request.headers.get("X-Sourceless-Token", ""), expected_token):
        return jsonify({"error": "Unauthorized"}), 401

    if not hwid or not hostname or not status:
        return jsonify({"error": "Incomplete data."}), 400

    hb = fleet_cache.get_heartbeat(hwid)
    if hb and hb.get("last_seen_ts", 0.0) >= compute_last_seen_ts(current_client):
        current_client["last_seen_ts"] = hb["last_seen_ts"]
        if hb.get("last_seen"):
            current_client["last_seen"] = hb["last_seen"]
        if hb.get("uptime"):
            current_client["uptime"] = hb["uptime"]
        if hb.get("ip"):
            current_client["ip"] = hb["ip"]

    now_ts = time.time()
    now_str = get_local_time()
    hostname_str = str(hostname)[:80]
    status_str = str(status)
    os_version = str(data.get("os_version") or current_client.get("os_version", ""))[:64]
    update_channel = str(data.get("update_channel") or current_client.get("update_channel", "stable"))[:24]
    update_status = str(data.get("update_status") or current_client.get("update_status", ""))[:32]
    selinux = str(data.get("selinux") or current_client.get("selinux", ""))[:24]
    lockdown = str(data.get("lockdown") or current_client.get("lockdown", ""))[:32]
    uptime = str(data.get("uptime") or current_client.get("uptime", ""))[:32]
    ram_pct = clamp_pct(data.get("ram_percent")) if data.get("ram_percent") is not None else current_client.get("ram_percent")
    disk_pct = clamp_pct(data.get("disk_percent")) if data.get("disk_percent") is not None else current_client.get("disk_percent")
    yara_active = data.get("yara_active") if isinstance(data.get("yara_active"), bool) else current_client.get("yara_active", True)

    prev_seen_ts = compute_last_seen_ts(current_client)
    prev_uptime = current_client.get("uptime", "")
    s_state = current_client.get("support_state", "idle")
    support_ts = float(current_client.get("support_updated_ts") or 0.0)
    needs_support_autoclose = False
    if s_state in ("approved", "waiting"):
        prev_mins = parse_uptime_minutes(prev_uptime)
        new_mins = parse_uptime_minutes(uptime)
        if prev_mins is not None and new_mins is not None and new_mins < prev_mins:
            needs_support_autoclose = True
        elif s_state == "approved" and prev_seen_ts > 0 and (now_ts - max(prev_seen_ts, support_ts)) > ONLINE_THRESHOLD_SECONDS:
            needs_support_autoclose = True

    has_pending_action = bool(current_client.get("pending_cmd") or current_client.get("pending_reinstate"))
    state_changed = (
        hostname_str != str(current_client.get("hostname", ""))
        or status_str != str(current_client.get("status", ""))
        or os_version != str(current_client.get("os_version", ""))
        or update_channel != str(current_client.get("update_channel", "stable"))
        or update_status != str(current_client.get("update_status", ""))
        or selinux != str(current_client.get("selinux", ""))
        or lockdown != str(current_client.get("lockdown", ""))
        or bool(yara_active) != bool(current_client.get("yara_active", True))
        or client_ip != str(current_client.get("ip", ""))
    )

    has_unlock_proto = "unlock_key_version" in data
    try:
        client_unlock_ver = int(data.get("unlock_key_version") or 0)
    except (TypeError, ValueError):
        client_unlock_ver = 0
    unlock_used = bool(data.get("unlock_used", False))

    db_unlock_secret = current_client.get("unlock_secret", "")
    db_unlock_ver = int(current_client.get("unlock_secret_version") or 0)
    db_unlock_synced = int(current_client.get("unlock_secret_synced_version") or 0)
    needs_unlock_sync = (
        (not db_unlock_secret)
        or (db_unlock_ver <= 0)
        or unlock_used
        or (has_unlock_proto and (client_unlock_ver != db_unlock_ver or db_unlock_synced != db_unlock_ver))
    )

    has_pending_remote = store.has_pending_remote_action(hwid)
    active_remote_job = store.get_active_remote_job(hwid)
    stale_running_job = False
    if active_remote_job:
        stale_limit = max(int(active_remote_job.get("max_seconds") or 1800) + 180, 2100)
        last_job_ts = float(active_remote_job.get("updated_ts") or active_remote_job.get("started_ts") or 0.0)
        if last_job_ts > 0.0 and (now_ts - last_job_ts) > stale_limit:
            stale_running_job = True

    hb_payload = {
        "last_seen": now_str,
        "last_seen_ts": now_ts,
        "ram_percent": ram_pct,
        "disk_percent": disk_pct,
        "uptime": uptime,
        "ip": client_ip,
    }
    needs_db_write = (
        has_pending_action
        or needs_support_autoclose
        or state_changed
        or needs_unlock_sync
        or has_pending_remote
        or stale_running_job
        or fleet_cache.should_flush_to_db(hwid)
    )

    remote_notice = fleet_cache.pop_remote_notice(hwid)
    console_active = fleet_cache.is_remote_console_active(hwid)

    if not needs_db_write:
        fleet_cache.record_heartbeat(hwid, hb_payload)
        fast_poll = (
            bool(active_remote_job)
            or console_active
            or bool(remote_notice)
            or store.has_recent_or_active_remote_job(hwid)
        )
        resp_fast = {"message": "Status received", "command": "none"}
        if remote_notice:
            resp_fast["remote_notice"] = remote_notice
        if fast_poll:
            resp_fast["fast_poll"] = True
        return jsonify(resp_fast), 200

    command = "none"
    send_unlock_secret = None
    send_unlock_ver = 0
    dispatch_remote_job = None
    cancel_remote_job_id = None
    with store.write_tx():
        current_client = store.get_client(hwid) or {}
        if hb and hb.get("last_seen_ts", 0.0) >= compute_last_seen_ts(current_client):
            current_client["last_seen_ts"] = hb["last_seen_ts"]
            if hb.get("last_seen"):
                current_client["last_seen"] = hb["last_seen"]
            if hb.get("uptime"):
                current_client["uptime"] = hb["uptime"]

        db_unlock_secret = current_client.get("unlock_secret", "")
        db_unlock_ver = int(current_client.get("unlock_secret_version") or 0)
        db_unlock_synced = int(current_client.get("unlock_secret_synced_version") or 0)
        if not db_unlock_secret or db_unlock_ver <= 0:
            db_unlock_secret = secrets.token_hex(32)
            db_unlock_ver = max(1, db_unlock_ver + 1)
            db_unlock_synced = 0

        if unlock_used:
            db_unlock_secret = secrets.token_hex(32)
            db_unlock_ver += 1
            db_unlock_synced = 0
            append_audit(
                "unlock_key_auto_rotated",
                hwid,
                hostname_str,
                client_ip,
                f"Device reported offline unlock usage; rotated unlock secret to v{db_unlock_ver}",
                "warn",
                category="security",
                actor="DEVICE",
                actor_name=hostname_str,
                actor_role="device",
            )
        elif has_unlock_proto and client_unlock_ver == db_unlock_ver and db_unlock_ver > 0:
            db_unlock_synced = db_unlock_ver

        if has_unlock_proto and (client_unlock_ver != db_unlock_ver or unlock_used):
            send_unlock_secret = db_unlock_secret
            send_unlock_ver = db_unlock_ver

        prev_status = current_client.get("status")
        prev_seen_ts = compute_last_seen_ts(current_client)
        prev_uptime = current_client.get("uptime", "")
        s_state = current_client.get("support_state", "idle")
        support_ts = float(current_client.get("support_updated_ts") or 0.0)
        if s_state in ("approved", "waiting"):
            prev_mins = parse_uptime_minutes(prev_uptime)
            new_mins = parse_uptime_minutes(uptime)
            if prev_mins is not None and new_mins is not None and new_mins < prev_mins:
                auto_close_support_session(
                    current_client,
                    hwid,
                    "Remote support session auto-closed (device reboot detected)",
                    persist=False,
                )
            elif s_state == "approved" and prev_seen_ts > 0 and (now_ts - max(prev_seen_ts, support_ts)) > ONLINE_THRESHOLD_SECONDS:
                auto_close_support_session(
                    current_client,
                    hwid,
                    "Remote support session auto-closed (device reconnected after offline period)",
                    persist=False,
                )
                if not current_client.get("pending_cmd") and not current_client.get("pending_reinstate"):
                    current_client["pending_cmd"] = "stop_support"

        pending_cmd = current_client.get("pending_cmd", "")
        pending_reinstate = current_client.get("pending_reinstate", False)
        status_final = status_str

        if pending_cmd:
            command = pending_cmd
            current_client["pending_cmd"] = ""
        elif pending_reinstate:
            command = "clear_tamper"
            status_final = "Integru"
            pending_reinstate = False

        if prev_status and prev_status != status_final and status_final != "Integru":
            append_audit(
                "tamper_detected",
                hwid,
                hostname_str,
                client_ip,
                "System integrity status changed to Modified",
                "critical",
                category="security",
                actor="DEVICE",
                actor_name=hostname_str,
                actor_role="device",
            )
        elif prev_status and prev_status != "Integru" and status_final == "Integru":
            append_audit(
                "status_restored",
                hwid,
                hostname_str,
                client_ip,
                "System integrity verified as Intact",
                "ok",
                category="security",
                actor="DEVICE",
                actor_name=hostname_str,
                actor_role="device",
            )

        store.upsert_client(
            hwid,
            {
                "hostname": hostname_str,
                "client_name": current_client.get("client_name", ""),
                "organization": current_client.get("organization", ""),
                "notes": current_client.get("notes", ""),
                "ip": client_ip,
                "status": status_final,
                "last_seen": now_str,
                "last_seen_ts": now_ts,
                "pending_reinstate": pending_reinstate,
                "rustdesk_id": current_client.get("rustdesk_id", "N/A"),
                "rustdesk_pw": current_client.get("rustdesk_pw", "N/A"),
                "support_state": current_client.get("support_state", "idle"),
                "support_updated_ts": current_client.get("support_updated_ts", 0.0),
                "pending_cmd": current_client.get("pending_cmd", ""),
                "allow_reenroll": current_client.get("allow_reenroll", False),
                "revoked": current_client.get("revoked", False),
                "os_version": os_version,
                "update_channel": update_channel,
                "update_status": update_status,
                "selinux": selinux,
                "lockdown": lockdown,
                "yara_active": yara_active,
                "ram_percent": ram_pct,
                "disk_percent": disk_pct,
                "uptime": uptime,
                "token": expected_token,
                "unlock_secret": db_unlock_secret,
                "unlock_secret_version": db_unlock_ver,
                "unlock_secret_synced_version": db_unlock_synced,
            },
        )

        # Remote command job dispatch / cancellation / stale recovery
        running_job = store.get_active_remote_job(hwid)
        if running_job:
            stale_limit = max(int(running_job.get("max_seconds") or 1800) + 180, 2100)
            last_jts = float(running_job.get("updated_ts") or running_job.get("started_ts") or 0.0)
            if last_jts > 0.0 and (now_ts - last_jts) > stale_limit:
                store.update_remote_job_progress(
                    running_job["id"],
                    hwid,
                    status="timeout",
                    output=(running_job.get("output") or "") + "\n[Marked timed out: device stopped reporting progress]",
                    exit_code=-1,
                    now_ts=now_ts,
                )
                running_job = None
            elif running_job.get("cancel_requested"):
                cancel_remote_job_id = running_job["id"]

        if not running_job and not current_client.get("revoked", False):
            claimed = store.claim_next_remote_job(hwid, now_ts)
            if claimed:
                dispatch_remote_job = {
                    "id": claimed["id"],
                    "mode": claimed["mode"],
                    "playbook_id": claimed["playbook_id"],
                    "label": claimed["label"],
                    "command_text": claimed["command_text"],
                    "params": claimed["params"],
                    "run_as": claimed["run_as"],
                    "max_seconds": claimed["max_seconds"],
                }

    fleet_cache.record_heartbeat(hwid, hb_payload)
    fleet_cache.mark_db_flushed(hwid)
    if state_changed or has_pending_action or needs_support_autoclose or needs_unlock_sync:
        fleet_cache.invalidate_fleet_snapshot()

    resp_payload = {"message": "Status received", "command": command}
    if send_unlock_secret:
        resp_payload["unlock_secret"] = send_unlock_secret
        resp_payload["unlock_secret_version"] = send_unlock_ver
    if dispatch_remote_job:
        resp_payload["remote_job"] = dispatch_remote_job
    if cancel_remote_job_id:
        resp_payload["cancel_job_id"] = cancel_remote_job_id
    if remote_notice:
        resp_payload["remote_notice"] = remote_notice
    if (
        dispatch_remote_job
        or cancel_remote_job_id
        or console_active
        or bool(remote_notice)
        or store.has_recent_or_active_remote_job(hwid)
    ):
        resp_payload["fast_poll"] = True
    return jsonify(resp_payload), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=80)
