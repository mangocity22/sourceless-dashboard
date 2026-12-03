import argparse
import base64
import hashlib
import hmac
import io
import json
import os
import secrets
import struct
import sys
import time
import urllib.parse

from werkzeug.security import check_password_hash, generate_password_hash

try:
    import qrcode
    import qrcode.image.svg
except ImportError:
    qrcode = None

RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def generate_totp_secret(num_bytes=20):
    """Generates an unpadded uppercase Base32 TOTP secret."""
    return base64.b32encode(secrets.token_bytes(num_bytes)).decode("ascii").rstrip("=")


def _decode_base32_secret(secret):
    clean = "".join(str(secret or "").strip().upper().split()).rstrip("=")
    if not clean:
        raise ValueError("Empty TOTP secret")
    padding = (-len(clean)) % 8
    return base64.b32decode(clean + ("=" * padding), casefold=True)


def totp_code(secret, for_time=None, step=30, digits=6):
    """Computes an RFC 6238 HMAC-SHA1 TOTP code."""
    key = _decode_base32_secret(secret)
    ts = int(time.time() if for_time is None else for_time)
    counter = ts // int(step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code_int).zfill(digits)


def verify_totp(secret, candidate, window=1, step=30, for_time=None):
    """Validates a 6-digit TOTP code across [-window, +window] time steps."""
    clean = "".join(ch for ch in str(candidate or "") if ch.isdigit())
    if len(clean) != 6 or not secret:
        return False
    base_ts = int(time.time() if for_time is None else for_time)
    for delta in range(-int(window), int(window) + 1):
        try:
            expected = totp_code(secret, for_time=base_ts + (delta * int(step)), step=step)
        except Exception:
            return False
        if secrets.compare_digest(expected, clean):
            return True
    return False


def build_otpauth_uri(secret, username, issuer="SourceLess Fleet Console"):
    label_issuer = urllib.parse.quote(issuer, safe="")
    label_user = urllib.parse.quote(str(username or "operator"), safe="")
    params = urllib.parse.urlencode(
        {
            "secret": str(secret or "").strip().upper(),
            "issuer": issuer,
            "algorithm": "SHA1",
            "digits": "6",
            "period": "30",
        }
    )
    return f"otpauth://totp/{label_issuer}:{label_user}?{params}"


def render_qr_svg(otpauth_uri):
    """Renders an inline SVG QR code using pure Python qrcode when available."""
    if qrcode is None or not otpauth_uri:
        return ""
    try:
        qr = qrcode.QRCode(
            version=None,
            error_correction=qrcode.constants.ERROR_CORRECT_M,
            box_size=8,
            border=2,
        )
        qr.add_data(otpauth_uri)
        qr.make(fit=True)
        img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
        buf = io.BytesIO()
        img.save(buf)
        svg = buf.getvalue().decode("utf-8", errors="ignore")
        idx = svg.find("<svg")
        return svg[idx:] if idx >= 0 else ""
    except Exception:
        return ""


def generate_recovery_codes(count=8):
    """Generates one-time emergency recovery codes formatted as XXXX-XXXX."""
    codes = []
    for _ in range(count):
        part1 = "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(4))
        part2 = "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(4))
        codes.append(f"{part1}-{part2}")
    return codes


def _normalize_recovery_code(raw):
    cleaned = "".join(ch for ch in str(raw or "").upper() if ch.isalnum())
    return cleaned


def hash_recovery_codes(codes):
    hashes = [generate_password_hash(_normalize_recovery_code(c)) for c in (codes or []) if c]
    return json.dumps(hashes)


def verify_and_consume_recovery_code(stored_json, candidate):
    """Checks candidate against hashed recovery codes and returns (matched, updated_json)."""
    norm = _normalize_recovery_code(candidate)
    if len(norm) != 8:
        return False, stored_json or "[]"
    try:
        hashes = json.loads(stored_json or "[]")
        if not isinstance(hashes, list):
            hashes = []
    except Exception:
        hashes = []

    for idx, h in enumerate(hashes):
        if isinstance(h, str) and h and check_password_hash(h, norm):
            remaining = hashes[:idx] + hashes[idx + 1 :]
            return True, json.dumps(remaining)
    return False, json.dumps(hashes)


def _cli_main():
    parser = argparse.ArgumentParser(description="SourceLess Fleet Console 2FA utility")
    parser.add_argument("--reset-user", required=True, help="Username whose 2FA enrollment will be reset")
    args = parser.parse_args()

    base_dir = os.path.dirname(os.path.abspath(__file__))
    if base_dir not in sys.path:
        sys.path.insert(0, base_dir)
    from db import DashboardStore

    env_path = "/etc/sourceless-dashboard.env"
    env_vars = {}
    if os.path.isfile(env_path):
        with open(env_path, "r", encoding="utf-8") as fh:
            for line in fh:
                s = line.strip()
                if s and not s.startswith("#") and "=" in s:
                    k, v = s.split("=", 1)
                    env_vars[k.strip()] = v.strip().strip('"').strip("'")

    data_dir = "/opt/sourceless-dashboard" if os.path.isdir("/opt/sourceless-dashboard") else base_dir
    db_url = env_vars.get("DATABASE_URL") or os.environ.get("DATABASE_URL") or ""
    store = DashboardStore(data_dir, database_url=db_url)
    try:
        rec = store.get_user(args.reset_user)
        if not rec:
            print(f"Operator '{args.reset_user}' not found.", file=sys.stderr)
            sys.exit(1)
        store.update_user_fields(
            args.reset_user,
            totp_secret="",
            totp_enabled=False,
            recovery_codes="[]",
            session_version=int(rec.get("session_version") or 1) + 1,
        )
        print(f"2FA reset complete for '{args.reset_user}'. Next login will require fresh 2FA setup.")
    finally:
        store.close()


if __name__ == "__main__":
    _cli_main()
