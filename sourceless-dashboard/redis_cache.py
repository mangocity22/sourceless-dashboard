import json
import threading
import time

try:
    import redis as _redis_pkg
except ImportError:
    _redis_pkg = None


def _parse_int_or_none(raw):
    if raw is None or raw == "":
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _parse_float(raw, default=0.0):
    if raw is None or raw == "":
        return default
    try:
        return float(raw)
    except (TypeError, ValueError):
        return default


class FleetRedisCache:
    """Optional Redis backend for fast heartbeat buffering, DB sync throttling, and shared fleet caching."""

    def __init__(self, redis_url=None, heartbeat_ttl=300, pgsync_ttl=300, fleet_cache_ttl=2.0):
        self.redis_url = (redis_url or "").strip()
        self.heartbeat_ttl = max(30, int(heartbeat_ttl))
        self.pgsync_ttl = max(30, int(pgsync_ttl))
        self.fleet_cache_ttl = max(0.5, float(fleet_cache_ttl))
        self._client = None
        self._local_lock = threading.Lock()
        self._local_snapshot_ts = 0.0
        self._local_snapshot = None
        self._local_rl = {}
        self._local_notices = {}
        self._local_console = {}

        if self.redis_url and _redis_pkg is not None:
            try:
                client = _redis_pkg.Redis.from_url(
                    self.redis_url,
                    decode_responses=True,
                    socket_connect_timeout=1.0,
                    socket_timeout=1.0,
                )
                client.ping()
                self._client = client
            except Exception:
                self._client = None

    def is_connected(self):
        if self._client is None:
            return False
        try:
            return bool(self._client.ping())
        except Exception:
            return False

    def status_label(self):
        if not self.redis_url:
            return "disabled"
        if self.is_connected():
            return "ok"
        return "degraded"

    @staticmethod
    def _hb_key(hwid):
        return f"sl:hb:{hwid}"

    @staticmethod
    def _sync_key(hwid):
        return f"sl:pgsync:{hwid}"

    _FLEET_KEY = "sl:fleet:snapshot"

    @staticmethod
    def _decode_hb(raw):
        if not raw:
            return None
        return {
            "last_seen": str(raw.get("last_seen", "")),
            "last_seen_ts": _parse_float(raw.get("last_seen_ts"), 0.0),
            "ram_percent": _parse_int_or_none(raw.get("ram_percent")),
            "disk_percent": _parse_int_or_none(raw.get("disk_percent")),
            "uptime": str(raw.get("uptime", "")),
            "ip": str(raw.get("ip", "")),
        }

    def record_heartbeat(self, hwid, payload_dict):
        if self._client is None or not hwid:
            return False
        mapping = {
            "last_seen": str(payload_dict.get("last_seen") or ""),
            "last_seen_ts": str(float(payload_dict.get("last_seen_ts") or 0.0)),
            "ram_percent": "" if payload_dict.get("ram_percent") is None else str(int(payload_dict["ram_percent"])),
            "disk_percent": "" if payload_dict.get("disk_percent") is None else str(int(payload_dict["disk_percent"])),
            "uptime": str(payload_dict.get("uptime") or ""),
            "ip": str(payload_dict.get("ip") or ""),
        }
        key = self._hb_key(hwid)
        try:
            pipe = self._client.pipeline(transaction=False)
            pipe.hset(key, mapping=mapping)
            pipe.expire(key, self.heartbeat_ttl)
            pipe.execute()
            return True
        except Exception:
            return False

    def get_heartbeat(self, hwid):
        if self._client is None or not hwid:
            return None
        try:
            raw = self._client.hgetall(self._hb_key(hwid))
            return self._decode_hb(raw)
        except Exception:
            return None

    def get_heartbeats_bulk(self, hwids):
        if self._client is None or not hwids:
            return {}
        hwid_list = [h for h in hwids if h]
        if not hwid_list:
            return {}
        try:
            pipe = self._client.pipeline(transaction=False)
            for h in hwid_list:
                pipe.hgetall(self._hb_key(h))
            results = pipe.execute()
            out = {}
            for h, raw in zip(hwid_list, results):
                decoded = self._decode_hb(raw)
                if decoded is not None:
                    out[h] = decoded
            return out
        except Exception:
            return {}

    def delete_heartbeat(self, hwid):
        if self._client is None or not hwid:
            return False
        try:
            self._client.delete(self._hb_key(hwid), self._sync_key(hwid))
            return True
        except Exception:
            return False

    def should_flush_to_db(self, hwid):
        if self._client is None or not hwid:
            return True
        try:
            return int(self._client.exists(self._sync_key(hwid))) == 0
        except Exception:
            return True

    def mark_db_flushed(self, hwid):
        if self._client is None or not hwid:
            return False
        try:
            self._client.set(self._sync_key(hwid), "1", ex=self.pgsync_ttl)
            return True
        except Exception:
            return False

    def get_fleet_snapshot(self):
        if self._client is not None:
            try:
                raw = self._client.get(self._FLEET_KEY)
                if raw:
                    return json.loads(raw)
                return None
            except Exception:
                pass
        now_ts = time.time()
        with self._local_lock:
            if self._local_snapshot is not None and (now_ts - self._local_snapshot_ts) < self.fleet_cache_ttl:
                return dict(self._local_snapshot)
        return None

    def set_fleet_snapshot(self, snapshot_dict):
        if snapshot_dict is None:
            return
        with self._local_lock:
            self._local_snapshot_ts = time.time()
            self._local_snapshot = snapshot_dict
        if self._client is not None:
            try:
                ttl_ms = max(100, int(self.fleet_cache_ttl * 1000))
                self._client.set(self._FLEET_KEY, json.dumps(snapshot_dict), px=ttl_ms)
            except Exception:
                pass

    def invalidate_fleet_snapshot(self):
        with self._local_lock:
            self._local_snapshot_ts = 0.0
            self._local_snapshot = None
        if self._client is not None:
            try:
                self._client.delete(self._FLEET_KEY)
            except Exception:
                pass

    @staticmethod
    def _rl_key(bucket_key):
        return f"sl:rl:{bucket_key}"

    def check_and_incr_rate_limit(self, bucket_key, limit, window_seconds):
        """Atomic rate limiter backed by Redis with a thread-safe in-memory fallback."""
        limit = max(1, int(limit))
        window_seconds = max(1, int(window_seconds))
        if not bucket_key:
            return True, 0, window_seconds
        key = self._rl_key(bucket_key)
        if self._client is not None:
            try:
                pipe = self._client.pipeline(transaction=True)
                pipe.incr(key)
                pipe.ttl(key)
                cnt, ttl = pipe.execute()
                cnt = int(cnt)
                if ttl is None or int(ttl) < 0:
                    self._client.expire(key, window_seconds)
                    ttl = window_seconds
                return cnt <= limit, cnt, int(ttl)
            except Exception:
                pass

        now = time.time()
        with self._local_lock:
            if len(self._local_rl) > 4096:
                expired = [k for k, (_, exp) in self._local_rl.items() if exp <= now]
                for ek in expired:
                    self._local_rl.pop(ek, None)
            cnt, exp = self._local_rl.get(key, (0, 0.0))
            if exp <= now:
                cnt = 1
                exp = now + window_seconds
            else:
                cnt += 1
            self._local_rl[key] = (cnt, exp)
            ttl_rem = max(1, int(exp - now))
            return cnt <= limit, cnt, ttl_rem

    def is_rate_limited(self, bucket_key, limit):
        """Non-incrementing check whether bucket_key has reached or exceeded limit."""
        limit = max(1, int(limit))
        if not bucket_key:
            return False
        key = self._rl_key(bucket_key)
        if self._client is not None:
            try:
                raw = self._client.get(key)
                return int(raw or 0) >= limit
            except Exception:
                pass
        now = time.time()
        with self._local_lock:
            cnt, exp = self._local_rl.get(key, (0, 0.0))
            if exp <= now:
                self._local_rl.pop(key, None)
                return False
            return cnt >= limit

    def reset_rate_limit(self, bucket_key):
        if not bucket_key:
            return False
        key = self._rl_key(bucket_key)
        with self._local_lock:
            self._local_rl.pop(key, None)
        if self._client is not None:
            try:
                self._client.delete(key)
                return True
            except Exception:
                return False
        return True

    @staticmethod
    def _notice_key(hwid):
        return f"sl:rnotice:{hwid}"

    @staticmethod
    def _console_key(hwid):
        return f"sl:rconsole:{hwid}"

    def push_remote_notice(self, hwid, title, body, ttl=120):
        """Stores a one-shot remote maintenance notification for next device heartbeat."""
        if not hwid:
            return False
        payload = {"title": str(title)[:120], "body": str(body)[:240]}
        key = self._notice_key(hwid)
        if self._client is not None:
            try:
                self._client.set(key, json.dumps(payload), ex=max(30, int(ttl)))
                return True
            except Exception:
                pass
        with self._local_lock:
            self._local_notices[key] = (payload, time.time() + max(30, int(ttl)))
        return True

    def pop_remote_notice(self, hwid):
        """Atomically pops and returns any pending remote notice for hwid, or None."""
        if not hwid:
            return None
        key = self._notice_key(hwid)
        if self._client is not None:
            try:
                pipe = self._client.pipeline(transaction=True)
                pipe.get(key)
                pipe.delete(key)
                raw, _ = pipe.execute()
                if raw:
                    data = json.loads(raw)
                    if isinstance(data, dict):
                        return data
                return None
            except Exception:
                pass
        now = time.time()
        with self._local_lock:
            entry = self._local_notices.pop(key, None)
            if not entry:
                return None
            payload, exp = entry
            return payload if exp > now else None

    def mark_remote_console_active(self, hwid, active=True, ttl=180):
        if not hwid:
            return False
        key = self._console_key(hwid)
        if not active:
            with self._local_lock:
                self._local_console.pop(key, None)
            if self._client is not None:
                try:
                    self._client.delete(key)
                except Exception:
                    pass
            return True
        if self._client is not None:
            try:
                self._client.set(key, "1", ex=max(30, int(ttl)))
                return True
            except Exception:
                pass
        with self._local_lock:
            self._local_console[key] = time.time() + max(30, int(ttl))
        return True

    def is_remote_console_active(self, hwid):
        if not hwid:
            return False
        key = self._console_key(hwid)
        if self._client is not None:
            try:
                return int(self._client.exists(key)) > 0
            except Exception:
                pass
        now = time.time()
        with self._local_lock:
            exp = self._local_console.get(key, 0.0)
            if exp <= now:
                self._local_console.pop(key, None)
                return False
            return True
