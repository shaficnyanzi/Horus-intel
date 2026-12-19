"""
Enterprise RBAC API Token Lifecycle, Trusted Proxy SSO & Rate Limiting
======================================================================
Provides zero-dependency enterprise authentication and traffic controls:
  - Per-user expiring & revocable API tokens stored as SHA-256 digests (`api_tokens`)
  - Constant-time digest comparison and actor audit attribution
  - Reverse-proxy / OIDC SSO header validation restricted strictly to trusted proxy CIDRs
  - Thread-safe per-client-IP token-bucket rate limiter
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import ipaddress
import os
import secrets
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

VALID_ROLES = ("viewer", "analyst", "ingestor", "admin")
ROLE_PRIORITY: Dict[str, int] = {
    "viewer": 1,
    "analyst": 2,
    "ingestor": 2,
    "admin": 3,
}


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _utc_iso(ts: Optional[dt.datetime] = None) -> str:
    return (ts or _utc_now()).strftime("%Y-%m-%dT%H:%M:%SZ")


def hash_token(raw_token: str) -> str:
    """Return SHA-256 hex digest of a raw bearer token."""
    return hashlib.sha256(str(raw_token or "").encode("utf-8")).hexdigest()


def has_auth_tables(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='api_tokens'"
    ).fetchone()
    return row is not None


def ensure_auth_tables(conn: sqlite3.Connection) -> None:
    """Create `api_tokens` lazily if absent."""
    with conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS api_tokens (
                token_id TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                label TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                expires_at TEXT,
                revoked_at TEXT,
                last_used_at TEXT
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_api_tokens_user ON api_tokens(username)")


def create_api_token(
    conn: sqlite3.Connection,
    username: str,
    *,
    role: str = "analyst",
    expires_days: Optional[int] = 90,
    label: str = "",
) -> Dict[str, Any]:
    """
    Create and persist a per-user API token.
    Stores ONLY the SHA-256 `token_hash`; returns plaintext `token` once to the caller.
    """
    clean_user = str(username or "").strip()
    if not clean_user:
        raise ValueError("Username cannot be empty.")
    clean_role = str(role or "analyst").strip().lower()
    if clean_role not in VALID_ROLES:
        raise ValueError(f"Invalid role '{role}'. Expected one of {VALID_ROLES}.")

    ensure_auth_tables(conn)
    now_dt = _utc_now()
    created_at = _utc_iso(now_dt)
    expires_at: Optional[str] = None
    if expires_days is not None and int(expires_days) > 0:
        expires_at = _utc_iso(now_dt + dt.timedelta(days=int(expires_days)))

    token_id = f"htk_{secrets.token_hex(4)}"
    raw_token = f"horus_{token_id}_{secrets.token_urlsafe(24)}"
    tok_digest = hash_token(raw_token)
    clean_label = str(label or "").strip()[:120]

    with conn:
        conn.execute(
            """
            INSERT INTO api_tokens (
                token_id, username, role, token_hash, label, created_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (token_id, clean_user, clean_role, tok_digest, clean_label, created_at, expires_at),
        )

    return {
        "token_id": token_id,
        "username": clean_user,
        "role": clean_role,
        "label": clean_label,
        "created_at": created_at,
        "expires_at": expires_at,
        "token": raw_token,
    }


def list_api_tokens(
    conn: sqlite3.Connection,
    *,
    include_revoked: bool = False,
) -> List[Dict[str, Any]]:
    """List token metadata rows without ever exposing `token_hash`."""
    if not has_auth_tables(conn):
        return []
    where = "" if include_revoked else "WHERE revoked_at IS NULL"
    rows = conn.execute(
        f"""
        SELECT token_id, username, role, label, created_at, expires_at, revoked_at, last_used_at
        FROM api_tokens
        {where}
        ORDER BY created_at DESC, token_id ASC
        """
    ).fetchall()
    now_iso = _utc_iso()
    out: List[Dict[str, Any]] = []
    for r in rows:
        item = {
            "token_id": r[0],
            "username": r[1],
            "role": r[2],
            "label": r[3] or "",
            "created_at": r[4],
            "expires_at": r[5],
            "revoked_at": r[6],
            "last_used_at": r[7],
        }
        exp = item["expires_at"]
        item["active"] = (item["revoked_at"] is None) and (not exp or str(exp) > now_iso)
        out.append(item)
    return out


def revoke_api_token(conn: sqlite3.Connection, token_id: str) -> bool:
    """Revoke an active API token by `token_id`. Returns True if revoked."""
    if not has_auth_tables(conn):
        return False
    clean_id = str(token_id or "").strip()
    if not clean_id:
        return False
    now_iso = _utc_iso()
    with conn:
        cur = conn.execute(
            "UPDATE api_tokens SET revoked_at = ? WHERE token_id = ? AND revoked_at IS NULL",
            (now_iso, clean_id),
        )
        return (cur.rowcount or 0) > 0


def has_active_db_tokens(conn: sqlite3.Connection) -> bool:
    """Return True if at least one non-revoked, non-expired token exists in SQLite."""
    if not has_auth_tables(conn):
        return False
    now_iso = _utc_iso()
    row = conn.execute(
        """
        SELECT 1 FROM api_tokens
        WHERE revoked_at IS NULL
          AND (expires_at IS NULL OR expires_at > ?)
        LIMIT 1
        """,
        (now_iso,),
    ).fetchone()
    return row is not None


def verify_api_token(
    conn: sqlite3.Connection,
    raw_token: str,
    *,
    update_last_used: bool = False,
) -> Optional[Dict[str, Any]]:
    """
    Verify a raw bearer token against `api_tokens`.
    Returns `{"token_id", "username", "role", "label"}` on valid active token, else `None`.
    """
    tok = str(raw_token or "").strip()
    if not tok or not has_auth_tables(conn):
        return None
    cand_hash = hash_token(tok)
    now_iso = _utc_iso()
    rows = conn.execute(
        """
        SELECT token_id, username, role, label, token_hash, expires_at
        FROM api_tokens
        WHERE revoked_at IS NULL
        """
    ).fetchall()
    matched = None
    for r in rows:
        db_hash = str(r[4] or "")
        if hmac.compare_digest(cand_hash, db_hash):
            exp = r[5]
            if exp and str(exp) <= now_iso:
                return None
            matched = {
                "token_id": str(r[0]),
                "username": str(r[1]),
                "role": str(r[2]),
                "label": str(r[3] or ""),
            }
            break
    if matched and update_last_used:
        try:
            with conn:
                conn.execute(
                    "UPDATE api_tokens SET last_used_at = ? WHERE token_id = ?",
                    (now_iso, matched["token_id"]),
                )
        except sqlite3.Error:
            pass
    return matched


def _ip_in_trusted_proxies(client_ip: str, trusted_proxies: Sequence[str]) -> bool:
    raw_ip = str(client_ip or "").strip().strip("[]")
    if not raw_ip:
        return False
    try:
        ip_obj = ipaddress.ip_address(raw_ip)
    except ValueError:
        return False

    for proxy_spec in trusted_proxies or ():
        spec = str(proxy_spec or "").strip().strip("[]")
        if not spec:
            continue
        try:
            if "/" in spec:
                net = ipaddress.ip_network(spec, strict=False)
                if ip_obj.version == net.version and ip_obj in net:
                    return True
            else:
                p_ip = ipaddress.ip_address(spec)
                if ip_obj == p_ip:
                    return True
        except ValueError:
            continue
    return False


def resolve_proxy_sso_identity(
    headers: Dict[str, Any],
    client_ip: str,
    *,
    trusted_proxies: Sequence[str] = ("127.0.0.1", "::1"),
    group_role_map: Optional[Dict[str, str]] = None,
    role_header: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """
    Resolve reverse-proxy OIDC/SSO identity (`X-Forwarded-User` / `X-Auth-Request-Email` /
    `X-Remote-User` + group/role headers) ONLY when `client_ip` matches `trusted_proxies`.
    Prevents header spoofing from untrusted network sources.
    By default reads only standard proxy group headers (`X-Forwarded-Groups`,
    `X-Auth-Request-Groups`) and ignores `X-Horus-Role` unless explicitly selected
    via `role_header` or `HORUS_PROXY_ROLE_HEADER` to prevent unstripped header escalation.
    """
    if not _ip_in_trusted_proxies(client_ip, trusted_proxies):
        return None
    if not headers:
        return None

    lower_hdrs = {str(k).lower(): str(v).strip() for k, v in dict(headers).items() if v is not None}
    username = (
        lower_hdrs.get("x-forwarded-user")
        or lower_hdrs.get("x-auth-request-email")
        or lower_hdrs.get("x-remote-user")
        or ""
    ).strip()
    if not username:
        return None

    eff_role_header = (
        role_header
        if role_header is not None
        else os.environ.get("HORUS_PROXY_ROLE_HEADER", "")
    ).strip().lower()
    if eff_role_header:
        role_sources: Sequence[str] = (lower_hdrs.get(eff_role_header, ""),)
    else:
        role_sources = (
            lower_hdrs.get("x-forwarded-groups", ""),
            lower_hdrs.get("x-auth-request-groups", ""),
        )
    raw_groups = ",".join(p for p in role_sources if p)
    tokens = [
        g.strip().lower()
        for g in raw_groups.replace(";", ",").split(",")
        if g.strip()
    ]
    eff_map: Dict[str, str] = {
        "viewer": "viewer",
        "horus-viewer": "viewer",
        "analyst": "analyst",
        "horus-analyst": "analyst",
        "soc-analyst": "analyst",
        "ingestor": "ingestor",
        "horus-ingestor": "ingestor",
        "admin": "admin",
        "horus-admin": "admin",
        "soc-admin": "admin",
    }
    if group_role_map:
        for gk, rv in group_role_map.items():
            clean_r = str(rv or "").strip().lower()
            if clean_r in VALID_ROLES:
                eff_map[str(gk).strip().lower()] = clean_r

    chosen_role = "viewer"
    for grp in tokens:
        mapped = eff_map.get(grp)
        if not mapped and ":" in grp:
            mapped = eff_map.get(grp.rsplit(":", 1)[-1].strip())
        if mapped and ROLE_PRIORITY[mapped] > ROLE_PRIORITY[chosen_role]:
            chosen_role = mapped

    return {
        "username": username,
        "role": chosen_role,
        "groups": tokens,
        "via": "trusted-proxy-sso",
    }


def extract_rate_limit_client_ip(
    headers: Dict[str, Any],
    peer_ip: str,
    *,
    trusted_proxies: Sequence[str] = (),
) -> str:
    """
    Resolve effective client IP for rate limiting.
    Only honors `X-Forwarded-For` when `peer_ip` matches `trusted_proxies`, picking the
    rightmost untrusted hop so clients behind a reverse proxy cannot spoof XFF.
    """
    clean_peer = str(peer_ip or "127.0.0.1").strip()
    if not headers or not trusted_proxies or not _ip_in_trusted_proxies(clean_peer, trusted_proxies):
        return clean_peer
    lower_hdrs = {str(k).lower(): str(v).strip() for k, v in dict(headers).items() if v is not None}
    xff = lower_hdrs.get("x-forwarded-for", "")
    if not xff:
        return clean_peer
    hops = [h.strip().strip("[]") for h in xff.split(",") if h.strip()]
    for hop in reversed(hops):
        try:
            ipaddress.ip_address(hop)
        except ValueError:
            continue
        if not _ip_in_trusted_proxies(hop, trusted_proxies):
            return hop
    return clean_peer


class TokenBucketRateLimiter:
    """Thread-safe, memory-bounded per-client-IP token-bucket HTTP rate limiter."""

    def __init__(
        self,
        rpm: int = 0,
        *,
        max_entries: int = 10000,
        idle_ttl_sec: float = 300.0,
    ) -> None:
        self.rpm = max(0, int(rpm or 0))
        self.capacity = float(self.rpm)
        self.refill_per_sec = self.capacity / 60.0 if self.rpm > 0 else 0.0
        self.max_entries = max(1, int(max_entries))
        self.idle_ttl_sec = max(1.0, float(idle_ttl_sec))
        self._lock = threading.Lock()
        self._buckets: Dict[str, Tuple[float, float]] = {}

    def allow(self, client_ip: str) -> Tuple[bool, int]:
        """Consume 1 request token for `client_ip`. Returns `(allowed, retry_after_seconds)`."""
        if self.rpm <= 0:
            return True, 0
        key = str(client_ip or "127.0.0.1").strip()
        now = time.monotonic()
        with self._lock:
            if key not in self._buckets and len(self._buckets) >= self.max_entries:
                stale_keys = [
                    k for k, (_toks, ts) in self._buckets.items() if (now - ts) >= self.idle_ttl_sec
                ]
                for sk in stale_keys:
                    self._buckets.pop(sk, None)
                if len(self._buckets) >= self.max_entries:
                    oldest_key = min(self._buckets.items(), key=lambda item: item[1][1])[0]
                    self._buckets.pop(oldest_key, None)

            tokens, last_ts = self._buckets.get(key, (self.capacity, now))
            elapsed = max(0.0, now - last_ts)
            tokens = min(self.capacity, tokens + elapsed * self.refill_per_sec)
            if tokens >= 1.0:
                self._buckets[key] = (tokens - 1.0, now)
                return True, 0
            needed = 1.0 - tokens
            retry_after = max(1, int((needed / self.refill_per_sec) + 0.999))
            self._buckets[key] = (tokens, now)
            return False, retry_after
