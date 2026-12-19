"""
Caching, Rate-Limited & Resilient HTTP Client (Phase 3)
======================================================
Implements persistent local SQLite response caching (ETag / If-Modified-Since / 304),
bounded exponential backoff retries, per-host/source rate-limiting, failure isolation,
and comprehensive synchronization observability metrics.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import datetime as dt
import email.utils
import hashlib
import ipaddress
import json
import os
import re
import socket
import sqlite3
import sys
import threading
import time
from typing import Any, Callable, Collection, Dict, FrozenSet, List, Optional, Sequence, Tuple, Union
from urllib.parse import urlparse, urljoin

import requests
from requests.adapters import HTTPAdapter
import urllib3.poolmanager
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.connection import HTTPConnection, HTTPSConnection, SocketTimeout
from urllib3.exceptions import ConnectTimeoutError, NameResolutionError, NewConnectionError
from urllib3.util import connection
from urllib3.util.retry import Retry

DEFAULT_USER_AGENT = (
    "Horus-Intel-CTI-Platform/3.0 (Local On-Demand Threat Intelligence Engine)"
)
DEFAULT_MAX_RESPONSE_BYTES = 25 * 1024 * 1024  # 25 MiB cap against upstream stream OOM

# Minimum seconds between consecutive requests to strict rate-limited APIs
DEFAULT_HOST_RATE_LIMITS: Dict[str, float] = {
    "services.nvd.nist.gov": 6.0,  # 5 req / 30s without API key (0.6s with API key)
    "www.virustotal.com": 15.0,    # 4 req / min free tier
    "api.greynoise.io": 1.0,
    "otx.alienvault.com": 0.5,
    "cisa.gov": 0.5,
    "www.cisa.gov": 0.5,
    "api.first.org": 0.5,
    "threatfox-api.abuse.ch": 1.0,
    "feodotracker.abuse.ch": 1.0,
    "urlhaus.abuse.ch": 1.0,
    "urlhaus-api.abuse.ch": 1.0,
    "mb-api.abuse.ch": 1.0,
    "internetdb.shodan.io": 1.0,
    "crt.sh": 2.0,
    "cloudflare-dns.com": 0.5,
    "rdap.org": 1.0,
    "threatbook.io": 1.0,
}

# Alias for backward compatibility
HOST_RATE_LIMIT_SECONDS: Dict[str, float] = DEFAULT_HOST_RATE_LIMITS

TRANSIENT_STATUS_CODES: FrozenSet[int] = frozenset({429, 500, 502, 503, 504})
PERMANENT_CLIENT_ERROR_CODES: FrozenSet[int] = frozenset({400, 401, 403, 404, 405, 410, 422})


def parse_retry_after(
    header_val: Optional[str],
    default_wait: Optional[float] = None,
    max_wait: Optional[float] = None,
    now_fn: Optional[Callable[[], dt.datetime]] = None,
) -> Optional[float]:
    """
    Parse HTTP Retry-After header (either non-negative integer seconds or RFC 2822 HTTP-date).
    Returns server-requested wait time in seconds (float >= 0.0), or default_wait if missing/invalid.
    Never shortens or clamps server-requested delay unless max_wait is explicitly requested.
    """
    if not header_val or not isinstance(header_val, str):
        return default_wait
    val = header_val.strip()
    if not val:
        return default_wait

    # 1. Non-negative integer or float seconds
    try:
        sec = float(val)
        if sec >= 0.0:
            if max_wait is not None and max_wait > 0.0:
                return min(max_wait, sec)
            return sec
        return default_wait  # Negative values are invalid according to RFC 7231
    except ValueError:
        pass

    # 2. RFC 2822 HTTP-date (e.g. Wed, 21 Oct 2026 07:28:00 GMT)
    try:
        dt_val = email.utils.parsedate_to_datetime(val)
        if dt_val.tzinfo is None:
            dt_val = dt_val.replace(tzinfo=dt.timezone.utc)
        now_dt = now_fn() if now_fn is not None else dt.datetime.now(dt.timezone.utc)
        diff = max(0.0, (dt_val - now_dt).total_seconds())
        if max_wait is not None and max_wait > 0.0:
            return min(max_wait, diff)
        return diff
    except (ValueError, TypeError, OverflowError):
        return default_wait


# Sensitive request headers that MUST NEVER be forwarded across origin boundaries on redirects
DEFAULT_SENSITIVE_HEADERS: FrozenSet[str] = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "apikey",
    "auth-key",
    "x-auth-token",
    "x-otx-api-key",
    "x-vt-apikey",
    "key",
})
SENSITIVE_HEADER_NAMES: FrozenSet[str] = DEFAULT_SENSITIVE_HEADERS

# Explicit prohibited cloud-provider metadata IPs
PROHIBITED_METADATA_IPS: FrozenSet[str] = frozenset({
    "169.254.169.254",   # AWS/Azure/GCP metadata
    "fd00:ec2::254",       # AWS IPv6 IMDS
    "100.100.100.200",     # Alibaba Cloud metadata
})

PROHIBITED_METADATA_HOSTNAMES: FrozenSet[str] = frozenset({
    "metadata.google.internal",
    "metadata.azure.com",
})

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
VARY_TOKEN_RE = re.compile(r"^[a-zA-Z0-9!#$%&'*+\-.^_`|~]+$")


def is_prohibited_ip(ip: Union[str, ipaddress.IPv4Address, ipaddress.IPv6Address]) -> Tuple[bool, Optional[str]]:
    """
    Check if an IP address falls into a prohibited/disallowed SSRF range.
    Rejects loopback (127.0.0.0/8, ::1), private (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7),
    link-local (169.254.0.0/16, fe80::/10), CGNAT (100.64.0.0/10), multicast (224.0.0.0/4, ff00::/8),
    reserved/unspecified (0.0.0.0, ::, 240.0.0.0/4), IPv4-mapped IPv6, and cloud metadata IPs.
    Returns (is_prohibited, reason).
    """
    if isinstance(ip, str):
        try:
            ip_obj = ipaddress.ip_address(ip.strip())
        except ValueError:
            return True, f"Invalid IP address format: {ip}"
    else:
        ip_obj = ip

    # Check IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1, ::ffff:10.0.0.1)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        v4 = ip_obj.ipv4_mapped
        bad_v4, reason = is_prohibited_ip(v4)
        if bad_v4:
            return True, f"IPv4-mapped IPv6 address ({ip_obj}) maps to prohibited IPv4 ({v4}): {reason}"

    str_ip = str(ip_obj)
    if str_ip in PROHIBITED_METADATA_IPS:
        return True, f"Prohibited cloud metadata IP: {str_ip}"

    if ip_obj.is_loopback:
        return True, f"Prohibited loopback address: {str_ip}"

    if ip_obj.is_private:
        return True, f"Prohibited private network address: {str_ip}"

    if ip_obj.is_link_local:
        return True, f"Prohibited link-local address: {str_ip}"

    if ip_obj.is_multicast:
        return True, f"Prohibited multicast address: {str_ip}"

    if ip_obj.is_reserved:
        return True, f"Prohibited reserved address: {str_ip}"

    if ip_obj.is_unspecified:
        return True, f"Prohibited unspecified address: {str_ip}"

    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_NETWORK:
        return True, f"Prohibited Carrier-Grade NAT (CGNAT) address: {str_ip}"

    return False, None


def default_dns_resolver(hostname: str) -> List[str]:
    """Resolve hostname to a list of unique IPv4 and IPv6 address strings."""
    infos = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    ips: List[str] = []
    for info in infos:
        sockaddr = info[4]
        ip = sockaddr[0]
        if ip not in ips:
            ips.append(ip)
    return ips


def resolve_and_validate_destination(
    hostname: str,
    allow_local: bool = False,
    dns_resolver: Optional[Callable[[str], List[str]]] = None,
) -> Tuple[bool, Union[List[str], str]]:
    """
    Resolve hostname to IP addresses and inspect ALL resulting addresses.
    Rejects destinations if ANY resolved IP is in a prohibited range.
    Returns (True, list_of_validated_ips) if all are safe,
    or (False, rejection_reason_string) if any is prohibited or resolution fails.
    """
    host = hostname.strip().lower()
    if not host:
        return False, "Empty hostname."

    # Strip square brackets from IPv6 literal if present
    raw_ip_str = host[1:-1] if (host.startswith("[") and host.endswith("]")) else host

    if not allow_local:
        if raw_ip_str in PROHIBITED_METADATA_HOSTNAMES or host in PROHIBITED_METADATA_HOSTNAMES or host == "localhost":
            return False, f"Prohibited local/cloud-metadata hostname: {host}"

    # Check if host is already an IP address literal
    try:
        ip_obj = ipaddress.ip_address(raw_ip_str)
        is_bad, reason = is_prohibited_ip(ip_obj)
        if is_bad and not allow_local:
            return False, f"Prohibited IP destination: {host} ({reason})"
        return True, [str(ip_obj)]
    except ValueError:
        pass  # Host is a domain name

    # If resolver provided, resolve and validate all resulting IPs
    if dns_resolver is not None:
        try:
            ips = dns_resolver(host)
        except Exception as exc:
            return False, f"DNS resolution failed for {host}: {exc}"

        if not ips:
            return False, f"DNS resolution returned no addresses for {host}"

        for ip in ips:
            is_bad, reason = is_prohibited_ip(ip)
            if is_bad and not allow_local:
                return False, f"DNS resolved prohibited IP {ip} for {host}: {reason}"

        return True, list(ips)

    return True, []


def get_url_origin(url: str) -> Tuple[str, str, int]:
    """
    Extract the web origin (scheme, hostname, port) per RFC 6454.
    Default ports (80 for http, 443 for https) are normalized.
    """
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else (80 if scheme == "http" else 0)
    return (scheme, host, port)


def parse_vary_header(vary_val: Optional[str]) -> Tuple[bool, List[str], Optional[str]]:
    """
    Parse HTTP Vary header into normalized, sorted lowercase field tokens.
    Returns (is_valid, tokens, rejection_reason).
    If Vary: *, returns is_valid=False with uncacheable explanation (RFC 7234).
    If any field name contains invalid characters or is malformed, returns is_valid=False.
    """
    if not vary_val or not isinstance(vary_val, str):
        return True, [], None
    tokens = [t.strip().lower() for t in vary_val.split(",") if t.strip()]
    if not tokens:
        return True, [], None
    if "*" in tokens:
        return False, [], "Vary: * indicates uncacheable response (RFC 7234 / RFC 9111)"
    for t in tokens:
        if not VARY_TOKEN_RE.match(t):
            return False, [], f"Malformed or invalid Vary header field name: '{t}'"
    return True, sorted(list(set(tokens))), None


def compute_vary_hash(
    vary_tokens: Sequence[str],
    headers: Optional[Dict[str, str]],
    sensitive_headers: Optional[FrozenSet[str]] = None,
) -> str:
    """
    Compute deterministic SHA-256 hash of request header values for the specified Vary fields.
    Sensitive headers (cookies, authorization, API keys) are hashed individually with SHA-256
    before incorporation so raw credentials are never persisted in plaintext.
    Header names are matched case-insensitively.
    """
    sensitive_set = sensitive_headers or DEFAULT_SENSITIVE_HEADERS
    hdr_map = {k.lower(): str(v).strip() for k, v in (headers or {}).items()}
    parts = []
    for t in sorted(vary_tokens):
        t_low = t.lower()
        val = hdr_map.get(t_low, "")
        if t_low in sensitive_set:
            val_repr = hashlib.sha256(val.encode("utf-8")).hexdigest() if val else ""
        else:
            val_repr = val
        parts.append(f"{t_low}={val_repr}")
    return hashlib.sha256(";".join(parts).encode("utf-8")).hexdigest()


class SafeHTTPConnection(HTTPConnection):
    """
    HTTP connection verifying all resolved IP addresses and pinning the connection destination
    to prevent DNS rebinding attacks while preserving HTTP Host header and routing.
    """

    dns_resolver: Optional[Callable[[str], List[str]]] = None
    allow_local: bool = False

    def _new_conn(self) -> socket.socket:
        if getattr(self, "proxy", None) or getattr(self, "proxy_config", None):
            raise requests.exceptions.ConnectionError(
                "Unsupported proxy configuration: Horus-Intel requires direct, DNS-pinned connections for SSRF safety."
            )
        resolver = getattr(self, "dns_resolver", None) or default_dns_resolver
        allow_local = getattr(self, "allow_local", False)
        orig_host = self.host
        is_safe, err_or_ips = resolve_and_validate_destination(
            orig_host, allow_local=allow_local, dns_resolver=resolver
        )
        if not is_safe:
            raise requests.exceptions.ConnectionError(
                f"Blocked unsafe destination: {orig_host} ({err_or_ips})"
            )
        pinned_ip = err_or_ips[0] if (isinstance(err_or_ips, list) and err_or_ips) else orig_host
        self.pinned_ip = pinned_ip

        if getattr(self, "server_hostname", None) is None:
            self.server_hostname = orig_host

        try:
            sock = connection.create_connection(
                (pinned_ip, self.port),
                self.timeout,
                source_address=self.source_address,
                socket_options=self.socket_options,
            )
        except socket.gaierror as e:
            raise NameResolutionError(self.host, self, e) from e
        except SocketTimeout as e:
            raise ConnectTimeoutError(
                self,
                f"Connection to {self.host} timed out. (connect timeout={self.timeout})",
            ) from e
        except OSError as e:
            raise NewConnectionError(
                self, f"Failed to establish a new connection: {e}"
            ) from e

        sys.audit("http.client.connect", self, self.host, self.port)
        return sock


class SafeHTTPSConnection(HTTPSConnection):
    """
    HTTPS connection verifying all resolved IP addresses and pinning the connection destination
    to prevent DNS rebinding attacks while preserving TLS SNI and server hostname verification.
    """

    dns_resolver: Optional[Callable[[str], List[str]]] = None
    allow_local: bool = False

    def _new_conn(self) -> socket.socket:
        if getattr(self, "proxy", None) or getattr(self, "proxy_config", None):
            raise requests.exceptions.ConnectionError(
                "Unsupported proxy configuration: Horus-Intel requires direct, DNS-pinned connections for SSRF safety."
            )
        resolver = getattr(self, "dns_resolver", None) or default_dns_resolver
        allow_local = getattr(self, "allow_local", False)
        orig_host = self.host
        is_safe, err_or_ips = resolve_and_validate_destination(
            orig_host, allow_local=allow_local, dns_resolver=resolver
        )
        if not is_safe:
            raise requests.exceptions.ConnectionError(
                f"Blocked unsafe destination: {orig_host} ({err_or_ips})"
            )
        pinned_ip = err_or_ips[0] if (isinstance(err_or_ips, list) and err_or_ips) else orig_host
        self.pinned_ip = pinned_ip

        if getattr(self, "server_hostname", None) is None:
            self.server_hostname = orig_host

        try:
            sock = connection.create_connection(
                (pinned_ip, self.port),
                self.timeout,
                source_address=self.source_address,
                socket_options=self.socket_options,
            )
        except socket.gaierror as e:
            raise NameResolutionError(self.host, self, e) from e
        except SocketTimeout as e:
            raise ConnectTimeoutError(
                self,
                f"Connection to {self.host} timed out. (connect timeout={self.timeout})",
            ) from e
        except OSError as e:
            raise NewConnectionError(
                self, f"Failed to establish a new connection: {e}"
            ) from e

        sys.audit("http.client.connect", self, self.host, self.port)
        return sock


class SafeHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = SafeHTTPConnection

    def _new_conn(self):
        conn = super()._new_conn()
        conn.dns_resolver = getattr(self, "dns_resolver", None)
        conn.allow_local = getattr(self, "allow_local", False)
        return conn


class SafeHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = SafeHTTPSConnection

    def _new_conn(self):
        conn = super()._new_conn()
        conn.dns_resolver = getattr(self, "dns_resolver", None)
        conn.allow_local = getattr(self, "allow_local", False)
        return conn


class SafePoolManager(urllib3.poolmanager.PoolManager):
    def __init__(self, dns_resolver=None, allow_local=False, *args, **kwargs):
        self.dns_resolver = dns_resolver
        self.allow_local = allow_local
        super().__init__(*args, **kwargs)
        self.pool_classes_by_scheme = {
            "http": SafeHTTPConnectionPool,
            "https": SafeHTTPSConnectionPool,
        }

    def _new_pool(self, scheme, host, port, request_context=None):
        pool = super()._new_pool(scheme, host, port, request_context=request_context)
        pool.dns_resolver = self.dns_resolver
        pool.allow_local = self.allow_local
        return pool


class SafeHTTPAdapter(HTTPAdapter):
    """
    Requests HTTPAdapter ensuring DNS-based SSRF protection and DNS-rebinding prevention.
    """

    def __init__(
        self,
        dns_resolver: Optional[Callable[[str], List[str]]] = None,
        allow_local: bool = False,
        sensitive_headers: Optional[Sequence[str]] = None,
        *args,
        **kwargs,
    ) -> None:
        self.dns_resolver = dns_resolver
        self.allow_local = allow_local
        self.sensitive_headers = frozenset(
            set(DEFAULT_SENSITIVE_HEADERS).union(h.strip().lower() for h in (sensitive_headers or []))
        )
        super().__init__(*args, **kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        self.poolmanager = SafePoolManager(
            dns_resolver=self.dns_resolver,
            allow_local=self.allow_local,
            num_pools=connections,
            maxsize=maxsize,
            block=block,
            **pool_kwargs,
        )

    def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):
        if proxies and any(proxies.values()):
            raise requests.exceptions.ConnectionError(
                "Unsupported proxy configuration: Horus-Intel requires direct, DNS-pinned connections for SSRF safety."
            )
        return super().send(request, stream=stream, timeout=timeout, verify=verify, cert=cert, proxies=proxies)


def validate_request_url(
    url: str,
    allow_local: bool = False,
    dns_resolver: Optional[Callable[[str], List[str]]] = None,
) -> Tuple[bool, Optional[str]]:
    """
    Validate target URL against unsafe schemes or disallowed destinations.
    Enforces HTTP/HTTPS scheme and guards against SSRF to private/link-local/metadata endpoints,
    including DNS resolution of hostnames when dns_resolver is configured.
    """
    if not url or not isinstance(url, str):
        return False, "Empty or non-string URL."
    try:
        parsed = urlparse(url.strip())
    except (ValueError, TypeError) as exc:
        return False, f"Malformed URL: {exc}"
    if parsed.scheme.lower() not in ("http", "https"):
        return False, f"Unsafe URL scheme '{parsed.scheme}'; only http and https are allowed."
    host = (parsed.hostname or "").lower()
    if not host:
        return False, "URL missing host authority."

    # Validate destination host authority
    is_safe, err_or_ips = resolve_and_validate_destination(
        host, allow_local=allow_local, dns_resolver=dns_resolver
    )
    if not is_safe:
        return False, f"Blocked unsafe destination: {host} ({err_or_ips})"

    return True, None


def validate_trusted_host_url(
    url: str,
    trusted_hosts: Collection[str],
) -> Tuple[bool, str]:
    """
    Verify a feed/source URL uses HTTPS and targets a host inside `trusted_hosts`.
    Returns `(True, "")` on match or `(False, error_message)`.
    """
    if not url or not isinstance(url, str):
        return False, "Empty or non-string URL."
    try:
        parsed = urlparse(url.strip())
    except (ValueError, TypeError) as exc:
        return False, f"Malformed URL: {exc}"
    if parsed.scheme.lower() != "https":
        return False, f"Blocked untrusted feed URL scheme (HTTPS required): {url}"
    host = (parsed.hostname or "").strip().lower()
    allowed = {str(h).strip().lower() for h in trusted_hosts if str(h).strip()}
    if not host or host not in allowed:
        return False, f"Blocked untrusted feed host: {host or '<empty>'}"
    return True, ""


class FetchResult:
    """
    Result of a cached or fetched HTTP request.
    Behaves as a 3-tuple `(status_code, text, from_cache)` for full backward compatibility,
    while exposing rich properties for conditional requests, retries, and cache metadata.
    """

    def __init__(
        self,
        status_code: int,
        text: str,
        from_cache: bool,
        is_304: bool = False,
        etag: Optional[str] = None,
        last_modified: Optional[str] = None,
        cached_at: Optional[str] = None,
        expires_at: Optional[str] = None,
        error: Optional[str] = None,
        retries: int = 0,
        headers: Optional[Dict[str, str]] = None,
        content_hash: Optional[str] = None,
        is_deferred: bool = False,
        retry_after_delay: Optional[float] = None,
        retry_eligible_at: Optional[str] = None,
    ) -> None:
        self.status_code = status_code
        self.text = text
        self.from_cache = from_cache
        self.is_304 = is_304
        self.etag = etag
        self.last_modified = last_modified
        self.cached_at = cached_at
        self.expires_at = expires_at
        self.error = error
        self.retries = retries
        self.headers: Dict[str, str] = dict(headers or {})
        self.content_hash = content_hash or hashlib.sha256(text.encode("utf-8")).hexdigest()
        self.is_deferred = is_deferred
        self.retry_after_delay = retry_after_delay
        self.retry_eligible_at = retry_eligible_at

    def __iter__(self):
        return iter((self.status_code, self.text, self.from_cache))

    def __getitem__(self, idx: int):
        return (self.status_code, self.text, self.from_cache)[idx]

    def __len__(self) -> int:
        return 3

    def __eq__(self, other: Any) -> bool:
        if isinstance(other, tuple) and len(other) == 3:
            return (self.status_code, self.text, self.from_cache) == other
        if isinstance(other, FetchResult):
            return (
                self.status_code == other.status_code
                and self.text == other.text
                and self.from_cache == other.from_cache
                and self.is_304 == other.is_304
            )
        return False

    def __repr__(self) -> str:
        return (
            f"FetchResult(status_code={self.status_code}, "
            f"text_len={len(self.text)}, from_cache={self.from_cache}, "
            f"is_304={self.is_304}, retries={self.retries})"
        )


class RateLimiter:
    """
    Source and host-specific request rate limiter.
    Ensures safe interval between consecutive requests to external threat intel APIs.
    """

    def __init__(
        self,
        host_limits: Optional[Dict[str, float]] = None,
        sleep_fn: Optional[Callable[[float], None]] = None,
        nvd_api_key: Optional[str] = None,
    ) -> None:
        self.sleep_fn: Callable[[float], None] = sleep_fn if sleep_fn is not None else time.sleep
        self.host_limits: Dict[str, float] = dict(DEFAULT_HOST_RATE_LIMITS)
        if host_limits:
            self.host_limits.update(host_limits)

        # Configure NVD rate limit: 0.6s with key, 6.0s without key
        key = nvd_api_key if nvd_api_key is not None else os.environ.get("NVD_API_KEY", "").strip()
        if key:
            self.host_limits["services.nvd.nist.gov"] = 0.6
        else:
            self.host_limits["services.nvd.nist.gov"] = 6.0

        self._last_call: Dict[str, float] = {}
        self._lock = threading.Lock()

    def set_host_limit(self, host: str, min_gap_seconds: float) -> None:
        with self._lock:
            self.host_limits[host.lower()] = max(0.0, min_gap_seconds)

    def acquire(self, url_or_host: str) -> float:
        """
        Enforce rate limit for the target URL or host.
        Invokes sleep_fn if elapsed time is less than configured minimum gap.
        Returns the duration waited in seconds.
        """
        if "://" in url_or_host:
            host = (urlparse(url_or_host).hostname or "").lower()
        else:
            host = url_or_host.lower().strip()

        min_gap = self.host_limits.get(host, 0.0)
        if min_gap <= 0.0:
            return 0.0

        with self._lock:
            last_ts = self._last_call.get(host, 0.0)
            now = time.monotonic()
            elapsed = now - last_ts
            wait_time = 0.0
            if elapsed < min_gap:
                wait_time = min_gap - elapsed
                self.sleep_fn(wait_time)
                now = time.monotonic()
            self._last_call[host] = now
            return wait_time


@dataclass
class SourceSyncMetrics:
    """
    Granular operational synchronization metrics for a single threat intelligence source.
    Covers request distribution, caching, retries, record deltas, and execution duration.
    """

    source_id: str
    start_time: str = ""
    end_time: str = ""
    duration_seconds: float = 0.0
    request_count: int = 0
    successful_requests: int = 0
    failed_requests: int = 0
    retry_count: int = 0
    http_status_distribution: Dict[int, int] = field(default_factory=dict)
    cache_hits: int = 0
    cache_misses: int = 0
    conditional_requests: int = 0
    http_304_count: int = 0
    new_records: int = 0
    unchanged_records: int = 0
    rejected_records: int = 0
    status: str = "PENDING"  # SUCCESS, SUCCESS_NO_NEW_DATA, CACHE_REUSE, PARTIAL_SUCCESS, FAILED
    error_message: Optional[str] = None
    notes: List[str] = field(default_factory=list)

    def record_request(
        self,
        status_code: int,
        from_cache: bool,
        is_304: bool = False,
        is_conditional: bool = False,
        retries: int = 0,
        error: Optional[str] = None,
    ) -> None:
        self.request_count += 1
        self.retry_count += retries
        self.http_status_distribution[status_code] = (
            self.http_status_distribution.get(status_code, 0) + 1
        )
        if from_cache:
            self.cache_hits += 1
        else:
            self.cache_misses += 1
        if is_conditional:
            self.conditional_requests += 1
        if is_304:
            self.http_304_count += 1
        if 200 <= status_code < 400:
            self.successful_requests += 1
        else:
            self.failed_requests += 1
        if error:
            self.notes.append(error)

    def finalize(
        self,
        new_records: int = 0,
        unchanged_records: int = 0,
        rejected_records: int = 0,
        explicit_status: Optional[str] = None,
        error: Optional[str] = None,
    ) -> None:
        self.new_records += new_records
        self.unchanged_records += unchanged_records
        self.rejected_records += rejected_records
        if error:
            self.error_message = error
            self.notes.append(error)
        now = dt.datetime.now(dt.timezone.utc)
        self.end_time = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        if self.start_time:
            try:
                st = dt.datetime.fromisoformat(self.start_time.replace("Z", "+00:00"))
                self.duration_seconds = max(0.0, (now - st).total_seconds())
            except (ValueError, TypeError, OverflowError):
                pass

        if explicit_status:
            self.status = explicit_status
        elif self.status == "DEFERRED":
            pass  # Preserve DEFERRED status unless explicitly overridden
        elif self.error_message or (self.failed_requests > 0 and self.successful_requests == 0):
            self.status = "FAILED"
        elif self.failed_requests > 0 and self.successful_requests > 0:
            self.status = "PARTIAL_SUCCESS"
        elif self.cache_hits > 0 and self.cache_misses == 0 and self.new_records == 0:
            self.status = "CACHE_REUSE"
        elif self.http_304_count > 0 and self.new_records == 0:
            self.status = "CACHE_REUSE"
        elif self.new_records == 0:
            self.status = "SUCCESS_NO_NEW_DATA"
        else:
            self.status = "SUCCESS"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_id": self.source_id,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration_seconds": round(self.duration_seconds, 3),
            "request_count": self.request_count,
            "successful_requests": self.successful_requests,
            "failed_requests": self.failed_requests,
            "retry_count": self.retry_count,
            "http_status_distribution": dict(self.http_status_distribution),
            "cache_hits": self.cache_hits,
            "cache_misses": self.cache_misses,
            "conditional_requests": self.conditional_requests,
            "http_304_count": self.http_304_count,
            "new_records": self.new_records,
            "unchanged_records": self.unchanged_records,
            "rejected_records": self.rejected_records,
            "status": self.status,
            "error_message": self.error_message,
            "notes": list(self.notes),
        }


@dataclass
class SyncRunSummary:
    """
    High-level operational summary of a complete synchronization cycle across all collectors.
    """

    run_timestamp: str = ""
    start_time: str = ""
    end_time: str = ""
    duration_seconds: float = 0.0
    sources: Dict[str, SourceSyncMetrics] = field(default_factory=dict)
    total_new_articles: int = 0
    total_new_cves: int = 0
    total_new_indicators: int = 0
    overall_status: str = "PENDING"  # SUCCESS, SUCCESS_NO_NEW_DATA, CACHE_REUSE, PARTIAL_SUCCESS, FAILED
    error_summary: List[str] = field(default_factory=list)

    def add_source_metrics(self, m: SourceSyncMetrics) -> None:
        self.sources[m.source_id] = m

    def finalize(
        self,
        new_articles: int = 0,
        new_cves: int = 0,
        new_indicators: int = 0,
        errors: Optional[Sequence[str]] = None,
    ) -> None:
        self.total_new_articles = new_articles
        self.total_new_cves = new_cves
        self.total_new_indicators = new_indicators
        if errors:
            self.error_summary.extend(errors)
        now = dt.datetime.now(dt.timezone.utc)
        self.end_time = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        if self.start_time:
            try:
                st = dt.datetime.fromisoformat(self.start_time.replace("Z", "+00:00"))
                self.duration_seconds = max(0.0, (now - st).total_seconds())
            except (ValueError, TypeError, OverflowError):
                pass

        # Determine overall synchronization status
        source_statuses = [m.status for m in self.sources.values()]
        if not source_statuses:
            self.overall_status = "SUCCESS_NO_NEW_DATA" if not self.error_summary else "FAILED"
        elif all(s == "FAILED" for s in source_statuses):
            self.overall_status = "FAILED"
        elif all(s in ("FAILED", "DEFERRED") for s in source_statuses):
            self.overall_status = "FAILED"
        elif any(s in ("FAILED", "DEFERRED") for s in source_statuses):
            self.overall_status = "PARTIAL_SUCCESS"
        elif any(s == "SUCCESS" for s in source_statuses):
            self.overall_status = "SUCCESS"
        elif any(s == "CACHE_REUSE" for s in source_statuses):
            self.overall_status = "CACHE_REUSE"
        else:
            self.overall_status = "SUCCESS_NO_NEW_DATA"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "run_timestamp": self.run_timestamp,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration_seconds": round(self.duration_seconds, 3),
            "overall_status": self.overall_status,
            "total_new_articles": self.total_new_articles,
            "total_new_cves": self.total_new_cves,
            "total_new_indicators": self.total_new_indicators,
            "error_summary": list(self.error_summary),
            "sources": {k: v.to_dict() for k, v in self.sources.items()},
        }

    def format_console_report(self) -> str:
        lines = [
            f"=== Horus-Intel Synchronization Summary [{self.overall_status}] ===",
            f"Run Timestamp: {self.run_timestamp} | Duration: {self.duration_seconds:.2f}s",
            f"Deltas: +{self.total_new_articles} articles, +{self.total_new_cves} CVEs, +{self.total_new_indicators} indicators",
            "Source Breakdown:",
        ]
        for src_id, m in sorted(self.sources.items()):
            lines.append(
                f"  [{m.status:<18}] {src_id:<22} | reqs={m.request_count} (hits={m.cache_hits}, 304={m.http_304_count}, retries={m.retry_count}) | +{m.new_records} new, {m.unchanged_records} unchanged | {m.duration_seconds:.2f}s"
            )
        if self.error_summary:
            lines.append("Errors / Feed Notes:")
            for err in self.error_summary:
                lines.append(f"  ⚠ {err}")
        return "\n".join(lines)


_CONN_LOCKS: Dict[int, threading.RLock] = {}
_CONN_LOCKS_MUTEX = threading.Lock()


def _get_connection_lock(conn: sqlite3.Connection) -> threading.RLock:
    """Return a process-wide shared reentrant lock for the given sqlite3 connection."""
    with _CONN_LOCKS_MUTEX:
        cid = id(conn)
        if cid not in _CONN_LOCKS:
            _CONN_LOCKS[cid] = threading.RLock()
        return _CONN_LOCKS[cid]


def get_source_sync_telemetry(
    conn: sqlite3.Connection,
    source_id: str,
) -> Dict[str, Any]:
    """
    Return synchronization telemetry for source_id, distinguishing
    the last successful synchronization from the last attempted synchronization.
    Reuses sync_runs JSON telemetry without requiring schema alterations.
    """
    cur = conn.cursor()
    last_successful = None
    try:
        row = cur.execute("SELECT last_synced_at FROM sources WHERE id = ?", (source_id,)).fetchone()
        if row:
            last_successful = row[0]
    except sqlite3.OperationalError:
        pass

    last_attempted = None
    last_status = None
    last_error = None
    try:
        runs = cur.execute(
            "SELECT run_timestamp, notes FROM sync_runs ORDER BY id DESC LIMIT 50"
        ).fetchall()
        for run_ts, notes in runs:
            if not notes or not notes.strip().startswith("{"):
                continue
            try:
                data = json.loads(notes)
                srcs = data.get("sources", {})
                if source_id in srcs:
                    sm = srcs[source_id]
                    last_attempted = sm.get("start_time") or sm.get("end_time") or run_ts
                    last_status = sm.get("status")
                    last_error = sm.get("error_message")
                    break
            except (requests.RequestException, OSError, ValueError, TypeError):
                continue
    except sqlite3.OperationalError:
        pass

    return {
        "source_id": source_id,
        "last_successful_sync_at": last_successful,
        "last_attempted_sync_at": last_attempted or last_successful,
        "last_status": last_status,
        "last_error": last_error,
    }


def _close_response_safely(resp: Any) -> None:
    """Close a streamed `requests.Response` or mock object without raising."""
    if resp is not None and hasattr(resp, "close"):
        try:
            resp.close()
        except (OSError, ValueError, TypeError, AttributeError):
            pass


def _should_use_stream_iter(resp: Any) -> bool:
    """
    Return True when `resp.iter_content` is a real streaming method (not a synthetic
    `requests.Response` with `raw=None` or an unconfigured `unittest.mock` attribute).
    """
    iter_fn = getattr(resp, "iter_content", None)
    if not callable(iter_fn):
        return False
    if isinstance(resp, requests.Response):
        return getattr(resp, "raw", None) is not None
    mod = getattr(type(iter_fn), "__module__", "")
    if mod.startswith("unittest.mock"):
        if getattr(iter_fn, "side_effect", None) is not None:
            return True
        rv = getattr(iter_fn, "return_value", None)
        if rv is not None and not getattr(type(rv), "__module__", "").startswith("unittest.mock"):
            return True
        return False
    return True


def _read_bounded_response_text(resp: Any, max_bytes: int) -> Tuple[Optional[str], Optional[str]]:
    """
    Read response text while enforcing `max_bytes` incrementally on chunked streams
    before full payload buffering in memory, closing the response cleanly.
    """
    hdrs = getattr(resp, "headers", None)
    cl_hdr = hdrs.get("Content-Length") if hdrs else None
    if cl_hdr:
        try:
            if int(cl_hdr) > max_bytes:
                _close_response_safely(resp)
                return None, f"Response Content-Length ({cl_hdr} bytes) exceeds max_response_bytes ({max_bytes})"
        except (TypeError, ValueError):
            pass

    if _should_use_stream_iter(resp):
        chunks: List[bytes] = []
        total_bytes = 0
        try:
            for chunk in resp.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                chunk_b = chunk.encode("utf-8", errors="replace") if isinstance(chunk, str) else bytes(chunk)
                total_bytes += len(chunk_b)
                if total_bytes > max_bytes:
                    _close_response_safely(resp)
                    return None, f"Response body exceeds max_response_bytes ({max_bytes})"
                chunks.append(chunk_b)
        finally:
            _close_response_safely(resp)
        enc_raw = getattr(resp, "encoding", None)
        enc = enc_raw if isinstance(enc_raw, str) and enc_raw.strip() else "utf-8"
        return b"".join(chunks).decode(enc, errors="replace"), None

    try:
        body_text = resp.text
    finally:
        _close_response_safely(resp)
    if isinstance(body_text, str):
        if len(body_text.encode("utf-8", errors="replace")) > max_bytes:
            return None, f"Response body exceeds max_response_bytes ({max_bytes})"
        return body_text, None
    return str(body_text or ""), None


class CachedHttpClient:
    """
    HTTP client backed by the SQLite `http_cache` table.
    Provides persistent local response caching, conditional requests (ETag / Last-Modified),
    bounded exponential backoff retries, source rate-limiting, and failure isolation.
    """

    def __init__(
        self,
        conn: sqlite3.Connection,
        timeout: Union[float, Tuple[float, float]] = 20,
        user_agent: str = DEFAULT_USER_AGENT,
        max_retries: int = 3,
        backoff_factor: float = 0.5,
        max_backoff: float = 10.0,
        max_retry_after_wait: float = 60.0,
        rate_limiter: Optional[RateLimiter] = None,
        sleep_fn: Optional[Callable[[float], None]] = None,
        session: Optional[requests.Session] = None,
        dns_resolver: Optional[Callable[[str], List[str]]] = None,
        allow_local: bool = False,
        custom_sensitive_headers: Optional[Sequence[str]] = None,
        source_auth_headers: Optional[Dict[str, Sequence[str]]] = None,
        trusted_hosts: Optional[Collection[str]] = None,
        trusted_egress_proxy: Optional[str] = None,
        ca_bundle: Optional[Union[str, bool]] = None,
        client_cert: Optional[Union[str, Tuple[str, str]]] = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        self.conn = conn
        self.timeout = timeout
        self.max_retries = max(0, int(max_retries))
        self.backoff_factor = float(backoff_factor)
        self.max_backoff = float(max_backoff)
        self.max_retry_after_wait = float(max_retry_after_wait)
        self.rate_limiter = rate_limiter or RateLimiter(sleep_fn=sleep_fn)
        self.sleep_fn = sleep_fn if sleep_fn is not None else self.rate_limiter.sleep_fn
        self.dns_resolver = dns_resolver
        self.allow_local = allow_local
        self.max_response_bytes = max(1024, int(max_response_bytes))
        self.trusted_hosts: Optional[FrozenSet[str]] = (
            frozenset(str(h).strip().lower() for h in trusted_hosts if str(h).strip())
            if trusted_hosts is not None
            else None
        )
        eff_proxy = (
            trusted_egress_proxy
            if trusted_egress_proxy is not None
            else os.environ.get("HORUS_TRUSTED_EGRESS_PROXY", "")
        ).strip() or None
        self.trusted_egress_proxy: Optional[str] = eff_proxy

        eff_ca: Optional[Union[str, bool]] = ca_bundle
        if eff_ca is None:
            env_ca = os.environ.get("HORUS_CA_BUNDLE", "").strip()
            if env_ca:
                eff_ca = env_ca
        self.ca_bundle = eff_ca

        eff_cert = client_cert
        if eff_cert is None:
            env_cert = os.environ.get("HORUS_CLIENT_CERT", "").strip()
            env_key = os.environ.get("HORUS_CLIENT_KEY", "").strip()
            if env_cert and env_key:
                eff_cert = (env_cert, env_key)
            elif env_cert:
                eff_cert = env_cert
        self.client_cert = eff_cert

        self.custom_sensitive_headers: List[str] = [
            h.strip().lower() for h in (custom_sensitive_headers or [])
        ]
        self.source_auth_headers: Dict[str, List[str]] = {
            k: [h.strip().lower() for h in v]
            for k, v in (source_auth_headers or {}).items()
        }

        self._owns_session: bool = session is None
        if session is None:
            self.session = requests.Session()
            self.session.trust_env = False
            self.session.headers.update({"User-Agent": user_agent})
            if self.ca_bundle is not None:
                self.session.verify = self.ca_bundle
            if self.client_cert is not None:
                self.session.cert = self.client_cert
            if self.trusted_egress_proxy:
                proxy_adapter = HTTPAdapter(max_retries=Retry(total=0))
                self.session.mount("https://", proxy_adapter)
                self.session.mount("http://", proxy_adapter)
                self.session.proxies = {
                    "http": self.trusted_egress_proxy,
                    "https": self.trusted_egress_proxy,
                }
            else:
                adapter = SafeHTTPAdapter(
                    dns_resolver=dns_resolver,
                    allow_local=allow_local,
                    sensitive_headers=self.custom_sensitive_headers,
                    max_retries=Retry(total=0),
                )
                self.session.mount("https://", adapter)
                self.session.mount("http://", adapter)
        else:
            self.session = session
            if self.ca_bundle is not None:
                self.session.verify = self.ca_bundle
            if self.client_cert is not None:
                self.session.cert = self.client_cert
            if not getattr(self.session, "headers", None):
                pass
            elif "User-Agent" not in self.session.headers:
                self.session.headers["User-Agent"] = user_agent

        self._lock = _get_connection_lock(conn)
        self._ensure_cache_table()

    def close(self) -> None:
        """Close the underlying requests.Session if owned by this client."""
        if self._owns_session and hasattr(self.session, "close"):
            self.session.close()

    def __enter__(self) -> "CachedHttpClient":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def get_sensitive_headers(
        self,
        source_id: Optional[str] = None,
        custom_headers: Optional[Sequence[str]] = None,
    ) -> FrozenSet[str]:
        headers = set(DEFAULT_SENSITIVE_HEADERS)
        for h in self.custom_sensitive_headers:
            headers.add(h)
        if self.source_auth_headers and source_id and source_id in self.source_auth_headers:
            for h in self.source_auth_headers[source_id]:
                headers.add(h)
        if custom_headers:
            for h in custom_headers:
                headers.add(h.strip().lower())
        return frozenset(headers)

    def _ensure_cache_table(self) -> None:
        with self._lock, self.conn:
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS http_cache (
                    cache_key TEXT PRIMARY KEY NOT NULL,
                    url TEXT NOT NULL,
                    method TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    etag TEXT,
                    last_modified TEXT,
                    response_body TEXT NOT NULL,
                    fetched_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    vary_headers TEXT,
                    vary_input_hash TEXT,
                    retry_eligible_at TEXT,
                    is_deferred INTEGER DEFAULT 0
                )
                """
            )
            existing_cols = {
                r[1] for r in self.conn.execute("PRAGMA table_info(http_cache)").fetchall()
            }
            for col, col_def in [
                ("vary_headers", "TEXT"),
                ("vary_input_hash", "TEXT"),
                ("retry_eligible_at", "TEXT"),
                ("is_deferred", "INTEGER DEFAULT 0"),
            ]:
                if col not in existing_cols:
                    self.conn.execute(f"ALTER TABLE http_cache ADD COLUMN {col} {col_def}")

    def _make_key(
        self_or_cls,
        method: str,
        url: str,
        body: Optional[str] = None,
        source_id: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        vary_input_hash: Optional[str] = None,
        custom_sensitive_headers: Optional[Sequence[str]] = None,
    ) -> str:
        """
        Deterministic cache key based on request method, canonical URL, body, source_id,
        representation headers (Accept, Accept-Encoding, Accept-Language), auth context fingerprint,
        and secondary Vary input hash. Never persists or logs raw authentication secrets or credentials.
        """
        rep_str = ""
        auth_fp = "public"
        if isinstance(self_or_cls, CachedHttpClient):
            sensitive_set = self_or_cls.get_sensitive_headers(source_id, custom_sensitive_headers)
        else:
            sensitive_set = set(DEFAULT_SENSITIVE_HEADERS)
            if custom_sensitive_headers:
                for h in custom_sensitive_headers:
                    sensitive_set.add(h.strip().lower())

        if headers:
            # Representation headers affecting payload representation
            rep_parts = [
                f"{k.lower()}={str(v).strip().lower()}"
                for k, v in sorted(headers.items())
                if k.lower() in ("accept", "accept-encoding", "accept-language")
            ]
            rep_str = ";".join(rep_parts)

            # Authentication headers hashed into one-way SHA-256 fingerprint; secrets never stored
            auth_parts = [
                f"{k.lower()}={str(v).strip()}"
                for k, v in sorted(headers.items())
                if k.lower() in sensitive_set
            ]
            if auth_parts:
                auth_fp = hashlib.sha256(";".join(auth_parts).encode("utf-8")).hexdigest()[:16]

        vh = vary_input_hash or "none"
        raw = f"{method.upper()}:{url.strip()}:{body or ''}:{source_id or ''}:{rep_str}:{auth_fp}:{vh}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def cleanup_expired_cache(self, max_age_days: Optional[int] = None) -> int:
        """
        Remove expired cache records or records older than max_age_days.
        Returns the number of rows deleted.
        """
        now = dt.datetime.now(dt.timezone.utc)
        now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        deleted = 0
        with self._lock, self.conn:
            cur = self.conn.cursor()
            if max_age_days is not None and max_age_days > 0:
                cutoff = (now - dt.timedelta(days=max_age_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
                cur.execute(
                    "DELETE FROM http_cache WHERE expires_at < ? OR fetched_at < ?",
                    (now_iso, cutoff),
                )
            else:
                cur.execute("DELETE FROM http_cache WHERE expires_at < ?", (now_iso,))
            deleted = cur.rowcount
        return deleted

    def clear_cache_for_url(
        self,
        url: str,
        method: str = "GET",
        source_id: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> bool:
        """Explicitly evict a cached entry or all entries for a given URL."""
        with self._lock, self.conn:
            cur = self.conn.cursor()
            if headers is not None:
                cache_key = self._make_key(method, url, source_id=source_id, headers=headers)
                cur.execute("DELETE FROM http_cache WHERE cache_key = ?", (cache_key,))
            else:
                cur.execute("DELETE FROM http_cache WHERE url = ? AND method = ?", (url.strip(), method.upper()))
            return cur.rowcount > 0

    def record_source_sync_completed(
        self, source_id: str, timestamp_iso: Optional[str] = None
    ) -> None:
        """Update last_synced_at timestamp in sources table."""
        ts = timestamp_iso or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            with self._lock, self.conn:
                self.conn.execute(
                    "UPDATE sources SET last_synced_at = ? WHERE id = ?",
                    (ts, source_id),
                )
        except sqlite3.OperationalError:
            pass

    def get_source_sync_telemetry(self, source_id: str) -> Dict[str, Any]:
        """
        Return synchronization telemetry for source_id, distinguishing
        the last successful synchronization from the last attempted synchronization.
        """
        return get_source_sync_telemetry(self.conn, source_id)

    def get_cached_or_fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        json_payload: Optional[Dict[str, Any]] = None,
        data_payload: Optional[Dict[str, Any]] = None,
        ttl_seconds: int = 3600,
        force_refresh: bool = False,
        source_id: Optional[str] = None,
        metrics: Optional[SourceSyncMetrics] = None,
        max_retries: Optional[int] = None,
        timeout: Optional[Union[float, Tuple[float, float]]] = None,
        allow_local: Optional[bool] = None,
        dns_resolver: Optional[Callable[[str], List[str]]] = None,
        custom_sensitive_headers: Optional[Sequence[str]] = None,
        trusted_hosts: Optional[Collection[str]] = None,
        max_response_bytes: Optional[int] = None,
    ) -> FetchResult:
        """
        Return FetchResult (which unpacks to (status_code, text, from_cache)).
        Uses persistent SQLite cache by TTL with dynamic Vary support;
        performs conditional requests (ETag / If-Modified-Since);
        strips sensitive credentials on cross-origin redirects;
        validates DNS destinations and guards against SSRF / rebinding;
        supports explicit enterprise forward proxy (`trusted_egress_proxy`) + custom CA + mTLS;
        enforces bounded streaming response byte limits (`max_response_bytes`);
        persists deferred Retry-After states across restarts;
        applies bounded exponential backoff on transient errors and respects Retry-After on 429.
        """
        # Fail closed for untrusted/implicit proxy configurations unless `trusted_egress_proxy` is explicitly set
        session_proxies = getattr(self.session, "proxies", None) or {}
        if any(session_proxies.values()) and not self.trusted_egress_proxy:
            raise requests.exceptions.ConnectionError(
                "Unsupported proxy configuration: Horus-Intel requires direct, DNS-pinned connections for SSRF safety."
            )
        eff_max_bytes = max(1024, int(max_response_bytes if max_response_bytes is not None else self.max_response_bytes))

        effective_allow_local = allow_local if allow_local is not None else self.allow_local
        effective_resolver = dns_resolver if dns_resolver is not None else self.dns_resolver
        effective_trusted_hosts: Optional[FrozenSet[str]] = (
            frozenset(str(h).strip().lower() for h in trusted_hosts if str(h).strip())
            if trusted_hosts is not None
            else self.trusted_hosts
        )

        # 1. URL Safety Check & Optional Runtime Trusted Feed Host Allowlist
        if effective_trusted_hosts is not None:
            ok_host, host_err = validate_trusted_host_url(url, effective_trusted_hosts)
            if not ok_host:
                if metrics:
                    metrics.record_request(status_code=0, from_cache=False, error=host_err)
                return FetchResult(
                    status_code=0,
                    text="",
                    from_cache=False,
                    error=host_err,
                )

        is_safe, url_err = validate_request_url(
            url, allow_local=effective_allow_local, dns_resolver=effective_resolver
        )
        if not is_safe:
            if metrics:
                metrics.record_request(status_code=0, from_cache=False, error=url_err)
            return FetchResult(
                status_code=0,
                text="",
                from_cache=False,
                error=url_err,
            )

        req_headers: Dict[str, str] = dict(headers or {})
        body_key = (
            json.dumps(json_payload, sort_keys=True)
            if json_payload
            else (json.dumps(data_payload, sort_keys=True) if data_payload else "")
        )
        now = dt.datetime.now(dt.timezone.utc)
        now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")

        # 2. Check for Deferred Request State (Survives application restart)
        deferred_row = None
        with self._lock:
            cur = self.conn.cursor()
            deferred_row = cur.execute(
                """
                SELECT cache_key, status_code, response_body, fetched_at, expires_at, retry_eligible_at
                FROM http_cache
                WHERE url = ? AND method = ? AND (is_deferred = 1 OR status_code = 429)
                """,
                (url.strip(), method.upper()),
            ).fetchone()

        if deferred_row and not force_refresh:
            _, d_status, d_body, d_fetched, d_expires, d_eligible = deferred_row
            eligible_ts = d_eligible or d_expires
            if eligible_ts and eligible_ts > now_iso:
                # Still within deferred window: DO NOT contact upstream prematurely!
                defer_err = (
                    f"HTTP 429 Rate Limit: request deferred until {eligible_ts} "
                    f"(retry window not elapsed; surviving process restart)"
                )
                if metrics:
                    metrics.record_request(
                        status_code=429,
                        from_cache=True,
                        retries=0,
                        error=defer_err,
                    )
                    metrics.status = "DEFERRED"
                return FetchResult(
                    status_code=429,
                    text=str(d_body or ""),
                    from_cache=True,
                    is_deferred=True,
                    retry_eligible_at=eligible_ts,
                    error=defer_err,
                    retries=0,
                )
            # If eligible_ts <= now_iso, deferral window has expired; eligible to retry!

        # 3. Check for Cached HTTP 200/304 Responses with Dynamic Vary Matching
        candidate_rows: List[Tuple[Any, ...]] = []
        with self._lock:
            cur = self.conn.cursor()
            candidate_rows = cur.execute(
                """
                SELECT cache_key, status_code, etag, last_modified, response_body, fetched_at, expires_at,
                       vary_headers, vary_input_hash
                FROM http_cache
                WHERE url = ? AND method = ? AND (is_deferred = 0 OR is_deferred IS NULL) AND status_code != 429
                """,
                (url.strip(), method.upper()),
            ).fetchall()

        matching_row: Optional[Tuple[Any, ...]] = None
        if candidate_rows:
            for cand in candidate_rows:
                c_key, c_status, c_etag, c_last_mod, c_body, c_fetched, c_exp, c_vary_hdrs, c_vary_hash = cand
                if c_vary_hdrs:
                    is_valid_v, v_tokens, _ = parse_vary_header(c_vary_hdrs)
                    if not is_valid_v:
                        continue
                    incoming_vary_hash = compute_vary_hash(v_tokens, req_headers, self.get_sensitive_headers(source_id, custom_sensitive_headers))
                    if incoming_vary_hash != c_vary_hash:
                        continue
                    exp_key = self._make_key(
                        method,
                        url,
                        body_key,
                        source_id,
                        headers=req_headers,
                        vary_input_hash=incoming_vary_hash,
                        custom_sensitive_headers=custom_sensitive_headers,
                    )
                    if c_key == exp_key:
                        matching_row = cand
                        break
                else:
                    exp_key = self._make_key(
                        method,
                        url,
                        body_key,
                        source_id,
                        headers=req_headers,
                        custom_sensitive_headers=custom_sensitive_headers,
                    )
                    if c_key == exp_key:
                        matching_row = cand
                        break

        if matching_row and not force_refresh:
            c_key, c_status, c_etag, c_last_mod, c_body, c_fetched, c_exp, _, _ = matching_row
            if c_exp and c_exp > now_iso:
                # Valid unexpired cache hit
                if metrics:
                    metrics.record_request(
                        status_code=int(c_status) if c_status is not None else 200,
                        from_cache=True,
                        is_304=False,
                        is_conditional=False,
                    )
                return FetchResult(
                    status_code=int(c_status) if c_status is not None else 200,
                    text=str(c_body) if c_body is not None else "",
                    from_cache=True,
                    is_304=False,
                    etag=c_etag,
                    last_modified=c_last_mod,
                    cached_at=c_fetched,
                    expires_at=c_exp,
                )

        # 4. Setup Conditional Request Headers if cached record exists
        is_conditional = False
        if matching_row and method.upper() == "GET":
            c_etag = matching_row[2]
            c_last_mod = matching_row[3]
            if c_etag:
                req_headers["If-None-Match"] = str(c_etag)
                is_conditional = True
            if c_last_mod:
                req_headers["If-Modified-Since"] = str(c_last_mod)
                is_conditional = True

        # 5. Enforce Rate Limiting
        self.rate_limiter.acquire(url)

        # 6. Execute Request with Bounded Exponential Backoff Retries & Cross-Origin Redirect Header Stripping
        limit_retries = max_retries if max_retries is not None else self.max_retries
        req_timeout = timeout if timeout is not None else self.timeout

        attempt = 0
        last_error: Optional[str] = None

        initial_origin = get_url_origin(url)
        sensitive_set = self.get_sensitive_headers(source_id=source_id, custom_headers=custom_sensitive_headers)

        while attempt <= limit_retries:
            try:
                # Execute request with redirect hop tracking & SSRF validation at every hop
                current_target = url
                redirect_hops = 0
                max_hops = 5
                resp = None
                is_cross_origin = False

                while True:
                    is_safe_hop, hop_err = validate_request_url(
                        current_target, allow_local=effective_allow_local, dns_resolver=effective_resolver
                    )
                    if not is_safe_hop:
                        err_msg = (
                            f"Blocked unsafe redirect destination: {current_target} ({hop_err})"
                            if redirect_hops > 0
                            else (hop_err or f"Blocked unsafe destination: {current_target}")
                        )
                        if metrics:
                            metrics.record_request(status_code=0, from_cache=False, retries=attempt, error=err_msg)
                        return FetchResult(status_code=0, text="", from_cache=False, error=err_msg, retries=attempt)

                    if effective_trusted_hosts is not None:
                        ok_hop_host, hop_host_err = validate_trusted_host_url(
                            current_target, effective_trusted_hosts
                        )
                        if not ok_hop_host:
                            err_msg = (
                                f"Blocked unsafe redirect destination: {current_target} ({hop_host_err})"
                                if redirect_hops > 0
                                else hop_host_err
                            )
                            if metrics:
                                metrics.record_request(status_code=0, from_cache=False, retries=attempt, error=err_msg)
                            return FetchResult(status_code=0, text="", from_cache=False, error=err_msg, retries=attempt)

                    current_origin = get_url_origin(current_target)
                    if redirect_hops > 0 and (current_origin != initial_origin or is_cross_origin):
                        is_cross_origin = True

                    saved_cookies = getattr(self.session, "cookies", None)
                    saved_auth = getattr(self.session, "auth", None)

                    if is_cross_origin:
                        req_headers = {
                            k: v for k, v in req_headers.items() if k.lower() not in sensitive_set
                        }
                        if hasattr(self.session, "headers"):
                            try:
                                for k in self.session.headers:
                                    if str(k).lower() in sensitive_set:
                                        req_headers[k] = None
                            except (ValueError, TypeError):
                                pass

                    try:
                        if is_cross_origin:
                            if saved_cookies is not None:
                                self.session.cookies = requests.cookies.RequestsCookieJar()
                            if saved_auth is not None:
                                self.session.auth = None

                        if method.upper() == "POST":
                            resp = self.session.post(
                                current_target,
                                headers=req_headers,
                                json=json_payload if redirect_hops == 0 else None,
                                data=data_payload if redirect_hops == 0 else None,
                                timeout=req_timeout,
                                allow_redirects=False,
                                stream=True,
                            )
                        else:
                            resp = self.session.get(
                                current_target,
                                headers=req_headers,
                                timeout=req_timeout,
                                allow_redirects=False,
                                stream=True,
                            )
                    finally:
                        if is_cross_origin:
                            if saved_cookies is not None:
                                self.session.cookies = saved_cookies
                            if saved_auth is not None:
                                self.session.auth = saved_auth

                    # Check for redirect status codes (301, 302, 303, 307, 308)
                    loc = resp.headers.get("Location") if (resp and resp.headers) else None
                    if loc and resp.status_code in (301, 302, 303, 307, 308):
                        _close_response_safely(resp)
                        redirect_hops += 1
                        if redirect_hops > max_hops:
                            err_msg = f"Too many redirects ({redirect_hops})"
                            if metrics:
                                metrics.record_request(status_code=0, from_cache=False, retries=attempt, error=err_msg)
                            return FetchResult(status_code=0, text="", from_cache=False, error=err_msg, retries=attempt)
                        next_target = urljoin(current_target, loc)

                        next_origin = get_url_origin(next_target)
                        if next_origin != initial_origin:
                            is_cross_origin = True

                        current_target = next_target
                        continue
                    break

                status = resp.status_code
                resp_headers = dict(resp.headers) if (resp and resp.headers) else {}

                # Case A: HTTP 304 Not Modified
                if status == 304 and matching_row:
                    _close_response_safely(resp)
                    new_exp = (now + dt.timedelta(seconds=ttl_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
                    m_key = matching_row[0]
                    with self._lock, self.conn:
                        self.conn.execute(
                            "UPDATE http_cache SET fetched_at = ?, expires_at = ? WHERE cache_key = ?",
                            (now_iso, new_exp, m_key),
                        )
                        # Clear any lingering deferred records for this URL
                        self.conn.execute(
                            "DELETE FROM http_cache WHERE url = ? AND method = ? AND (is_deferred = 1 OR status_code = 429)",
                            (url.strip(), method.upper()),
                        )
                    if metrics:
                        metrics.record_request(
                            status_code=304,
                            from_cache=True,
                            is_304=True,
                            is_conditional=is_conditional,
                            retries=attempt,
                        )
                    return FetchResult(
                        status_code=304,
                        text=str(matching_row[4]),  # reuse cached body
                        from_cache=True,
                        is_304=True,
                        etag=matching_row[2],
                        last_modified=matching_row[3],
                        cached_at=now_iso,
                        expires_at=new_exp,
                        retries=attempt,
                        headers=resp_headers,
                    )

                # Case B: HTTP 200 OK
                if status == 200:
                    body_text, size_err = _read_bounded_response_text(resp, eff_max_bytes)
                    if size_err is not None or body_text is None:
                        err_out = size_err or f"Response body exceeds max_response_bytes ({eff_max_bytes})"
                        if metrics:
                            metrics.record_request(status_code=0, from_cache=False, retries=attempt, error=err_out)
                        return FetchResult(status_code=0, text="", from_cache=False, error=err_out, retries=attempt)

                    vary_header_val = resp_headers.get("Vary")
                    is_valid_vary, vary_tokens, vary_reason = parse_vary_header(vary_header_val)

                    if not is_valid_vary:
                        # RFC 7234 / RFC 9111: Vary: * response or malformed Vary MUST NOT be cached
                        with self._lock, self.conn:
                            self.conn.execute(
                                "DELETE FROM http_cache WHERE url = ? AND method = ?",
                                (url.strip(), method.upper()),
                            )
                        if metrics:
                            metrics.record_request(
                                status_code=200,
                                from_cache=False,
                                is_304=False,
                                is_conditional=is_conditional,
                                retries=attempt,
                            )
                        return FetchResult(
                            status_code=200,
                            text=body_text,
                            from_cache=False,
                            is_304=False,
                            etag=resp_headers.get("ETag"),
                            last_modified=resp_headers.get("Last-Modified"),
                            retries=attempt,
                            headers=resp_headers,
                        )

                    new_exp = (now + dt.timedelta(seconds=ttl_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
                    etag = resp_headers.get("ETag")
                    last_mod = resp_headers.get("Last-Modified")

                    if vary_tokens:
                        vary_in_hash = compute_vary_hash(vary_tokens, req_headers, self.get_sensitive_headers(source_id, custom_sensitive_headers))
                        vary_hdr_str = ", ".join(vary_tokens)
                        save_cache_key = self._make_key(
                            method,
                            url,
                            body_key,
                            source_id,
                            headers=req_headers,
                            vary_input_hash=vary_in_hash,
                            custom_sensitive_headers=custom_sensitive_headers,
                        )
                    else:
                        vary_in_hash = None
                        vary_hdr_str = None
                        save_cache_key = self._make_key(
                            method,
                            url,
                            body_key,
                            source_id,
                            headers=req_headers,
                            custom_sensitive_headers=custom_sensitive_headers,
                        )

                    with self._lock, self.conn:
                        # Clear any deferred record for this URL/method
                        self.conn.execute(
                            "DELETE FROM http_cache WHERE url = ? AND method = ? AND (is_deferred = 1 OR status_code = 429)",
                            (url.strip(), method.upper()),
                        )
                        self.conn.execute(
                            """
                            INSERT OR REPLACE INTO http_cache (
                                cache_key, url, method, status_code, etag, last_modified,
                                response_body, fetched_at, expires_at, vary_headers,
                                vary_input_hash, retry_eligible_at, is_deferred
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0)
                            """,
                            (
                                save_cache_key,
                                url.strip(),
                                method.upper(),
                                status,
                                etag,
                                last_mod,
                                body_text,
                                now_iso,
                                new_exp,
                                vary_hdr_str,
                                vary_in_hash,
                            ),
                        )
                    if metrics:
                        metrics.record_request(
                            status_code=200,
                            from_cache=False,
                            is_304=False,
                            is_conditional=is_conditional,
                            retries=attempt,
                        )
                    return FetchResult(
                        status_code=200,
                        text=body_text,
                        from_cache=False,
                        is_304=False,
                        etag=etag,
                        last_modified=last_mod,
                        cached_at=now_iso,
                        expires_at=new_exp,
                        retries=attempt,
                        headers=resp_headers,
                    )

                # Case C: HTTP 429 Rate Limited -> Respect Retry-After
                if status == 429:
                    retry_after_hdr = resp_headers.get("Retry-After")
                    retry_after_delay = parse_retry_after(retry_after_hdr)
                    if retry_after_delay is None:
                        # Missing or invalid Retry-After header: fall back to bounded exponential backoff
                        retry_delay = min(self.max_backoff, self.backoff_factor * (2**attempt))
                    else:
                        retry_delay = retry_after_delay

                    if retry_delay > self.max_retry_after_wait:
                        err_body_429, _ = _read_bounded_response_text(resp, min(eff_max_bytes, 65536))
                        err_text_429 = err_body_429 or ""
                        # Defer request: never retry earlier than server-requested delay
                        now_utc = dt.datetime.now(dt.timezone.utc)
                        eligible_at = (now_utc + dt.timedelta(seconds=retry_delay)).strftime("%Y-%m-%dT%H:%M:%SZ")
                        defer_err = (
                            f"HTTP 429 Rate Limit: request deferred until {eligible_at} "
                            f"(server requested {retry_delay}s, exceeding max synchronous wait of {self.max_retry_after_wait}s)"
                        )
                        save_cache_key = self._make_key(
                            method,
                            url,
                            body_key,
                            source_id,
                            headers=req_headers,
                            custom_sensitive_headers=custom_sensitive_headers,
                        )
                        # Persist deferred state in SQLite http_cache table
                        with self._lock, self.conn:
                            self.conn.execute(
                                """
                                INSERT OR REPLACE INTO http_cache (
                                    cache_key, url, method, status_code, etag, last_modified,
                                    response_body, fetched_at, expires_at, vary_headers,
                                    vary_input_hash, retry_eligible_at, is_deferred
                                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, 1)
                                """,
                                (
                                    save_cache_key,
                                    url.strip(),
                                    method.upper(),
                                    429,
                                    None,
                                    None,
                                    err_text_429,
                                    now_iso,
                                    eligible_at,
                                    eligible_at,
                                ),
                            )
                        if metrics:
                            metrics.record_request(
                                status_code=429,
                                from_cache=False,
                                retries=attempt,
                                error=defer_err,
                            )
                            metrics.status = "DEFERRED"
                        return FetchResult(
                            status_code=429,
                            text=err_text_429,
                            from_cache=False,
                            is_deferred=True,
                            retry_after_delay=retry_delay,
                            retry_eligible_at=eligible_at,
                            error=defer_err,
                            retries=attempt,
                            headers=resp_headers,
                        )

                    if attempt < limit_retries:
                        _close_response_safely(resp)
                        self.sleep_fn(retry_delay)
                        attempt += 1
                        continue

                    err_body_429, _ = _read_bounded_response_text(resp, min(eff_max_bytes, 65536))
                    err_text_429 = err_body_429 or ""
                    # Retries exhausted
                    exhausted_err = (
                        f"HTTP 429 Too Many Requests (Rate Limit); retries exhausted ({attempt}/{limit_retries})"
                    )
                    if metrics:
                        metrics.record_request(
                            status_code=429,
                            from_cache=False,
                            retries=attempt,
                            error=exhausted_err,
                        )
                    return FetchResult(
                        status_code=429,
                        text=err_text_429,
                        from_cache=False,
                        is_deferred=False,
                        retry_after_delay=retry_delay,
                        error=exhausted_err,
                        retries=attempt,
                        headers=resp_headers,
                    )

                # Case D: Transient 5xx Server Errors (500, 502, 503, 504)
                if status in (500, 502, 503, 504):
                    if attempt < limit_retries:
                        _close_response_safely(resp)
                        backoff = min(self.max_backoff, self.backoff_factor * (2**attempt))
                        self.sleep_fn(backoff)
                        attempt += 1
                        continue
                    err_body_5xx, _ = _read_bounded_response_text(resp, min(eff_max_bytes, 65536))
                    # Retries exhausted - do NOT overwrite valid cache
                    if metrics:
                        metrics.record_request(
                            status_code=status,
                            from_cache=False,
                            retries=attempt,
                            error=f"Server error HTTP {status}; retries exhausted",
                        )
                    return FetchResult(
                        status_code=status,
                        text=err_body_5xx or "",
                        from_cache=False,
                        error=f"Server error HTTP {status}; retries exhausted",
                        retries=attempt,
                        headers=resp_headers,
                    )

                # Case E: Permanent Client Errors (400, 401, 403, 404, 410, etc.)
                # Immediate non-retryable response; do NOT overwrite valid cache
                err_body_4xx, _ = _read_bounded_response_text(resp, min(eff_max_bytes, 65536))
                if metrics:
                    metrics.record_request(
                        status_code=status,
                        from_cache=False,
                        retries=attempt,
                        error=f"Client error HTTP {status}",
                    )
                return FetchResult(
                    status_code=status,
                    text=err_body_4xx or "",
                    from_cache=False,
                    error=f"Client error HTTP {status}",
                    retries=attempt,
                    headers=resp_headers,
                )

            except (
                requests.exceptions.ConnectionError,
                requests.exceptions.Timeout,
                requests.exceptions.ChunkedEncodingError,
            ) as exc:
                last_error = str(exc)
                if attempt < limit_retries:
                    backoff = min(self.max_backoff, self.backoff_factor * (2**attempt))
                    self.sleep_fn(backoff)
                    attempt += 1
                    continue
                break
            except (requests.RequestException, OSError, ValueError, TypeError) as exc:
                last_error = f"Unexpected request failure: {exc}"
                break

        # If loop exited due to network/timeout retry exhaustion:
        err_msg = last_error or "Network request failed after retries."
        if metrics:
            metrics.record_request(
                status_code=0,
                from_cache=False,
                retries=attempt,
                error=err_msg,
            )
        return FetchResult(
            status_code=0,
            text="",
            from_cache=False,
            error=err_msg,
            retries=attempt,
        )
