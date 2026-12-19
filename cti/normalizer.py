"""
Observable Normalizer, Defang/Refang Parser, and MISP Warninglist Gate
======================================================================
Normalizes IOCs, extracts observables from unstructured text, resolves aliases,
and evaluates indicators against MISP Warninglists (RFC1918, public DNS, CDNs,
and shared cloud provider root domains) to prevent false-positive correlation.

Phase 2B.2 — Conservative Observable Normalization Rules
--------------------------------------------------------
General
  * Every normalizer returns a structured result that keeps the ORIGINAL input
    (`original_value`) and the refanged input (`refanged_value`) alongside the
    `canonical` value. Normalization never discards provenance.
  * Inputs that cannot be parsed unambiguously are REJECTED (`is_valid = False`,
    `rejection_reason` set). Rejected inputs are never coerced into a different type.

IPv4 / IPv6 (Python `ipaddress`)
  * IPv4 must be strict dotted-quad decimal. Octets with leading zeros
    (e.g. `010.01.01.01`) are rejected as ambiguous (octal vs. decimal).
  * IPv6 is canonicalized to the RFC 5952 compressed lowercase form
    (`2001:0db8:0000::0001` -> `2001:db8::1`). Zone IDs (`fe80::1%eth0`) are rejected.
  * IPv4-mapped IPv6 (`::ffff:1.2.3.4`) is kept as IPv6 (no cross-family equivalence).
  * Ports are only split when unambiguous: `1.2.3.4:443` or `[2001:db8::1]:443`.
    A bare IPv6 string is NEVER port-split. IP+port yields `network-endpoint`.
  * CIDR networks (`192.168.1.0/24`, `2001:db8::/32`) are normalized as networks
    (`ipv4-cidr` / `ipv6-cidr`) and never converted into single addresses.
    Networks with host bits set (`192.168.1.5/24`) are rejected as ambiguous.

Hashes
  * MD5 = 32, SHA-1 = 40, SHA-256 = 64 hexadecimal characters exactly; lowercased.
  * Text extraction requires token boundaries (no adjacent `[A-Za-z0-9_]`), so
    substrings of longer hex/alphanumeric tokens are never classified as hashes.

Email
  * `local@domain` with a dot-atom local part (<= 64 chars) and a valid DNS domain.
  * Domain is lowercased and IDNA-encoded; the LOCAL PART CASE IS PRESERVED
    (RFC 5321 local parts are case-sensitive). No provider-specific rewriting
    (no dot or `+tag` stripping).
  * Text extraction removes URL spans first so URL userinfo is not mistaken for email.

Domains
  * Lowercased, single trailing root dot removed, IDN converted to punycode
    (IDNA 2008/UTS-46 via `idna` when available, else stdlib IDNA 2003).
  * Labels must be LDH, 1-63 chars; total <= 253; at least two labels;
    all-numeric TLDs rejected. Underscores are rejected for `domain-name`.

URLs (deterministic, conservative)
  * Scheme and hostname lowercased; hostname trailing dot removed; IDN -> punycode.
  * Default ports stripped only for `http:80` and `https:443`.
  * Empty path normalized to `/`.
  * Path and query are preserved byte-for-byte (no percent-encoding, case,
    dot-segment or parameter-order rewriting). A bare `?` delimiter is preserved.
  * FRAGMENT POLICY: fragments are client-side only and never sent to the server,
    so they are removed from the canonical value and recorded in metadata
    (`fragment`, `fragment_removed`). The original value retains them.
  * Numeric hosts are validated as strict IPv4 (leading-zero hosts rejected).
  * URL host labels may contain `_` (observed in real-world malicious hosts).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, FrozenSet, List, Optional, Pattern, Sequence, Set, Tuple
from urllib.parse import urlsplit

try:  # IDNA 2008 / UTS-46 (already installed as a `requests` dependency)
    import idna as _idna  # type: ignore
except (ValueError, TypeError):  # pragma: no cover - fallback to stdlib IDNA 2003
    _idna = None

# ---------------------------------------------------------------------------
# Defang / Refang
# ---------------------------------------------------------------------------
# Every transformation is context-anchored so legitimate brackets, prose and
# URL paths are not rewritten.
DEFANG_SCHEME_RE = re.compile(
    r"\b[hH][xX]{2}[pP]([sS]?)(?=:|\[:\]|\(:\)|\[://\])"
)
DEFANG_SCHEME_SEP_RE = re.compile(r"(?<=[A-Za-z])\[://\]")
DEFANG_COLON_RE = re.compile(r"(?<=[A-Za-z0-9])(?:\[:\]|\(:\))(?=[A-Za-z0-9/])")
DEFANG_DOT_RE = re.compile(
    r"(?<=[A-Za-z0-9])(?:\[\.\]|\(\.\)|\[dot\]|\(dot\)|\{dot\}|\\\.)(?=[A-Za-z0-9])",
    re.IGNORECASE,
)
DEFANG_AT_RE = re.compile(
    r"(?<=[A-Za-z0-9._%+\-]) ?(?:\[@\]|\[at\]) ?(?=[A-Za-z0-9])", re.IGNORECASE
)

SUPPORTED_DEFANG_FORMATS: Tuple[Tuple[str, str], ...] = (
    ("hxxp / hxxps (any case)", "-> http / https, only when followed by ':' '[:]' '(:)' or '[://]'"),
    ("[://]", "-> '://', only directly after a scheme word"),
    ("[:] / (:)", "-> ':', only between alphanumerics or before '/'"),
    ("[.] (.) [dot] (dot) {dot} \\.", "-> '.', only between alphanumerics"),
    ("[@] / [at]", "-> '@', only between email-like characters (one optional space each side)"),
)
UNSUPPORTED_DEFANG_FORMATS: Tuple[Tuple[str, str], ...] = (
    ("bare words ' dot ' / ' at '", "Ambiguous with ordinary English prose; never rewritten."),
    ("spaced dots 'evil . com'", "Ambiguous with sentence punctuation; never rewritten."),
    ("'(at)' / '{at}' / '_at_' / '_dot_'", "Not in the documented set; left unchanged."),
    ("'[.]' adjacent to non-alphanumerics (e.g. '[.]com' at start)", "Context is ambiguous; left unchanged."),
    ("alternative schemes 'fxp', 'meow', 'hXXp' without ':'", "Not unambiguously a URL scheme; left unchanged."),
    ("Unicode homoglyph dots (U+2024, U+FF0E, U+3002)", "Could be deliberate IDN content; left unchanged."),
)


def refang_text(text: str) -> str:
    """
    Convert defanged indicators to standard form using only the context-anchored
    transformations listed in `SUPPORTED_DEFANG_FORMATS`.
    """
    if not text:
        return ""
    out = DEFANG_SCHEME_RE.sub(lambda m: "http" + m.group(1).lower(), text)
    out = DEFANG_SCHEME_SEP_RE.sub("://", out)
    out = DEFANG_COLON_RE.sub(":", out)
    out = DEFANG_DOT_RE.sub(".", out)
    out = DEFANG_AT_RE.sub("@", out)
    return out


# ---------------------------------------------------------------------------
# Regexes (public names preserved for backward compatibility)
# ---------------------------------------------------------------------------
CVE_RE = re.compile(r"(?<![A-Za-z0-9_\-])CVE-\d{4}-\d{4,19}(?![A-Za-z0-9_\-])", re.IGNORECASE)
MITRE_TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
_HASH_BOUNDARY_L = r"(?<![A-Za-z0-9_])"
_HASH_BOUNDARY_R = r"(?![A-Za-z0-9_])"
SHA256_RE = re.compile(_HASH_BOUNDARY_L + r"[a-fA-F0-9]{64}" + _HASH_BOUNDARY_R)
SHA1_RE = re.compile(_HASH_BOUNDARY_L + r"[a-fA-F0-9]{40}" + _HASH_BOUNDARY_R)
MD5_RE = re.compile(_HASH_BOUNDARY_L + r"[a-fA-F0-9]{32}" + _HASH_BOUNDARY_R)
IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
_IPV4_CANDIDATE_RE = re.compile(r"(?<![0-9.])\d{1,3}(?:\.\d{1,3}){3}(?![0-9.]*\d)")
_IPV6_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![A-Za-z0-9:])"
)
URL_RE = re.compile(
    r"\bhttps?://[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}\b", re.IGNORECASE
)
DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|gov|edu|mil|co|uk|de|ru|cn|ir|kp|xyz|top|info|biz|cloud|dev|app|me|cc|pw|su|onion)\b",
    re.IGNORECASE,
)
EMAIL_EXTRACT_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-/:@])([A-Za-z0-9._%+\-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63})(?![A-Za-z0-9\-@])"
)
_EMAIL_LOCAL_RE = re.compile(
    r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*"
)
_HEX_RE = re.compile(r"[0-9a-fA-F]+")
_LDH_LABEL_RE = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")
_URL_LABEL_RE = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)")
_SCHEME_PREFIX_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://")
_CIDR_SHAPE_RE = re.compile(r"^[0-9A-Fa-f:.]+/\d{1,3}$")

HASH_LENGTH_TO_TYPE: Dict[int, str] = {32: "file:md5", 40: "file:sha1", 64: "file:sha256"}
URL_ALLOWED_SCHEMES: Dict[str, Optional[int]] = {"http": 80, "https": 443, "ftp": None}

# File extensions commonly mistaken for domains by naïve regexes
FALSE_DOMAIN_EXTENSIONS: Set[str] = {
    "exe", "dll", "sys", "bat", "ps1", "vbs", "sh", "py", "js", "php",
    "jsp", "aspx", "html", "htm", "xml", "json", "yaml", "yml", "txt",
    "log", "zip", "rar", "7z", "tar", "gz", "pdf", "doc", "docx", "xls",
}


def _result(original: Any, refanged: str) -> Dict[str, Any]:
    return {
        "original_value": original,
        "refanged_value": refanged,
        "canonical": None,
        "observable_type": None,
        "is_valid": False,
        "rejection_reason": None,
        "metadata": {},
    }


def _reject(res: Dict[str, Any], reason: str) -> Dict[str, Any]:
    res["is_valid"] = False
    res["canonical"] = None
    res["rejection_reason"] = reason
    return res


# ---------------------------------------------------------------------------
# IP / CIDR
# ---------------------------------------------------------------------------
def _strict_ipv4(text: str) -> Tuple[Optional[ipaddress.IPv4Address], Optional[str]]:
    parts = text.split(".")
    if len(parts) != 4 or not all(p.isdigit() and 1 <= len(p) <= 3 for p in parts):
        return None, "Not a dotted-quad decimal IPv4 address."
    if any(len(p) > 1 and p.startswith("0") for p in parts):
        return None, "Ambiguous IPv4: octet with leading zero (octal/decimal ambiguity)."
    try:
        return ipaddress.IPv4Address(text), None
    except ValueError as exc:
        return None, f"Invalid IPv4 address: {exc}"


def _strict_ipv6(text: str) -> Tuple[Optional[ipaddress.IPv6Address], Optional[str]]:
    if "%" in text:
        return None, "IPv6 zone identifiers are link-local scoped and ambiguous as IOCs."
    try:
        return ipaddress.IPv6Address(text), None
    except ValueError as exc:
        return None, f"Invalid IPv6 address: {exc}"


def _parse_port(text: str) -> Tuple[Optional[int], Optional[str]]:
    if not text.isdigit() or (len(text) > 1 and text.startswith("0")):
        return None, f"Invalid port '{text}'."
    port = int(text)
    if not 1 <= port <= 65535:
        return None, f"Port {port} outside 1-65535."
    return port, None


def normalize_ip(value: str) -> Dict[str, Any]:
    """Validate/canonicalize an IPv4 or IPv6 address, optionally with an unambiguous port."""
    raw = value if isinstance(value, str) else str(value or "")
    refanged = refang_text(raw).strip()
    res = _result(value, refanged)
    s = refanged
    if not s:
        return _reject(res, "Empty input.")

    host, port_txt = s, None
    m = re.fullmatch(r"\[([^\]]+)\](?::(.*))?", s)
    if m:
        host, port_txt = m.group(1), m.group(2)
        family = 6
    elif s.count(":") == 1 and "." in s:
        host, port_txt = s.split(":", 1)
        family = 4
    elif ":" in s:
        family = 6  # bare IPv6 is never port-split
    else:
        family = 4

    if family == 4:
        addr, err = _strict_ipv4(host)
    else:
        addr, err = _strict_ipv6(host)
    if addr is None:
        return _reject(res, err or "Invalid IP address.")

    canon_ip = addr.compressed  # lowercase compressed for IPv6
    res["metadata"].update({"ip": canon_ip, "ip_version": addr.version, "port": None})
    if port_txt is not None:
        port, perr = _parse_port(port_txt)
        if port is None:
            return _reject(res, perr or "Invalid port.")
        res["metadata"]["port"] = port
        res["canonical"] = f"[{canon_ip}]:{port}" if addr.version == 6 else f"{canon_ip}:{port}"
        res["observable_type"] = "network-endpoint"
    else:
        res["canonical"] = canon_ip
        res["observable_type"] = "ipv4-addr" if addr.version == 4 else "ipv6-addr"
    res["is_valid"] = True
    return res


def normalize_cidr(value: str) -> Dict[str, Any]:
    """Validate/canonicalize a CIDR network without converting it into an address."""
    raw = value if isinstance(value, str) else str(value or "")
    refanged = refang_text(raw).strip()
    res = _result(value, refanged)
    s = refanged
    if s.count("/") != 1:
        return _reject(res, "CIDR requires exactly one '/' prefix delimiter.")
    addr_txt, plen = s.split("/", 1)
    if not plen.isdigit() or (len(plen) > 1 and plen.startswith("0")):
        return _reject(res, f"Invalid prefix length '{plen}'.")
    if ":" in addr_txt:
        addr, err = _strict_ipv6(addr_txt)
    else:
        addr, err = _strict_ipv4(addr_txt)
    if addr is None:
        return _reject(res, err or "Invalid network address.")
    try:
        net = ipaddress.ip_network(f"{addr.compressed}/{plen}", strict=True)
    except ValueError as exc:
        return _reject(res, f"Ambiguous CIDR (host bits set or invalid prefix): {exc}")
    res.update(
        canonical=net.with_prefixlen if net.version == 4 else net.compressed,
        observable_type="ipv4-cidr" if net.version == 4 else "ipv6-cidr",
        is_valid=True,
    )
    res["metadata"].update(
        {
            "network": net.compressed,
            "prefixlen": net.prefixlen,
            "prefix_length": net.prefixlen,
            "ip_version": net.version,
        }
    )
    return res


# ---------------------------------------------------------------------------
# Hashes
# ---------------------------------------------------------------------------
_HASH_TYPE_ALIASES = {
    "md5": "file:md5", "file:md5": "file:md5",
    "sha1": "file:sha1", "sha-1": "file:sha1", "file:sha1": "file:sha1",
    "sha256": "file:sha256", "sha-256": "file:sha256", "file:sha256": "file:sha256",
}


def normalize_hash(value: str, expected_type: Optional[str] = None) -> Dict[str, Any]:
    """Validate an MD5/SHA-1/SHA-256 hash by exact length and hex alphabet; lowercase it."""
    raw = value if isinstance(value, str) else str(value or "")
    res = _result(value, raw)
    s = raw.strip()
    if not s or not _HEX_RE.fullmatch(s):
        return _reject(res, "Hash must contain only hexadecimal characters.")
    htype = HASH_LENGTH_TO_TYPE.get(len(s))
    if not htype:
        return _reject(res, f"Hash length {len(s)} is not MD5 (32), SHA-1 (40) or SHA-256 (64).")
    if expected_type:
        exp = _HASH_TYPE_ALIASES.get(expected_type.strip().lower())
        if exp and exp != htype:
            return _reject(res, f"Declared hash type {expected_type} does not match length {len(s)} ({htype}).")
    res.update(canonical=s.lower(), observable_type=htype, is_valid=True)
    res["metadata"]["hash_algorithm"] = htype.split(":", 1)[1].upper()
    return res


# ---------------------------------------------------------------------------
# Hostnames / Domains
# ---------------------------------------------------------------------------
def _host_to_ascii(host: str, allow_underscore: bool = False) -> Tuple[Optional[str], Dict[str, Any], Optional[str]]:
    meta: Dict[str, Any] = {"trailing_dot_stripped": False, "idna_converted": False, "host_unicode": None}
    h = host.strip()
    if h.endswith("."):
        h = h[:-1]
        meta["trailing_dot_stripped"] = True
    if not h or h.endswith(".") or ".." in h:
        return None, meta, "Empty hostname label."
    if any(ord(c) > 127 for c in h):
        try:
            if _idna is not None:
                ascii_h = _idna.encode(h, uts46=True).decode("ascii")
            else:
                ascii_h = h.encode("idna").decode("ascii")
        except (UnicodeError, ValueError) as exc:
            return None, meta, f"IDNA conversion failed: {exc}"
        meta["idna_converted"] = True
        meta["host_unicode"] = h.lower()
        h = ascii_h
    h = h.lower()
    if len(h) > 253:
        return None, meta, "Hostname exceeds 253 characters."
    label_re = _URL_LABEL_RE if allow_underscore else _LDH_LABEL_RE
    labels = h.split(".")
    for lab in labels:
        if not label_re.fullmatch(lab):
            return None, meta, f"Invalid hostname label '{lab}'."
    if labels[-1].isdigit():
        return None, meta, "All-numeric top-level label (not a DNS name)."
    if meta["host_unicode"] is None and any(lab.startswith("xn--") for lab in labels):
        try:
            meta["host_unicode"] = _idna.decode(h) if _idna is not None else h.encode("ascii").decode("idna")
        except (UnicodeError, ValueError):
            meta["host_unicode"] = None
    return h, meta, None


def normalize_domain(value: str) -> Dict[str, Any]:
    raw = value if isinstance(value, str) else str(value or "")
    refanged = refang_text(raw).strip()
    res = _result(value, refanged)
    s = refanged
    if not s or any(c in s for c in "/:@?#[] \t\r\n"):
        return _reject(res, "Domain contains characters not permitted in a DNS name.")
    if re.fullmatch(r"[0-9.]+", s):
        return _reject(res, "Numeric dotted value is not a domain name.")
    host, meta, err = _host_to_ascii(s)
    if host is None:
        return _reject(res, err or "Invalid domain.")
    if "." not in host:
        return _reject(res, "Domain must contain at least two labels.")
    res.update(canonical=host, observable_type="domain-name", is_valid=True)
    res["metadata"].update(meta)
    return res


# ---------------------------------------------------------------------------
# Email
# ---------------------------------------------------------------------------
def normalize_email(value: str) -> Dict[str, Any]:
    """Domain lowercased + IDNA; local part case preserved; no provider-specific rewriting."""
    raw = value if isinstance(value, str) else str(value or "")
    refanged = refang_text(raw).strip()
    res = _result(value, refanged)
    s = refanged
    if s.lower().startswith("mailto:"):
        s = s[7:]
        res["metadata"]["mailto_prefix_removed"] = True
    if s.count("@") != 1 or "://" in s or any(c.isspace() for c in s):
        return _reject(res, "Email must contain exactly one '@' and no scheme or whitespace.")
    local, domain = s.split("@", 1)
    if not local or len(local) > 64 or not _EMAIL_LOCAL_RE.fullmatch(local):
        return _reject(res, "Invalid email local part.")
    host, meta, err = _host_to_ascii(domain)
    if host is None or "." not in host:
        return _reject(res, err or "Email domain must contain at least two labels.")
    canon = f"{local}@{host}"
    if len(canon) > 254:
        return _reject(res, "Email exceeds 254 characters.")
    res.update(canonical=canon, observable_type="email-addr", is_valid=True)
    res["metadata"].update({"local_part": local, "domain": host, **meta})
    return res


# ---------------------------------------------------------------------------
# URL
# ---------------------------------------------------------------------------
def normalize_url(value: str) -> Dict[str, Any]:
    raw = value if isinstance(value, str) else str(value or "")
    refanged = refang_text(raw).strip()
    res = _result(value, refanged)
    s = refanged
    if not s or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in s):
        return _reject(res, "URL is empty or contains whitespace/control characters.")
    try:
        parts = urlsplit(s)
    except ValueError as exc:
        return _reject(res, f"Unparseable URL: {exc}")
    scheme = parts.scheme.lower()
    if scheme not in URL_ALLOWED_SCHEMES:
        return _reject(res, f"Unsupported URL scheme '{parts.scheme}'.")
    netloc = parts.netloc
    if not netloc:
        return _reject(res, "URL has no authority/host component.")

    userinfo = ""
    hostport = netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)

    meta: Dict[str, Any] = {
        "scheme": scheme, "userinfo_present": bool(userinfo), "host": None,
        "host_unicode": None, "host_type": None, "port": None,
        "default_port_stripped": False, "trailing_dot_stripped": False,
        "idna_converted": False, "path": None, "query": None,
        "fragment": None, "fragment_removed": False,
    }

    m6 = re.fullmatch(r"\[([^\]]+)\](?::(.*))?", hostport)
    if m6:
        host_txt, port_txt = m6.group(1), m6.group(2)
        addr, err = _strict_ipv6(host_txt)
        if addr is None:
            return _reject(res, err or "Invalid IPv6 URL host.")
        host_out = f"[{addr.compressed}]"
        meta.update(host=addr.compressed, host_type="ipv6-addr")
    else:
        if hostport.count(":") > 1:
            return _reject(res, "Unbracketed IPv6 or multiple ':' in URL authority (ambiguous).")
        host_txt, sep, port_txt = hostport.partition(":")
        if not sep:
            port_txt = None
        if re.fullmatch(r"[0-9.]+", host_txt.rstrip(".")):
            addr4, err = _strict_ipv4(host_txt.rstrip("."))
            if addr4 is None:
                return _reject(res, f"Ambiguous numeric URL host: {err}")
            host_out = addr4.compressed
            meta.update(host=host_out, host_type="ipv4-addr")
        else:
            h, hmeta, err = _host_to_ascii(host_txt, allow_underscore=True)
            if h is None:
                return _reject(res, err or "Invalid URL hostname.")
            host_out = h
            meta.update(host=h, host_type="domain-name", **hmeta)

    port_suffix = ""
    if port_txt:  # empty port (`host:`) is equivalent to no port per RFC 3986
        port, perr = _parse_port(port_txt)
        if port is None:
            return _reject(res, perr or "Invalid URL port.")
        if URL_ALLOWED_SCHEMES.get(scheme) == port:
            meta["default_port_stripped"] = True
        else:
            port_suffix = f":{port}"
            meta["port"] = port

    path = parts.path or "/"
    pre_fragment = s.split("#", 1)[0]
    has_query = "?" in pre_fragment
    query = parts.query
    meta.update(path=path, query=query if has_query else None)
    if "#" in s:
        meta["fragment"] = parts.fragment
        meta["fragment_removed"] = True

    canonical = f"{scheme}://{userinfo + '@' if userinfo else ''}{host_out}{port_suffix}{path}"
    if has_query:
        canonical += f"?{query}"
    res.update(canonical=canonical, observable_type="url", is_valid=True)
    res["metadata"].update(meta)
    return res


# ---------------------------------------------------------------------------
# CVE Identifier Validation & Normalization (Phase 2B.3 Workstream A)
# ---------------------------------------------------------------------------
AUTHORITATIVE_CVE_SOURCES: FrozenSet[str] = frozenset({
    "cisa-kev",
    "nvd-api",
    "mitre-attack",
    "nvd",
})

CVE_VALIDATION_STATES: FrozenSet[str] = frozenset({
    "VALID_FORMAT",
    "INVALID_FORMAT",
    "UNKNOWN_EXISTENCE",
    "VERIFIED_EXISTENCE",
    "NEEDS_REVIEW",
})


def _normalize_cve_source_tag(source_tag: Optional[str]) -> str:
    if not source_tag:
        return ""
    s = str(source_tag).strip().lower().replace("_", "-").replace(" ", "-")
    if s in ("cisa-kev", "cisa"):
        return "cisa-kev"
    if s in ("nvd-api", "nvd", "nist-nvd"):
        return "nvd-api"
    if s in ("mitre-attack", "mitre"):
        return "mitre-attack"
    return s


def _severity_from_cvss(score: Optional[float], explicit_severity: Optional[str] = None) -> str:
    if explicit_severity:
        sev = str(explicit_severity).strip().upper()
        if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"):
            return sev
    if score is None:
        return "UNKNOWN"
    try:
        val = float(score)
    except (TypeError, ValueError):
        return "UNKNOWN"
    if val >= 9.0:
        return "CRITICAL"
    if val >= 7.0:
        return "HIGH"
    if val >= 4.0:
        return "MEDIUM"
    if val > 0.0:
        return "LOW"
    return "NONE"


def validate_cve_id(
    value: Any,
    *,
    source_id: Optional[str] = None,
    existing_sources: Optional[Sequence[str]] = None,
    in_cisa_kev: Optional[bool] = None,
    kev_snapshot_timestamp: Optional[str] = None,
    kev_snapshot_version: Optional[str] = None,
    nvd_enriched: Optional[bool] = None,
    cvss_v3_score: Optional[float] = None,
    severity: Optional[str] = None,
    exploitation_status: Optional[str] = None,
    source_reliability: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Centralized CVE identifier validator and analytical state separator (Phase 2B.3 / 2B.3.1).
    Enforces strict structural syntax (`CVE-YYYY-NNNN...`, >= 4 sequence digits) while
    keeping syntax validity, CVE existence, vulnerability severity, exploitation status,
    CISA KEV membership, and source reliability strictly separate.

    Structural Specification (RFC / MITRE CVE ID Syntax):
      - Prefix: Exactly 'CVE-' (case-insensitive, normalized to uppercase 'CVE-').
      - Year: Exactly four digits (\\d{4}) without arbitrary minimum (e.g. 1990) or maximum.
      - Sequence: Numeric string with 4 to 19 digits.
        * Length == 4: digits 0001-9999 (leading zeros are standard, e.g. '0001').
        * Length 5 to 19: must not start with leading zeros (e.g. '12345' is valid, '01234' is invalid).
        * Length > 19: strictly prohibited (exceeds CVE record schema maximum).
        * All zeros: prohibited across all sequence lengths ('0000', '00000', etc. are invalid).

    CISA KEV Tri-State Semantics:
      - True: Positively matched against a verified KEV catalogue.
      - False: Checked against a specific successfully retrieved KEV catalogue snapshot and not found.
      - None: Not checked, unavailable, failed lookup or otherwise unknown (e.g. third-party RSS).
    """
    raw_str = value if isinstance(value, str) else ("" if value is None else str(value))
    cleaned = raw_str.strip()

    # Collect normalized source tags
    norm_sources: Set[str] = set()
    if source_id:
        ns = _normalize_cve_source_tag(source_id)
        if ns:
            norm_sources.add(ns)
    if existing_sources:
        for es in existing_sources:
            ns = _normalize_cve_source_tag(es)
            if ns:
                norm_sources.add(ns)

    verified_by_set: Set[str] = {s for s in norm_sources if s in AUTHORITATIVE_CVE_SOURCES}
    if in_cisa_kev is True:
        verified_by_set.add("cisa-kev")
    if nvd_enriched is True:
        verified_by_set.add("nvd-api")
    verified_by = sorted(verified_by_set)

    # CISA KEV membership semantics: True, False, or None
    resolved_kev: Optional[bool]
    kev_check_status: str
    if "cisa-kev" in verified_by_set or in_cisa_kev is True:
        resolved_kev = True
        kev_check_status = "CONFIRMED_MEMBER"
    elif in_cisa_kev is False:
        resolved_kev = False
        kev_check_status = "CONFIRMED_NON_MEMBER"
    else:
        resolved_kev = None
        kev_check_status = "NOT_CHECKED"

    resolved_nvd = bool("nvd-api" in verified_by_set or nvd_enriched is True)
    resolved_severity = _severity_from_cvss(cvss_v3_score, severity)

    # Exploitation status is NEVER inferred from CVSS score or severity alone
    if resolved_kev is True or exploitation_status == "KNOWN_EXPLOITED":
        resolved_exploit = "KNOWN_EXPLOITED"
    elif exploitation_status and str(exploitation_status).strip().upper() not in ("", "UNKNOWN"):
        resolved_exploit = str(exploitation_status).strip().upper()
    else:
        resolved_exploit = "UNKNOWN"

    resolved_reliability = (str(source_reliability).strip().upper() if source_reliability else "UNKNOWN")

    base: Dict[str, Any] = {
        "raw": value,
        "original_value": value,
        "cleaned_value": cleaned,
        "refanged_value": cleaned,
        "canonical_id": None,
        "canonical": None,
        "observable_type": None,
        "is_valid": False,
        "is_valid_format": False,
        "syntax_status": "INVALID_FORMAT",
        "existence_status": "UNKNOWN_EXISTENCE",
        "validation_state": "INVALID_FORMAT",
        "existence_verified_by": [],
        "needs_review": True,
        "rejection_reason": None,
        "year": None,
        "sequence": None,
        "sequence_digits": 0,
        "sequence_length": 0,
        "in_cisa_kev": resolved_kev,
        "kev_check_status": kev_check_status,
        "kev_snapshot_timestamp": kev_snapshot_timestamp,
        "kev_snapshot_version": kev_snapshot_version,
        "nvd_enriched": resolved_nvd,
        "cvss_v3_score": cvss_v3_score,
        "severity": resolved_severity,
        "exploitation_status": resolved_exploit,
        "source_reliability": resolved_reliability,
        "metadata": {},
    }

    def _fail(reason: str) -> Dict[str, Any]:
        base["rejection_reason"] = reason
        base["metadata"] = {
            "syntax_status": "INVALID_FORMAT",
            "existence_status": "UNKNOWN_EXISTENCE",
            "validation_state": "INVALID_FORMAT",
            "needs_review": True,
            "rejection_reason": reason,
        }
        return base

    if not isinstance(value, str) or not cleaned:
        return _fail("Empty or non-string CVE identifier.")
    if any( ch.isspace() for ch in cleaned ):
        return _fail("CVE identifier contains internal whitespace.")

    parts = cleaned.split("-")
    if len(parts) < 3:
        if not cleaned.upper().startswith("CVE-"):
            return _fail("Malformed prefix: CVE identifier must start with 'CVE-'.")
        return _fail("Missing CVE component: expected 'CVE-YYYY-NNNN' with year and sequence.")
    if len(parts) > 3:
        if not parts[0].upper() == "CVE":
            return _fail(f"Malformed prefix '{parts[0]}': expected 'CVE'.")
        return _fail("Malformed CVE structure: unexpected extra hyphenated component.")

    prefix_part, year_part, seq_part = parts[0], parts[1], parts[2]
    if prefix_part.upper() != "CVE":
        return _fail(f"Malformed prefix '{prefix_part}': expected 'CVE'.")
    if not year_part:
        return _fail("Missing CVE year component.")
    if not year_part.isdigit():
        return _fail(f"Non-numeric CVE year component '{year_part}'.")
    if len(year_part) != 4:
        return _fail(f"Invalid CVE year component '{year_part}' (must be a 4-digit year).")
    if not seq_part:
        return _fail("Missing CVE sequence component.")
    if not seq_part.isdigit():
        return _fail(f"Non-numeric CVE sequence component '{seq_part}'.")
    if len(seq_part) < 4:
        return _fail(
            f"CVE sequence component '{seq_part}' has {len(seq_part)} digit(s); minimum is 4 digits."
        )
    if len(seq_part) > 19:
        return _fail(
            f"CVE sequence component '{seq_part}' has {len(seq_part)} digits; maximum allowed is 19 digits."
        )
    if int(seq_part) == 0:
        return _fail("CVE sequence component cannot be all zeros.")
    if len(seq_part) > 4 and seq_part.startswith("0"):
        return _fail(
            f"Invalid CVE sequence '{seq_part}': sequence numbers with 5 or more digits must not have leading zeros."
        )

    canon = f"CVE-{year_part}-{seq_part}"
    existence_status = "VERIFIED_EXISTENCE" if verified_by else "UNKNOWN_EXISTENCE"
    validation_state = existence_status

    base.update(
        {
            "canonical_id": canon,
            "canonical": canon,
            "observable_type": "vulnerability",
            "is_valid": True,
            "is_valid_format": True,
            "syntax_status": "VALID_FORMAT",
            "existence_status": existence_status,
            "validation_state": validation_state,
            "existence_verified_by": verified_by,
            "needs_review": False,
            "rejection_reason": None,
            "year": int(year_part),
            "sequence": seq_part,
            "sequence_digits": len(seq_part),
            "sequence_length": len(seq_part),
        }
    )
    base["metadata"] = {
        "year": int(year_part),
        "sequence": seq_part,
        "sequence_digits": len(seq_part),
        "sequence_length": len(seq_part),
        "syntax_status": "VALID_FORMAT",
        "existence_status": existence_status,
        "validation_state": validation_state,
        "existence_verified_by": verified_by,
        "in_cisa_kev": resolved_kev,
        "kev_check_status": kev_check_status,
        "kev_snapshot_timestamp": kev_snapshot_timestamp,
        "kev_snapshot_version": kev_snapshot_version,
        "nvd_enriched": resolved_nvd,
        "cvss_v3_score": cvss_v3_score,
        "severity": resolved_severity,
        "exploitation_status": resolved_exploit,
        "source_reliability": resolved_reliability,
        "needs_review": False,
    }
    return base


def normalize_cve(value: str, **kwargs: Any) -> Dict[str, Any]:
    """Normalize a CVE identifier while preserving raw input and validation states."""
    return validate_cve_id(value, **kwargs)


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------
_SUBTYPE_KIND: Dict[str, str] = {
    "ipv4-addr": "ip", "ipv4": "ip", "ipv6-addr": "ip", "ipv6": "ip", "ip": "ip",
    "ipv4-cidr": "cidr", "ipv6-cidr": "cidr", "cidr": "cidr",
    "domain-name": "domain", "domain": "domain", "hostname": "domain",
    "url": "url",
    "md5": "hash", "file:md5": "hash", "sha1": "hash", "sha-1": "hash", "file:sha1": "hash",
    "sha256": "hash", "sha-256": "hash", "file:sha256": "hash",
    "email": "email", "email-addr": "email",
    "network-endpoint": "ip",
    "cve": "cve", "vulnerability": "cve",
}


def _infer_and_normalize(clean: str) -> Dict[str, Any]:
    if _SCHEME_PREFIX_RE.match(clean):
        return normalize_url(clean)
    if clean.upper().startswith("CVE-"):
        return normalize_cve(clean)
    if _CIDR_SHAPE_RE.fullmatch(clean):
        return normalize_cidr(clean)
    if re.fullmatch(r"[0-9.:\[\]A-Fa-f]+", clean) and ("." in clean or ":" in clean):
        ip_res = normalize_ip(clean)
        if ip_res["is_valid"]:
            return ip_res
        if re.fullmatch(r"[0-9.:]+", clean):
            return ip_res  # numeric but invalid (e.g. leading zeros): report IP rejection
    if _HEX_RE.fullmatch(clean) and len(clean) in HASH_LENGTH_TO_TYPE:
        return normalize_hash(clean)
    if "@" in clean:
        return normalize_email(clean)
    return normalize_domain(clean)


def normalize_observable(value: str, sub_type: str = "") -> Dict[str, Any]:
    """
    Refang and normalize an observable. A declared observable `sub_type` selects the
    normalizer; collector-specific sub-types (e.g. `c2-endpoint`, `url-probe`) fall
    back to unambiguous content inference. The original input is always retained.
    """
    original = value
    refanged = refang_text(value if isinstance(value, str) else str(value or "")).strip()
    st = (sub_type or "").strip().lower()
    kind = _SUBTYPE_KIND.get(st) or ("url" if st.startswith("url-") else None)

    if kind == "ip":
        res = normalize_ip(refanged)
    elif kind == "cidr":
        res = normalize_cidr(refanged)
    elif kind == "domain":
        res = normalize_domain(refanged)
    elif kind == "url":
        res = normalize_url(refanged)
    elif kind == "hash":
        res = normalize_hash(refanged, expected_type=st)
    elif kind == "email":
        res = normalize_email(refanged)
    elif kind == "cve":
        res = normalize_cve(refanged)
    else:
        res = _infer_and_normalize(refanged) if refanged else _reject(_result(original, refanged), "Empty input.")
    res["original_value"] = original
    res["refanged_value"] = refanged
    res["declared_sub_type"] = st
    return res


def canonicalize_observable(value: str, sub_type: str = "") -> Tuple[str, str]:
    """
    Return (canonical_value, detected_sub_type). Backward-compatible wrapper:
      * Valid observables return their canonical value.
      * Inputs that cannot be normalized unambiguously are returned refanged and
        stripped but otherwise UNCHANGED (never coerced into another type).
      * A declared `sub_type` is preserved; otherwise the inferred type is returned.
    """
    res = normalize_observable(value, sub_type)
    declared = (sub_type or "").strip().lower()
    if res["is_valid"]:
        return str(res["canonical"]), declared or str(res["observable_type"])
    return res["refanged_value"], declared or "observable"


_INDICATOR_SUBTYPE_ALIASES: Dict[str, str] = {
    "domain": "domain-name",
    "file-sha256": "file:sha256",
    "sha256_hash": "file:sha256",
    "sha256": "file:sha256",
    "sha-256": "file:sha256",
    "file-sha1": "file:sha1",
    "sha1_hash": "file:sha1",
    "sha1": "file:sha1",
    "sha-1": "file:sha1",
    "file-md5": "file:md5",
    "md5_hash": "file:md5",
    "md5": "file:md5",
}


def canonicalize_indicator_subtype(
    sub_type: str,
    canonical_value: str = "",
    inferred_sub_type: str = "",
) -> str:
    """
    Normalize synonymous indicator `sub_type` labels (`domain` -> `domain-name`,
    `file-sha256`/`sha256_hash`/`file-hash` -> `file:sha256`) while preserving
    all distinct subtypes (`ip:port`, `ipv4-scanner`, `url-endpoint`, etc.).
    """
    cleaned = str(sub_type or "").strip().lower()
    if not cleaned:
        return str(inferred_sub_type or "").strip().lower()
    if cleaned in _INDICATOR_SUBTYPE_ALIASES:
        return _INDICATOR_SUBTYPE_ALIASES[cleaned]
    if cleaned == "file-hash":
        val = str(canonical_value or "").strip()
        return HASH_LENGTH_TO_TYPE.get(len(val), str(inferred_sub_type or "file:sha256").strip().lower())
    return cleaned


# ---------------------------------------------------------------------------
# Warninglists
# ---------------------------------------------------------------------------
_NET = ipaddress.ip_network
WARNINGLIST_CIDRS: Tuple[Tuple[Any, str, str], ...] = (
    (_NET("10.0.0.0/8"), "MISP Warninglist: RFC1918 Private Network", "private_or_reserved"),
    (_NET("172.16.0.0/12"), "MISP Warninglist: RFC1918 Private Network", "private_or_reserved"),
    (_NET("192.168.0.0/16"), "MISP Warninglist: RFC1918 Private Network", "private_or_reserved"),
    (_NET("127.0.0.0/8"), "MISP Warninglist: Loopback Address", "private_or_reserved"),
    (_NET("::1/128"), "MISP Warninglist: IPv6 Loopback Address", "private_or_reserved"),
    (_NET("fc00::/7"), "MISP Warninglist: IPv6 Unique Local Address", "private_or_reserved"),
    (_NET("fe80::/10"), "MISP Warninglist: IPv6 Link-Local Address", "private_or_reserved"),
    (_NET("8.8.8.0/24"), "MISP Warninglist: Google Public DNS", "public_dns_resolver"),
    (_NET("8.8.4.0/24"), "MISP Warninglist: Google Public DNS", "public_dns_resolver"),
    (_NET("2001:4860:4860::8888/128"), "MISP Warninglist: Google Public DNS", "public_dns_resolver"),
    (_NET("2001:4860:4860::8844/128"), "MISP Warninglist: Google Public DNS", "public_dns_resolver"),
    (_NET("1.1.1.0/24"), "MISP Warninglist: Cloudflare Public DNS", "public_dns_resolver"),
    (_NET("1.0.0.0/24"), "MISP Warninglist: Cloudflare Public DNS", "public_dns_resolver"),
    (_NET("2606:4700:4700::1111/128"), "MISP Warninglist: Cloudflare Public DNS", "public_dns_resolver"),
    (_NET("2606:4700:4700::1001/128"), "MISP Warninglist: Cloudflare Public DNS", "public_dns_resolver"),
    (_NET("9.9.9.0/24"), "MISP Warninglist: Quad9 Public DNS", "public_dns_resolver"),
    (_NET("104.16.0.0/12"), "MISP Warninglist: Cloudflare Shared CDN", "shared_cdn"),
    (_NET("172.64.0.0/13"), "MISP Warninglist: Cloudflare Shared CDN", "shared_cdn"),
    (_NET("151.101.0.0/16"), "MISP Warninglist: Fastly Shared CDN", "shared_cdn"),
)
# Backward-compatible IPv4-only view
BUILTIN_WARNINGLIST_CIDRS: Tuple[Tuple[Any, str], ...] = tuple(
    (n, name) for n, name, _ in WARNINGLIST_CIDRS if n.version == 4
)

# Domains wholly operated by a single benign organisation. Exact and label-boundary
# subdomain matches are warninglist hits, EXCEPT hosts listed in TENANT_CONTENT_HOSTS.
BENIGN_SERVICE_DOMAINS: Dict[str, str] = {
    "google.com": "MISP Warninglist: Top Benign Domain (Google)",
    "microsoft.com": "MISP Warninglist: Top Benign Domain (Microsoft)",
    "login.microsoftonline.com": "MISP Warninglist: Microsoft Entra ID Shared Login",
    "cloudflare.com": "MISP Warninglist: Shared CDN Provider",
    "wiz.io": "MISP Warninglist: Security Vendor Blog Domain",
    "datadoghq.com": "MISP Warninglist: Security Vendor Blog Domain",
    "paloaltonetworks.com": "MISP Warninglist: Security Vendor Blog Domain",
    "cisa.gov": "MISP Warninglist: Government Advisory Domain",
    "mitre.org": "MISP Warninglist: Standards Organization Domain",
    "virustotal.com": "MISP Warninglist: Security Platform Domain",
    "abuse.ch": "MISP Warninglist: Threat Feed Provider Domain",
    "aikido.dev": "MISP Warninglist: Security Vendor Blog Domain",
    "socket.dev": "MISP Warninglist: Security Vendor Blog Domain",
    "stepsecurity.io": "MISP Warninglist: Security Vendor Blog Domain",
    "groq.com": "MISP Warninglist: Shared AI API Provider",
    "openai.com": "MISP Warninglist: Shared AI API Provider",
    "anthropic.com": "MISP Warninglist: Shared AI API Provider",
}
# Hosts under benign-organisation domains that serve customer/tenant-controlled content.
TENANT_CONTENT_HOSTS: Set[str] = {
    "sites.google.com", "docs.google.com", "drive.google.com", "storage.cloud.google.com",
}

# Shared multi-tenant provider domains. Only the provider apex itself, or hosts that
# match PROVIDER_SERVICE_ENDPOINT_PATTERNS, are provider infrastructure. Any other
# subdomain (bucket, storage account, web app, CDN distribution) is a TENANT RESOURCE.
SHARED_PROVIDER_DOMAINS: Dict[str, str] = {
    "amazonaws.com": "MISP Warninglist: Shared Cloud Service Root (AWS)",
    "s3.amazonaws.com": "MISP Warninglist: Shared Cloud Storage Root (AWS S3)",
    "cloudfront.net": "MISP Warninglist: Shared CDN Root (AWS CloudFront)",
    "googleapis.com": "MISP Warninglist: Shared Cloud Service Root (GCP)",
    "storage.googleapis.com": "MISP Warninglist: Shared Cloud Storage Domain (GCS)",
    "appspot.com": "MISP Warninglist: Shared PaaS Root (Google App Engine)",
    "windows.net": "MISP Warninglist: Shared Azure Domain",
    "blob.core.windows.net": "MISP Warninglist: Shared Cloud Storage Root (Azure Blob)",
    "azurewebsites.net": "MISP Warninglist: Shared PaaS Root (Azure App Service)",
    "azure.com": "MISP Warninglist: Shared Azure Root",
    "github.com": "MISP Warninglist: Shared Code Hosting (GitHub)",
    "githubusercontent.com": "MISP Warninglist: Shared Code Hosting (GitHub User Content)",
    "raw.githubusercontent.com": "MISP Warninglist: Shared Code Hosting (GitHub Raw)",
    "akamai.net": "MISP Warninglist: Shared CDN Provider",
}
_AWS_REGION = r"[a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]+-\d"
PROVIDER_SERVICE_ENDPOINT_PATTERNS: Tuple[Pattern[str], ...] = (
    re.compile(rf"s3(?:[.-](?:dualstack\.)?{_AWS_REGION})?\.amazonaws\.com"),
    re.compile(
        rf"(?:sts|iam|ec2|ssm|lambda|kms|sqs|sns|logs|monitoring|cloudtrail|secretsmanager|organizations)"
        rf"(?:[.-]{_AWS_REGION})?\.amazonaws\.com"
    ),
    re.compile(r"(?:blob|queue|table|file|dfs)\.core\.windows\.net"),
    re.compile(r"(?:management|portal)\.azure\.com"),
    re.compile(r"(?:www|storage|oauth2|accounts)\.googleapis\.com"),
    re.compile(r"(?:api|gist)\.github\.com"),
    re.compile(r"raw\.githubusercontent\.com"),
)

# Backward-compatible merged view (exact-match keys)
BUILTIN_WARNINGLIST_DOMAINS: Dict[str, str] = {**BENIGN_SERVICE_DOMAINS, **SHARED_PROVIDER_DOMAINS}


def _dns_suffix_match(host: str, domain: str) -> Optional[str]:
    """DNS label-boundary match: 'exact', 'subdomain', or None (never substring)."""
    if host == domain:
        return "exact"
    if host.endswith("." + domain):
        return "subdomain"
    return None


def _longest_match(host: str, table: Dict[str, str]) -> Tuple[Optional[str], Optional[str]]:
    for dom in sorted(table, key=len, reverse=True):
        mt = _dns_suffix_match(host, dom)
        if mt:
            return dom, mt
    return None, None


def evaluate_warninglist(value: str, sub_type: str = "") -> Dict[str, Any]:
    """
    Structured warninglist evaluation. This is an INFRASTRUCTURE CLASSIFICATION only:
    it never asserts a threat assessment (`threat_assessment` is always 'NOT_ASSESSED'),
    never erases evidence and never suppresses investigation
    (`suppresses_investigation` is always False).
    """
    norm = normalize_observable(value, sub_type)
    out: Dict[str, Any] = {
        "input": value,
        "observable_type": norm.get("observable_type"),
        "host": None,
        "matched_entry": None,
        "match_type": None,
        "list_name": None,
        "category": None,
        "is_warninglist_hit": False,
        "threat_assessment": "NOT_ASSESSED",
        "suppresses_investigation": False,
        "rationale": "",
    }

    otype = norm.get("observable_type")
    meta = norm.get("metadata") or {}
    host: Optional[str] = None
    url_path, url_query = None, None
    ip_obj = None
    net_obj = None

    if norm["is_valid"]:
        if otype == "url":
            host = meta.get("host")
            url_path, url_query = meta.get("path"), meta.get("query")
            if meta.get("host_type") in ("ipv4-addr", "ipv6-addr"):
                ip_obj = ipaddress.ip_address(host)
        elif otype in ("ipv4-addr", "ipv6-addr"):
            host = norm["canonical"]
            ip_obj = ipaddress.ip_address(host)
        elif otype == "network-endpoint":
            host = meta.get("ip")
            ip_obj = ipaddress.ip_address(host)
        elif otype in ("ipv4-cidr", "ipv6-cidr"):
            net_obj = ipaddress.ip_network(norm["canonical"])
        elif otype == "domain-name":
            host = norm["canonical"]
        elif otype == "email-addr":
            out["host"] = meta.get("domain")
            out["rationale"] = "Email addresses are individual mailboxes; provider domains never make them benign."
            return out
        else:
            return out
    else:
        raw = norm.get("refanged_value") or ""
        if "://" in raw:
            try:
                host = (urlsplit(raw).hostname or "").lower().rstrip(".") or None
            except ValueError:
                host = None
        else:
            host = raw.lower().rstrip(".") or None
    out["host"] = host

    if host == "169.254.169.254":
        out["category"] = "cloud_instance_metadata_service"
        out["rationale"] = "Cloud IMDS endpoint is a valid attack-probe signature, not benign noise."
        return out

    if ip_obj is not None or net_obj is not None:
        for net, name, cat in WARNINGLIST_CIDRS:
            if ip_obj is not None and ip_obj.version == net.version and ip_obj in net:
                hit = True
            elif net_obj is not None and net_obj.version == net.version and net_obj.subnet_of(net):
                hit = True
            else:
                hit = False
            if hit:
                out.update(matched_entry=str(net), match_type="cidr", list_name=name,
                           category=cat, is_warninglist_hit=True,
                           rationale="Address falls within a warninglisted network range.")
                return out
        return out

    if not host:
        return out

    dom, mt = _longest_match(host, BENIGN_SERVICE_DOMAINS)
    if dom:
        if host in TENANT_CONTENT_HOSTS:
            out.update(matched_entry=dom, match_type=mt, category="tenant_resource_on_shared_provider",
                       rationale=f"'{host}' serves tenant-controlled content under '{dom}'; not benign by association.")
            return out
        out.update(matched_entry=dom, match_type=mt, list_name=BENIGN_SERVICE_DOMAINS[dom],
                   category="benign_service", is_warninglist_hit=True,
                   rationale=f"Host '{host}' is operated by the organisation owning '{dom}'.")
        return out

    dom, mt = _longest_match(host, SHARED_PROVIDER_DOMAINS)
    if dom:
        provider_host = mt == "exact" or any(p.fullmatch(host) for p in PROVIDER_SERVICE_ENDPOINT_PATTERNS)
        if not provider_host:
            out.update(
                matched_entry=dom,
                match_type=mt,
                category="tenant_resource_on_shared_provider",
                is_warninglist_hit=False,
                rationale=(
                    f"'{host}' is a tenant-controlled resource hosted on shared provider '{dom}'. "
                    "Provider ownership does not establish that tenant resources are benign."
                ),
            )
        else:
            has_tenant_path = otype == "url" and ((url_path not in (None, "", "/")) or bool(url_query))
            out.update(
                matched_entry=dom,
                match_type=mt,
                list_name=SHARED_PROVIDER_DOMAINS[dom],
                category="shared_provider_infrastructure",
                is_warninglist_hit=True,
                has_tenant_path=has_tenant_path,
                rationale=(
                    f"'{host}' is provider-operated service infrastructure of '{dom}'. "
                    "A cloud-provider domain match does not establish that associated content or tenants are benign."
                ),
            )
    return out


def check_warninglist(
    value: str,
    sub_type: str = "",
    custom_warninglists: Optional[Dict[str, str]] = None,
) -> Optional[str]:
    """
    Return the matched warninglist name when the observable is benign/shared
    PROVIDER INFRASTRUCTURE, else None. Tenant resources on shared providers are
    never returned as hits. Custom warninglists use exact host matching.
    """
    ev = evaluate_warninglist(value, sub_type)
    if ev["is_warninglist_hit"]:
        return ev["list_name"]
    host = ev.get("host")
    if custom_warninglists and host and host in custom_warninglists:
        return custom_warninglists[host]
    return None


# ---------------------------------------------------------------------------
# Extraction
# ---------------------------------------------------------------------------
def extract_observables_from_text(text: str) -> Dict[str, List[str]]:
    """
    Extract structured observables (CVEs, MITRE IDs, IPv4/IPv6, URLs, domains,
    MD5/SHA-1/SHA-256, emails) from unstructured or defanged text. Every candidate
    is validated by its strict normalizer; invalid/ambiguous candidates are dropped.
    """
    refanged = refang_text(text or "")

    cves: List[str] = []
    seen_cves: Set[str] = set()
    for m in CVE_RE.findall(refanged):
        cve_check = validate_cve_id(m)
        if cve_check["is_valid_format"] and cve_check["canonical_id"] not in seen_cves:
            seen_cves.add(cve_check["canonical_id"])
            cves.append(cve_check["canonical_id"])
    cves.sort()
    mitre_ids = sorted({m.upper() for m in MITRE_TECH_RE.findall(refanged)})
    sha256s = sorted({m.lower() for m in SHA256_RE.findall(refanged)})
    sha1s = sorted({m.lower() for m in SHA1_RE.findall(refanged)})
    md5s = sorted({m.lower() for m in MD5_RE.findall(refanged)})

    ipv4s: Set[str] = set()
    for cand in _IPV4_CANDIDATE_RE.findall(refanged):
        r = normalize_ip(cand)
        if r["is_valid"] and r["observable_type"] == "ipv4-addr":
            ipv4s.add(r["canonical"])
    ipv6s: Set[str] = set()
    for cand in _IPV6_CANDIDATE_RE.findall(refanged):
        if "::" not in cand and cand.count(":") != 7:
            continue
        r = normalize_ip(cand)
        if r["is_valid"] and r["observable_type"] == "ipv6-addr":
            ipv6s.add(r["canonical"])

    urls: Set[str] = set()
    for u in URL_RE.findall(refanged):
        u_clean = u.rstrip(".,;:)]>'\"")
        r = normalize_url(u_clean)
        if not r["is_valid"]:
            continue
        if evaluate_warninglist(r["canonical"], "url")["is_warninglist_hit"]:
            continue
        urls.add(r["canonical"])

    text_wo_urls = URL_RE.sub(" ", refanged)
    emails: Set[str] = set()
    for e in EMAIL_EXTRACT_RE.findall(text_wo_urls):
        r = normalize_email(e)
        if r["is_valid"]:
            emails.add(r["canonical"])

    domains: Set[str] = set()
    for d in DOMAIN_RE.findall(refanged):
        d_low = d.lower().rstrip(".")
        tld = d_low.rsplit(".", 1)[-1]
        if tld in FALSE_DOMAIN_EXTENSIONS:
            continue
        if evaluate_warninglist(d_low, "domain-name")["is_warninglist_hit"]:
            continue
        domains.add(d_low)

    return {
        "cves": cves,
        "mitre_techniques": mitre_ids,
        "sha256": sha256s,
        "sha1": sha1s,
        "md5": md5s,
        "ipv4": sorted(ipv4s),
        "ipv6": sorted(ipv6s),
        "urls": sorted(urls),
        "domains": sorted(domains),
        "emails": sorted(emails),
    }


# ---------------------------------------------------------------------------
# Phase 4B.3.2: Cloud Native Identifier Normalization Rules (Section 2.3)
# ---------------------------------------------------------------------------

AWS_ARN_RE = re.compile(
    r"^arn:(?P<partition>[^:]+):(?P<service>[^:]+):(?P<region>[^:]*):(?P<account_id>[^:]*):(?P<resource>.+)$",
    re.IGNORECASE,
)
AWS_SERVICE_PRINCIPAL_RE = re.compile(
    r"^[a-z0-9]+(?:-[a-z0-9]+)*(?:\.[a-z0-9]+(?:-[a-z0-9]+)*)*\.amazonaws\.com\.?$",
    re.IGNORECASE,
)
AWS_ACCOUNT_ID_RE = re.compile(r"^\d{12}$")
AZURE_ARM_ID_RE = re.compile(
    r"^/subscriptions/(?P<subscription_id>[^/]+)(?:/resourcegroups/(?P<resource_group>[^/]+))?(?:/providers/(?P<provider>[^/]+)/(?P<resource>.+))?",
    re.IGNORECASE,
)
GUID_RE = re.compile(
    r"^(?:\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$"
)
UUID_RE = GUID_RE
GCP_RESOURCE_RE = re.compile(
    r"^(?://(?P<service>[^/]+)/)?projects/(?P<project>[^/]+)/(?P<path>.+)$"
)


def normalize_cloud_identifier(
    first_arg: Optional[str] = None,
    second_arg: Optional[str] = None,
    *,
    raw_id: Optional[str] = None,
    raw_native_id: Optional[str] = None,
    provider: Optional[str] = None,
    entity_type: str = "",
    entity_subtype: str = "",
    account_scope_id: Optional[str] = None,
    tenant_id: Optional[str] = None,
    region: Optional[str] = None,
    **kwargs: Any,
) -> Dict[str, Any]:
    """
    Provider-aware cloud identifier normalizer (Phase 4B.3.2 Section 2.3):
      - AWS ARNs: Standard 'arn:partition:service:region:account-id:resource'. Lowercase
        partition, service, and region; preserve exact casing of resource path.
        Distinguish STS Assumed-Role session ARNs from IAM Role ARNs via subtype.
      - Azure IDs: ARM resource IDs and Entra GUIDs normalized to lowercase in native_id,
        while raw_native_id preserves original casing.
      - GCP: Full and relative resource names normalized with canonical Project ID in
        account_scope_id and numeric Project Number in metadata.
      - Sentinels: Use 'UNSCOPED' for unknown tenant_id or account_scope_id, 'GLOBAL'
        for global resources (e.g. AWS managed policies).
    """
    cloud_providers = {"aws", "azure", "gcp", "kubernetes", "generic-cloud"}

    prov = (provider or "").strip().lower()
    raw_val = raw_native_id if raw_native_id is not None else raw_id

    if first_arg is not None:
        if str(first_arg).strip().lower() in cloud_providers and not prov:
            prov = str(first_arg).strip().lower()
            if second_arg is not None and raw_val is None:
                raw_val = second_arg
        else:
            if raw_val is None:
                raw_val = first_arg
            if second_arg is not None and not prov:
                prov = str(second_arg).strip().lower()

    if not prov:
        prov = "generic-cloud"

    clean_raw = str(raw_val or "").strip()
    if not clean_raw:
        return {
            "is_valid": False,
            "provider": prov,
            "native_id": None,
            "raw_native_id": raw_val,
            "account_scope_id": None,
            "tenant_id": None,
            "region": None,
            "entity_subtype": None,
            "rejection_reason": "Missing or empty cloud native identifier.",
            "metadata": {},
            "attributes": {},
        }

    if not prov:
        prov = (provider or "generic-cloud").strip().lower()
    sub = (entity_subtype or "").strip()
    resolved_account = (account_scope_id or "").strip() or "UNSCOPED"
    resolved_tenant = (tenant_id or "").strip() or "UNSCOPED"
    resolved_region = (region or "").strip().lower() or "global"
    metadata: Dict[str, Any] = {}

    if prov == "aws":
        m = AWS_ARN_RE.match(clean_raw)
        if m:
            part = m.group("partition").strip().lower()
            svc = m.group("service").strip().lower()
            reg = m.group("region").strip().lower()
            acc = m.group("account_id").strip()
            res = m.group("resource").strip()

            if reg:
                resolved_region = reg
            if acc and acc.lower() != "aws" and resolved_account == "UNSCOPED":
                resolved_account = acc
            elif acc.lower() == "aws" or (not acc and svc in ("iam", "s3", "cloudfront", "route53", "waf")):
                if "aws:policy" in clean_raw.lower() or res.lower().startswith("policy/"):
                    resolved_account = "GLOBAL"

            # Subtype classification based on ARN structure
            if svc == "sts" and (res.lower().startswith("assumed-role/") or "/assumed-role/" in res.lower()):
                sub = "assumed-role-session"
                if res.lower().startswith("assumed-role/"):
                    res = "assumed-role/" + res[13:]
                    parts = res[13:].split("/", 1)
                    if len(parts) >= 1:
                        metadata["assumed_role_name"] = parts[0]
                    if len(parts) >= 2:
                        metadata["session_name"] = parts[1]
                metadata["session_details"] = res
            elif svc == "iam" and res.lower().startswith("role/"):
                res = "role/" + res[5:]
                if not sub:
                    sub = "iam-role"
            elif svc == "iam" and res.lower().startswith("user/"):
                res = "user/" + res[5:]
                if not sub:
                    sub = "iam-user"
            elif svc == "iam" and res.lower() == "root":
                res = "root"
                if not sub:
                    sub = "account-root"
                if acc and acc.lower() != "aws":
                    resolved_account = acc
            elif svc == "iam" and res.lower().startswith("oidc-provider/"):
                res = "oidc-provider/" + res[14:]
                if not sub:
                    sub = "identity-provider"
            elif svc == "iam" and res.lower().startswith("saml-provider/"):
                res = "saml-provider/" + res[14:]
                if not sub:
                    sub = "identity-provider"
            elif svc == "iam" and (res.lower().startswith("policy/") or "policy" in res.lower()):
                if res.lower().startswith("policy/"):
                    res = "policy/" + res[7:]
                if not sub:
                    sub = "iam-managed-policy" if "aws:policy" in clean_raw.lower() or acc.lower() == "aws" or not acc else "iam-inline-policy"
            elif svc == "iam" and res.lower().startswith("group/"):
                res = "group/" + res[6:]
                if not sub:
                    sub = "group"
            elif svc == "s3":
                if not sub:
                    sub = "storage-bucket"

            norm_native_id = f"arn:{part}:{svc}:{reg}:{acc}:{res}"
        else:
            # Handle non-ARN AWS resource names, account roots, and service principals
            if clean_raw.startswith("s3://"):
                bucket_name = clean_raw[5:].split("/", 1)[0]
                norm_native_id = f"arn:aws:s3:::{bucket_name}"
                if not sub:
                    sub = "storage-bucket"

            # 2. Account root syntax: "111122223333:root"
            elif re.match(r"^\d{12}:root$", clean_raw, re.IGNORECASE):
                acc_num = clean_raw.split(":", 1)[0]
                norm_native_id = f"arn:aws:iam::{acc_num}:root"
                resolved_account = acc_num
                if not sub:
                    sub = "account-root"

            # 3. Bare 12-digit AWS account ID with explicit principal or account context
            elif clean_raw.isdigit() and len(clean_raw) == 12 and (
                entity_type == "cloud-principal"
                or sub in ("account-root", "external-account", "service-principal")
                or (entity_subtype or "").strip() in ("account-root", "external-account")
            ):
                norm_native_id = f"arn:aws:iam::{clean_raw}:root"
                resolved_account = clean_raw
                if not sub:
                    sub = "account-root"

            # 4. Bare numeric string with cloud-principal context that fails 12-digit length
            elif clean_raw.isdigit() and (
                entity_type == "cloud-principal"
                or sub in ("account-root", "external-account")
                or (entity_subtype or "").strip() in ("account-root", "external-account")
            ):
                return {
                    "is_valid": False,
                    "provider": prov,
                    "native_id": None,
                    "raw_native_id": clean_raw,
                    "account_scope_id": None,
                    "tenant_id": None,
                    "region": None,
                    "entity_subtype": None,
                    "rejection_reason": (
                        f"[INVALID_CLOUD_IDENTIFIER] AWS account ID must be exactly 12 numeric digits; got '{clean_raw}'."
                    ),
                    "metadata": {},
                    "attributes": {},
                }

            # 5. AWS Service Principal DNS name
            elif clean_raw.lower().rstrip(".").endswith(".amazonaws.com") or AWS_SERVICE_PRINCIPAL_RE.match(clean_raw):
                clean_dns = clean_raw.rstrip(".").lower()
                if not AWS_SERVICE_PRINCIPAL_RE.match(clean_dns):
                    return {
                        "is_valid": False,
                        "provider": prov,
                        "native_id": None,
                        "raw_native_id": clean_raw,
                        "account_scope_id": None,
                        "tenant_id": None,
                        "region": None,
                        "entity_subtype": None,
                        "rejection_reason": (
                            f"[INVALID_AWS_SERVICE_PRINCIPAL] Malformed AWS service principal '{clean_raw}'. "
                            f"Must be a valid AWS service hostname ending with '.amazonaws.com'."
                        ),
                        "metadata": {},
                        "attributes": {},
                    }
                norm_native_id = clean_dns
                if not sub or sub == "generic-principal":
                    sub = "service-principal"
                resolved_account = "AWS"
                resolved_region = "global"
                metadata["service_principal_domain"] = clean_dns

            # 6. Rejection of arbitrary external DNS names as AWS service principals
            elif ("." in clean_raw and not clean_raw.startswith("arn:")) and (
                entity_type == "cloud-principal"
                or sub in ("service-principal", "account-root", "external-account")
                or (entity_subtype or "").strip() == "service-principal"
            ):
                return {
                    "is_valid": False,
                    "provider": prov,
                    "native_id": None,
                    "raw_native_id": clean_raw,
                    "account_scope_id": None,
                    "tenant_id": None,
                    "region": None,
                    "entity_subtype": None,
                    "rejection_reason": (
                        f"[INVALID_AWS_SERVICE_PRINCIPAL] Arbitrary external DNS name '{clean_raw}' "
                        f"is not a valid AWS service principal. Must be a service hostname ending with '.amazonaws.com'."
                    ),
                    "metadata": {},
                    "attributes": {},
                }

            # Wildcard principal syntax: "*" or "arn:aws:iam::*:root"
            elif clean_raw in ("*", "arn:aws:iam::*:root"):
                norm_native_id = "*"
                if not sub or sub in ("generic-principal", ""):
                    sub = "wildcard-principal"
                resolved_account = "GLOBAL"
                resolved_region = "global"

            # Web identity federation providers (Cognito, Google, Facebook, etc.)
            elif clean_raw in ("cognito-identity.amazonaws.com", "accounts.google.com", "graph.facebook.com", "www.amazon.com"):
                norm_native_id = clean_raw
                if not sub or sub in ("generic-principal", "generic-resource", ""):
                    sub = "identity-provider"
                resolved_account = "GLOBAL"
                resolved_region = "global"

            else:
                norm_native_id = clean_raw

    elif prov == "azure":
        m_arm = AZURE_ARM_ID_RE.match(clean_raw)
        is_guid = bool(GUID_RE.match(clean_raw))
        canon_guid = clean_raw.strip("{}").lower() if is_guid else None

        # Check tenant_id validity if provided
        if resolved_tenant not in ("UNSCOPED", "GLOBAL", ""):
            # If not an ARM ID or if explicitly formatted as a UUID, validate tenant_id
            if not m_arm:
                if not GUID_RE.match(resolved_tenant):
                    return {
                        "is_valid": False,
                        "provider": prov,
                        "native_id": None,
                        "raw_native_id": clean_raw,
                        "account_scope_id": None,
                        "tenant_id": None,
                        "region": None,
                        "entity_subtype": None,
                        "rejection_reason": (
                            f"[INVALID_ENTRA_TENANT_ID] Entra tenant_id must be a valid 36-character UUID string; got '{resolved_tenant}'."
                        ),
                        "metadata": {},
                        "attributes": {},
                    }
                resolved_tenant = resolved_tenant.strip("{}").lower()
                metadata["tenant_id"] = resolved_tenant
            else:
                if GUID_RE.match(resolved_tenant):
                    resolved_tenant = resolved_tenant.strip("{}").lower()
                    metadata["tenant_id"] = resolved_tenant

        # Check appId validity if provided in kwargs
        app_id_val = kwargs.get("app_id") or kwargs.get("appId") or kwargs.get("client_id")
        if app_id_val is not None and str(app_id_val).strip():
            clean_app_id = str(app_id_val).strip()
            if not GUID_RE.match(clean_app_id):
                return {
                    "is_valid": False,
                    "provider": prov,
                    "native_id": None,
                    "raw_native_id": clean_raw,
                    "account_scope_id": None,
                    "tenant_id": None,
                    "region": None,
                    "entity_subtype": None,
                    "rejection_reason": (
                        f"[INVALID_ENTRA_APP_ID] Application ID (appId) must be a valid 36-character UUID string; got '{clean_app_id}'."
                    ),
                    "metadata": {},
                    "attributes": {},
                }
            clean_app_id = clean_app_id.strip("{}").lower()
            metadata["app_id"] = clean_app_id
            metadata["client_id"] = clean_app_id

        if m_arm:
            # Azure Resource Manager resource ID
            norm_native_id = clean_raw.lower()
            sub_id = m_arm.group("subscription_id")
            if sub_id and resolved_account == "UNSCOPED":
                resolved_account = sub_id.strip("{}").lower() if GUID_RE.match(sub_id) else sub_id.lower()
                metadata["subscription_id"] = resolved_account
            rg = m_arm.group("resource_group")
            if rg:
                metadata["resource_group"] = rg.lower()
            if "Microsoft.ManagedIdentity" in clean_raw or sub == "managed-identity":
                sub = "managed-identity"
                metadata["managed_identity_type"] = "user-assigned"
                metadata["arm_resource_id"] = norm_native_id
            elif not sub:
                sub = "generic-resource"

        elif sub == "tenant":
            if not is_guid:
                return {
                    "is_valid": False,
                    "provider": prov,
                    "native_id": None,
                    "raw_native_id": clean_raw,
                    "account_scope_id": None,
                    "tenant_id": None,
                    "region": None,
                    "entity_subtype": None,
                    "rejection_reason": (
                        f"[INVALID_ENTRA_TENANT_ID] Entra tenant identifier must be a valid 36-character UUID; got '{clean_raw}'."
                    ),
                    "metadata": {},
                    "attributes": {},
                }
            norm_native_id = canon_guid
            resolved_tenant = canon_guid
            resolved_account = canon_guid
            metadata["is_tenant"] = True
            metadata["tenant_id"] = canon_guid

        elif sub in ("external-identity-provider", "identity-provider"):
            if clean_raw.startswith("http://") or clean_raw.startswith("https://") or ("." in clean_raw and not is_guid):
                norm_native_id = clean_raw.rstrip("/").lower()
                metadata["issuer"] = norm_native_id
                if resolved_tenant == "UNSCOPED":
                    resolved_tenant = "GLOBAL"
                if resolved_account == "UNSCOPED":
                    resolved_account = "GLOBAL"
            elif is_guid:
                norm_native_id = canon_guid
                metadata["is_guid"] = True
            else:
                norm_native_id = clean_raw.lower()

        elif sub in (
            "user", "guest-user", "human-user", "group", "service-principal",
            "app-registration", "oauth-application", "directory-role"
        ) or (sub == "managed-identity" and not m_arm):
            if not is_guid:
                return {
                    "is_valid": False,
                    "provider": prov,
                    "native_id": None,
                    "raw_native_id": clean_raw,
                    "account_scope_id": None,
                    "tenant_id": None,
                    "region": None,
                    "entity_subtype": None,
                    "rejection_reason": (
                        f"[INVALID_ENTRA_OBJECT_ID] Entra directory object of subtype '{sub}' requires a valid "
                        f"36-character UUID directory object ID as native_id; got '{clean_raw}'."
                    ),
                    "metadata": {},
                    "attributes": {},
                }
            norm_native_id = canon_guid
            metadata["is_guid"] = True
            metadata["object_id"] = canon_guid

        elif is_guid:
            norm_native_id = canon_guid
            metadata["is_guid"] = True
            metadata["object_id"] = canon_guid
            if not sub:
                sub = "service-principal" if entity_type == "cloud-principal" else "generic-resource"

        else:
            if entity_type == "cloud-principal" or sub in ("user", "guest-user", "service-principal", "directory-role", "app-registration"):
                return {
                    "is_valid": False,
                    "provider": prov,
                    "native_id": None,
                    "raw_native_id": clean_raw,
                    "account_scope_id": None,
                    "tenant_id": None,
                    "region": None,
                    "entity_subtype": None,
                    "rejection_reason": (
                        f"[INVALID_ENTRA_IDENTIFIER] Entra entity of type '{entity_type or 'cloud-entity'}' requires a valid UUID directory object ID or ARM resource ID; got '{clean_raw}'."
                    ),
                    "metadata": {},
                    "attributes": {},
                }
            norm_native_id = clean_raw.lower()

        # Handle guest-user attributes
        if sub == "guest-user":
            metadata["is_guest"] = True
            htid = kwargs.get("home_tenant_id")
            if htid is not None and str(htid).strip():
                clean_htid = str(htid).strip()
                if not GUID_RE.match(clean_htid):
                    return {
                        "is_valid": False,
                        "provider": prov,
                        "native_id": None,
                        "raw_native_id": clean_raw,
                        "account_scope_id": None,
                        "tenant_id": None,
                        "region": None,
                        "entity_subtype": None,
                        "rejection_reason": (
                            f"[INVALID_ENTRA_TENANT_ID] Guest home_tenant_id must be a valid 36-character UUID string; got '{clean_htid}'."
                        ),
                        "metadata": {},
                        "attributes": {},
                    }
                metadata["home_tenant_id"] = clean_htid.strip("{}").lower()
            upn_val = kwargs.get("upn") or kwargs.get("user_principal_name") or kwargs.get("display_name")
            if upn_val and ("#EXT#" in str(upn_val) or "@" in str(upn_val)):
                metadata["user_principal_name"] = str(upn_val).strip()

        # Handle managed-identity attributes
        if sub == "managed-identity":
            mi_type = kwargs.get("managed_identity_type")
            if mi_type is not None and str(mi_type).strip():
                clean_mi_type = str(mi_type).strip().lower()
                if clean_mi_type not in ("system-assigned", "user-assigned"):
                    return {
                        "is_valid": False,
                        "provider": prov,
                        "native_id": None,
                        "raw_native_id": clean_raw,
                        "account_scope_id": None,
                        "tenant_id": None,
                        "region": None,
                        "entity_subtype": None,
                        "rejection_reason": (
                            f"[INVALID_MANAGED_IDENTITY_TYPE] managed_identity_type must be 'system-assigned' or 'user-assigned'; got '{mi_type}'."
                        ),
                        "metadata": {},
                        "attributes": {},
                    }
                metadata["managed_identity_type"] = clean_mi_type
            if kwargs.get("target_resource_id"):
                metadata["target_resource_id"] = str(kwargs["target_resource_id"]).strip().lower()
            if kwargs.get("arm_resource_id") and "arm_resource_id" not in metadata:
                metadata["arm_resource_id"] = str(kwargs["arm_resource_id"]).strip().lower()

        # Tenant-scoped directory objects populate account_scope_id with tenant_id
        is_tenant_scoped_dir_obj = sub in (
            "user", "guest-user", "human-user", "group", "service-principal",
            "app-registration", "oauth-application", "directory-role", "tenant"
        ) or (sub == "managed-identity" and is_guid and not m_arm)

        if is_tenant_scoped_dir_obj:
            if resolved_tenant != "UNSCOPED":
                if resolved_account == "UNSCOPED":
                    resolved_account = resolved_tenant
            elif resolved_account != "UNSCOPED" and GUID_RE.match(resolved_account):
                resolved_tenant = resolved_account.strip("{}").lower()
                resolved_account = resolved_tenant

    elif prov == "gcp":
        from cti.gcp_ontology import normalize_gcp_identifier_internal
        return normalize_gcp_identifier_internal(
            clean_raw=clean_raw,
            raw_val=raw_val,
            entity_type=entity_type,
            entity_subtype=sub,
            account_scope_id=account_scope_id,
            tenant_id=tenant_id,
            region=region,
            **kwargs,
        )

    elif prov == "kubernetes":
        norm_native_id = clean_raw.lower()
        if ":" in clean_raw and not clean_raw.startswith("/"):
            parts = clean_raw.split(":")
            if len(parts) >= 2 and resolved_account == "UNSCOPED":
                resolved_account = parts[0].strip()

    else:
        norm_native_id = clean_raw

    return {
        "is_valid": True,
        "provider": prov,
        "native_id": norm_native_id,
        "raw_native_id": clean_raw,
        "account_scope_id": resolved_account,
        "tenant_id": resolved_tenant,
        "region": resolved_region,
        "entity_subtype": sub,
        "metadata": metadata,
        "attributes": metadata,
        "rejection_reason": None,
    }


def normalize_entra_identifier(
    raw_id: str,
    *,
    tenant_id: Optional[str] = None,
    entity_type: str = "cloud-principal",
    entity_subtype: str = "",
    account_scope_id: Optional[str] = None,
    app_id: Optional[str] = None,
    **kwargs: Any,
) -> Dict[str, Any]:
    """
    Deterministic normalizer for Microsoft Entra ID identifiers (Phase 4B.3.4B).
    Enforces UUIDv4 format for Directory Object IDs and Tenant GUIDs,
    separates Application ID (appId) from Object IDs, and populates
    tenant and account scopes deterministically.
    """
    return normalize_cloud_identifier(
        raw_id=raw_id,
        provider="azure",
        entity_type=entity_type,
        entity_subtype=entity_subtype,
        account_scope_id=account_scope_id,
        tenant_id=tenant_id,
        app_id=app_id,
        **kwargs,
    )


def normalize_gcp_identifier(
    raw_id: str,
    *,
    entity_type: str = "",
    entity_subtype: str = "",
    account_scope_id: Optional[str] = None,
    tenant_id: Optional[str] = None,
    region: Optional[str] = None,
    **kwargs: Any,
) -> Dict[str, Any]:
    """
    Deterministic normalizer for Google Cloud Platform (GCP) identifiers (Phase 4B.3.5B).
    """
    return normalize_cloud_identifier(
        raw_id=raw_id,
        provider="gcp",
        entity_type=entity_type,
        entity_subtype=entity_subtype,
        account_scope_id=account_scope_id,
        tenant_id=tenant_id,
        region=region,
        **kwargs,
    )

