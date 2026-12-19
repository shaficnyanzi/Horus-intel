"""
CVE Intelligence, CVE Record v5 (CIRCL / CVE.org) & Cloudflare Zero Wire Engine
===============================================================================
Ported and adapted from myIntel (`cve-parsers.ts` & `cve-feed.ts`) to provide:
  1. SSRF-safe Cloudflare Zero Wire JSON Feed & RSS/Atom ingestion (`radar.cloudflare.com` allowlist)
  2. Full CVE Record v5 (CNA + ADP SSVC, affected ranges, solutions, workarounds) & NVD 2.0 parsing
  3. CVSS v4.0 / v3.1 / v3.0 / v2.0 vector decoding (`parse_cvss_vector`)
  4. Strictly evidence-locked deterministic CVE executive briefings (`build_cve_briefing`)
  5. Live `sync_live_cve_watch`, single-CVE hydration (`fetch_cve_detail_record`), and local inspection
"""

from __future__ import annotations

import datetime as dt
import email.utils
import html as html_lib
import json
import requests
import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import quote, urlparse

from cti.database import CTIGraphDB
from cti.http_client import CachedHttpClient

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CIRCL_RECENT_CVELISTV5_URL = "https://vulnerability.circl.lu/api/vulnerability/?source=cvelistv5&per_page=80"
CIRCL_CVE_V5_DETAIL_URL = "https://cve.circl.lu/api/cve/{cve_id}"
NVD_V2_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"

_CVE_ID_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_STRICT_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_CWE_RE = re.compile(r"^CWE-\d+$")
_UNBOUNDED_VER_RE = re.compile(r"^(?:0|n/a|unspecified|\*)$", re.IGNORECASE)
_CDATA_RE = re.compile(r"<!\[CDATA\[([\s\S]*?)\]\]>")
_TAG_RE = re.compile(r"<[^>]+>")
_ITEM_BLOCK_RE = re.compile(r"<(item|entry)\b[\s\S]*?</\1>", re.IGNORECASE)
_TITLE_TAG_RE = re.compile(r"<title(?:\s[^>]*)?>([\s\S]*?)</title>", re.IGNORECASE)
_LINK_TAG_RE = re.compile(
    r"""<link(?:\s[^>]*href=["']([^"']+)["'][^>]*\/?>|>([\s\S]*?)</link>)""",
    re.IGNORECASE,
)
_DESC_TAG_RE = re.compile(
    r"<(?:description|summary|content)(?:\s[^>]*)?>([\s\S]*?)</(?:description|summary|content)>",
    re.IGNORECASE,
)
_DATE_TAG_RE = re.compile(
    r"<(?:pubDate|published|updated)(?:\s[^>]*)?>([\s\S]*?)</(?:pubDate|published|updated)>",
    re.IGNORECASE,
)

_AV_MAP: Dict[str, Tuple[str, str]] = {
    "N": ("Network (Remote)", "danger"),
    "A": ("Adjacent Network", "warn"),
    "L": ("Local Access", "neutral"),
    "P": ("Physical Access", "neutral"),
}
_AC_MAP: Dict[str, Tuple[str, str]] = {
    "L": ("Low (Trivial)", "danger"),
    "H": ("High", "neutral"),
}
_PR_MAP: Dict[str, Tuple[str, str]] = {
    "N": ("None (Unauthenticated)", "danger"),
    "L": ("Low Privileges", "warn"),
    "H": ("High (Admin)", "neutral"),
}
_UI_MAP: Dict[str, Tuple[str, str]] = {
    "N": ("None (Zero-click)", "danger"),
    "P": ("Passive Interaction", "warn"),
    "A": ("Active Interaction", "neutral"),
    "R": ("Required", "neutral"),
}
_SCOPE_MAP: Dict[str, Tuple[str, str]] = {
    "C": ("Changed (Escapes Boundary)", "danger"),
    "U": ("Unchanged", "neutral"),
}
_IMPACT_LEVEL: Dict[str, str] = {"H": "High", "L": "Low", "N": "None"}


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _utc_now_iso() -> str:
    return _utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def _unpack_http_result(res: Any) -> Tuple[int, str, Dict[str, Any]]:
    if isinstance(res, tuple):
        status = int(res[0])
        body = str(res[1] or "")
        return status, body, {}
    headers = getattr(res, "headers", None) or {}
    return int(getattr(res, "status_code", 0)), str(getattr(res, "text", "") or ""), dict(headers)


def _table_exists(db: CTIGraphDB, name: str) -> bool:
    row = db.conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (name,),
    ).fetchone()
    return row is not None


def _parse_any_date_iso(raw: Optional[str]) -> str:
    s = str(raw or "").strip()
    if not s:
        return _utc_now_iso()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        return f"{s}T12:00:00Z"
    try:
        parsed = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, TypeError, OverflowError):
        pass
    try:
        parsed_rfc = email.utils.parsedate_to_datetime(s)
        if parsed_rfc.tzinfo is None:
            parsed_rfc = parsed_rfc.replace(tzinfo=dt.timezone.utc)
        return parsed_rfc.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, TypeError, OverflowError):
        return _utc_now_iso()


def normalize_severity(raw: Any) -> str:
    s = str(raw or "").strip().lower()
    if s in ("critical", "high", "medium", "low"):
        return s
    return "unknown"


def severity_from_score(score: Optional[float]) -> str:
    if score is None:
        return "unknown"
    try:
        val = float(score)
    except (TypeError, ValueError):
        return "unknown"
    if val >= 9.0:
        return "critical"
    if val >= 7.0:
        return "high"
    if val >= 4.0:
        return "medium"
    if val > 0:
        return "low"
    return "unknown"


def _severity_rank(sev: str) -> int:
    return {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(normalize_severity(sev), 0)


def truncate_text(text: str, max_len: int = 320) -> str:
    clean = re.sub(r"\s+", " ", str(text or "")).strip()
    if len(clean) <= max_len:
        return clean
    return f"{clean[: max(1, max_len - 1)].rstrip()}…"


def strip_markup(raw: str) -> str:
    txt = _CDATA_RE.sub(r"\1", str(raw or ""))
    txt = _TAG_RE.sub(" ", txt)
    txt = html_lib.unescape(txt)
    return re.sub(r"\s+", " ", txt).strip()


def validate_zero_wire_feed_url(raw: Optional[str]) -> Optional[str]:
    """SSRF allowlist: accept ONLY HTTPS URLs on `radar.cloudflare.com`."""
    trimmed = str(raw or "").strip()
    if not trimmed:
        return None
    try:
        u = urlparse(trimmed)
        if u.scheme.lower() != "https":
            return None
        if (u.hostname or "").lower() != "radar.cloudflare.com":
            return None
        return trimmed
    except (ValueError, TypeError):
        return None


def is_safe_http_url(raw: Any) -> Optional[str]:
    """Allow ONLY http/https URLs; reject `javascript:`, `data:`, `file:`, etc."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        href = raw.strip()
        u = urlparse(href)
        if u.scheme.lower() in ("http", "https") and u.netloc:
            return href
        return None
    except (ValueError, TypeError):
        return None


def ensure_cve_intel_sources(db: CTIGraphDB) -> None:
    """Lazily register CIRCL CVE Record v5 and Cloudflare Zero Wire sources in SQLite `sources`."""
    db.register_source(
        source_id="circl-cve-v5",
        name="CVE.org / CIRCL CVE Record v5",
        admiralty_reliability="A",
        information_credibility="UNKNOWN",
        source_type="vulnerability-api",
        url="https://vulnerability.circl.lu",
        reliability_rationale="Official CVE Record v5 mirror aggregated by CIRCL with CNA and CISA ADP enrichment.",
    )
    db.register_source(
        source_id="cloudflare-zero-wire",
        name="Cloudflare Radar Zero Wire CVEs",
        admiralty_reliability="A",
        information_credibility="UNKNOWN",
        source_type="vulnerability-feed",
        url="https://radar.cloudflare.com/zero-wire/cves",
        reliability_rationale="Cloudflare Radar Zero Wire real-time CVE intelligence feed.",
    )


def extract_cvss_from_metrics(metrics: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Extract highest-priority CVSS score/severity/version from NVD 2.0 `metrics` object."""
    if not isinstance(metrics, dict):
        return {"score": None, "severity": "unknown", "version": None}

    order = [
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ]
    for key, version in order:
        lst = metrics.get(key)
        if not isinstance(lst, list) or not lst:
            continue
        picked = next((m for m in lst if isinstance(m, dict) and m.get("type") == "Primary"), lst[0])
        if not isinstance(picked, dict):
            continue
        cvss_data = picked.get("cvssData") if isinstance(picked.get("cvssData"), dict) else {}
        raw_score = cvss_data.get("baseScore")
        score: Optional[float] = None
        if isinstance(raw_score, (int, float)):
            score = float(raw_score)
        sev = normalize_severity(cvss_data.get("baseSeverity") or picked.get("baseSeverity"))
        if sev == "unknown":
            sev = severity_from_score(score)
        ver = str(cvss_data.get("version")) if cvss_data.get("version") else version
        return {"score": score, "severity": sev, "version": ver}

    return {"score": None, "severity": "unknown", "version": None}


def _format_affected_version(v: Dict[str, Any]) -> Optional[str]:
    if not isinstance(v, dict):
        return None
    if str(v.get("status") or "affected").lower() == "unaffected":
        return None
    raw_ver = str(v.get("version") or "").strip()
    is_unbounded = not raw_ver or bool(_UNBOUNDED_VER_RE.fullmatch(raw_ver))
    lt = str(v.get("lessThan") or "").strip()
    lte = str(v.get("lessThanOrEqual") or "").strip()

    if not is_unbounded and lt:
        return f">= {raw_ver}, < {lt}"
    if not is_unbounded and lte:
        return f">= {raw_ver}, <= {lte}"
    if lt:
        return f"< {lt}"
    if lte:
        return f"<= {lte}"
    return None if is_unbounded else raw_ver


def _extract_english_texts(items: Any) -> List[str]:
    if not isinstance(items, list):
        return []
    out: List[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        lang = str(item.get("lang") or "en").lower()
        if not lang.startswith("en"):
            continue
        txt = strip_markup(str(item.get("value") or ""))
        if txt:
            out.append(txt)
    return out


def extract_cve_v5_record(raw: Any) -> Optional[Dict[str, Any]]:
    """Parse a CIRCL / CVE.org CVE Record v5 payload into normalized summary fields."""
    if not isinstance(raw, dict):
        return None
    meta = raw.get("cveMetadata") if isinstance(raw.get("cveMetadata"), dict) else {}
    cve_id = str(meta.get("cveId") or "").upper().strip()
    if not _STRICT_CVE_RE.fullmatch(cve_id):
        return None
    if str(meta.get("state") or "").upper() == "REJECTED":
        return None

    containers = raw.get("containers") if isinstance(raw.get("containers"), dict) else {}
    cna = containers.get("cna") if isinstance(containers.get("cna"), dict) else {}
    adp_list = [a for a in (containers.get("adp") or []) if isinstance(a, dict)]

    descriptions = [d for d in (cna.get("descriptions") or []) if isinstance(d, dict)]
    en_desc = next((d for d in descriptions if str(d.get("lang") or "").lower().startswith("en")), descriptions[0] if descriptions else {})
    raw_desc = str(en_desc.get("value") or "")
    description = truncate_text(strip_markup(raw_desc), 320)

    vendor: Optional[str] = None
    product: Optional[str] = None
    for aff in cna.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        v = str(aff.get("vendor") or "").strip()
        p = str(aff.get("product") or "").strip()
        v_clean = v if v and v.lower() != "n/a" else None
        p_clean = p if p and p.lower() != "n/a" else None
        if v_clean or p_clean:
            vendor, product = v_clean, p_clean
            break

    cwes: List[str] = []
    for pt in cna.get("problemTypes") or []:
        if not isinstance(pt, dict):
            continue
        for desc in pt.get("descriptions") or []:
            if not isinstance(desc, dict):
                continue
            cid = str(desc.get("cweId") or "").strip()
            if _CWE_RE.fullmatch(cid) and cid not in cwes:
                cwes.append(cid)

    metric_blocks: List[Dict[str, Any]] = []
    if isinstance(cna.get("metrics"), list):
        metric_blocks.extend(m for m in cna["metrics"] if isinstance(m, dict))
    for adp in adp_list:
        if isinstance(adp.get("metrics"), list):
            metric_blocks.extend(m for m in adp["metrics"] if isinstance(m, dict))

    cvss_score: Optional[float] = None
    cvss_version: Optional[str] = None
    severity = "unknown"
    for key, fallback_ver in (("cvssV4_0", "4.0"), ("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV2_0", "2.0")):
        found = False
        for block in metric_blocks:
            m = block.get(key)
            if not isinstance(m, dict):
                continue
            raw_s = m.get("baseScore")
            cvss_score = float(raw_s) if isinstance(raw_s, (int, float)) else None
            cvss_version = str(m["version"]) if m.get("version") else fallback_ver
            sev = normalize_severity(m.get("baseSeverity"))
            severity = sev if sev != "unknown" else severity_from_score(cvss_score)
            found = True
            break
        if found:
            break

    raw_title = str(cna.get("title") or "").strip()
    first_sentence = re.split(r"[.!?](?:\s|$)", strip_markup(raw_desc))[0] if raw_desc else ""
    fallback_title = f"{vendor} {product}" if (vendor and product) else (product or vendor or first_sentence or cve_id)
    title = truncate_text(raw_title or fallback_title, 120)

    published = str(meta.get("datePublished") or _utc_now_iso())
    last_modified = str(meta["dateUpdated"]) if meta.get("dateUpdated") else None

    return {
        "id": cve_id,
        "title": title,
        "description": description,
        "severity": severity,
        "cvssScore": cvss_score,
        "cvssVersion": cvss_version,
        "epssScore": None,
        "epssPercentile": None,
        "kev": False,
        "ransomware": False,
        "kevAction": None,
        "kevDueDate": None,
        "vendor": vendor,
        "product": product,
        "published": published,
        "lastModified": last_modified,
        "cwes": cwes[:6],
        "sources": ["CVE.org / CIRCL"],
        "zeroWireUrl": f"https://radar.cloudflare.com/zero-wire/cves/{cve_id}",
        "nvdUrl": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    }


def extract_cve_v5_detail(raw: Any) -> Optional[Dict[str, Any]]:
    """Extract full CVE Record v5 detail including CVSS vector, SSVC, affected versions, solutions, and references."""
    base = extract_cve_v5_record(raw)
    if not base:
        return None

    meta = raw.get("cveMetadata") if isinstance(raw.get("cveMetadata"), dict) else {}
    containers = raw.get("containers") if isinstance(raw.get("containers"), dict) else {}
    cna = containers.get("cna") if isinstance(containers.get("cna"), dict) else {}
    adp_list = [a for a in (containers.get("adp") or []) if isinstance(a, dict)]

    descriptions = [d for d in (cna.get("descriptions") or []) if isinstance(d, dict)]
    en_desc = next((d for d in descriptions if str(d.get("lang") or "").lower().startswith("en")), descriptions[0] if descriptions else {})
    full_description = strip_markup(str(en_desc.get("value") or "")) or base["description"]
    assigner = str(meta["assignerShortName"]) if isinstance(meta.get("assignerShortName"), str) else None

    metric_blocks: List[Dict[str, Any]] = []
    if isinstance(cna.get("metrics"), list):
        metric_blocks.extend(m for m in cna["metrics"] if isinstance(m, dict))
    for adp in adp_list:
        if isinstance(adp.get("metrics"), list):
            metric_blocks.extend(m for m in adp["metrics"] if isinstance(m, dict))

    cvss_vector: Optional[str] = None
    for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
        for block in metric_blocks:
            m = block.get(key)
            if isinstance(m, dict) and isinstance(m.get("vectorString"), str):
                cvss_vector = m["vectorString"].strip()
                break
        if cvss_vector:
            break

    ssvc: Optional[Dict[str, str]] = None
    for block in metric_blocks:
        other = block.get("other")
        if isinstance(other, dict) and other.get("type") == "ssvc":
            content = other.get("content") if isinstance(other.get("content"), dict) else {}
            options = content.get("options") if isinstance(content.get("options"), list) else []
            parsed_ssvc: Dict[str, str] = {}
            for opt in options:
                if not isinstance(opt, dict):
                    continue
                if isinstance(opt.get("Exploitation"), str):
                    parsed_ssvc["exploitation"] = opt["Exploitation"]
                if isinstance(opt.get("Automatable"), str):
                    parsed_ssvc["automatable"] = opt["Automatable"]
                if isinstance(opt.get("Technical Impact"), str):
                    parsed_ssvc["technicalImpact"] = opt["Technical Impact"]
            if parsed_ssvc:
                ssvc = parsed_ssvc
                break

    affected_entries: List[Dict[str, Any]] = []
    for aff in cna.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        v = str(aff.get("vendor") or "").strip()
        p = str(aff.get("product") or "").strip()
        v_clean = v if v and v.lower() != "n/a" else None
        p_clean = p if p and p.lower() != "n/a" else None
        pkg = str(aff["packageName"]).strip() if isinstance(aff.get("packageName"), str) and aff["packageName"].strip() else None
        def_status = str(aff["defaultStatus"]).strip() if isinstance(aff.get("defaultStatus"), str) else None
        modules = [str(m) for m in (aff.get("modules") or []) if m]
        versions = [
            fmt
            for fmt in (_format_affected_version(vr) for vr in (aff.get("versions") or []))
            if fmt
        ]
        if v_clean or p_clean or pkg or versions:
            affected_entries.append(
                {
                    "vendor": v_clean,
                    "product": p_clean,
                    "packageName": pkg,
                    "modules": modules,
                    "versions": versions,
                    "defaultStatus": def_status,
                }
            )

    cwe_details: List[Dict[str, str]] = []
    seen_cwes: Set[str] = set()
    for pt in cna.get("problemTypes") or []:
        if not isinstance(pt, dict):
            continue
        for desc in pt.get("descriptions") or []:
            if not isinstance(desc, dict):
                continue
            cid = str(desc.get("cweId") or "").strip()
            if _CWE_RE.fullmatch(cid) and cid not in seen_cwes:
                seen_cwes.add(cid)
                cwe_details.append({"id": cid, "description": strip_markup(str(desc.get("description") or cid)) or cid})

    solutions = _extract_english_texts(cna.get("solutions"))
    workarounds = _extract_english_texts(cna.get("workarounds"))

    refs: List[Dict[str, Any]] = []
    seen_hrefs: Set[str] = set()
    ref_sources = list(cna.get("references") or [])
    for adp in adp_list:
        ref_sources.extend(adp.get("references") or [])
    for r in ref_sources:
        if not isinstance(r, dict):
            continue
        href = is_safe_http_url(r.get("url"))
        if not href or href in seen_hrefs:
            continue
        seen_hrefs.add(href)
        rname = str(r["name"]).strip() if isinstance(r.get("name"), str) and r["name"].strip() else None
        rtags = [str(t) for t in (r.get("tags") or []) if t]
        refs.append({"url": href, "name": rname, "tags": rtags})
        if len(refs) >= 20:
            break

    return {
        **base,
        "fullDescription": full_description,
        "assigner": assigner,
        "cvssVector": cvss_vector,
        "affected": affected_entries,
        "cweDetails": cwe_details,
        "solutions": solutions,
        "workarounds": workarounds,
        "ssvc": ssvc,
        "references": refs,
    }


def extract_nvd_cve_record(vuln_wrapper: Any) -> Optional[Dict[str, Any]]:
    """Parse an NVD CVE 2.0 vulnerability wrapper into normalized summary fields."""
    if not isinstance(vuln_wrapper, dict):
        return None
    cve = vuln_wrapper.get("cve") if isinstance(vuln_wrapper.get("cve"), dict) else {}
    cve_id = str(cve.get("id") or "").upper().strip()
    if not _STRICT_CVE_RE.fullmatch(cve_id):
        return None

    descriptions = [d for d in (cve.get("descriptions") or []) if isinstance(d, dict)]
    en_desc = next((d for d in descriptions if d.get("lang") == "en"), descriptions[0] if descriptions else {})
    raw_desc = str(en_desc.get("value") or "")
    description = truncate_text(strip_markup(raw_desc), 320)

    cvss = extract_cvss_from_metrics(cve.get("metrics"))

    cwes: List[str] = []
    for w in cve.get("weaknesses") or []:
        if not isinstance(w, dict):
            continue
        for wd in w.get("description") or []:
            if not isinstance(wd, dict):
                continue
            val = str(wd.get("value") or "").strip()
            if _CWE_RE.fullmatch(val) and val not in cwes:
                cwes.append(val)

    vendor: Optional[str] = None
    product: Optional[str] = None
    for aff in cve.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        data_list = aff.get("affectedData") if isinstance(aff.get("affectedData"), list) else []
        if data_list and isinstance(data_list[0], dict):
            vendor = str(data_list[0]["vendor"]) if data_list[0].get("vendor") else None
            product = str(data_list[0]["product"]) if data_list[0].get("product") else None
            if vendor or product:
                break

    first_sentence = re.split(r"[.!?](?:\s|$)", strip_markup(raw_desc))[0] if raw_desc else ""
    title = (
        f"{vendor} {product}"
        if (vendor and product)
        else (product or vendor or truncate_text(first_sentence or cve_id, 110))
    )

    return {
        "id": cve_id,
        "title": title,
        "description": description,
        "severity": cvss["severity"],
        "cvssScore": cvss["score"],
        "cvssVersion": cvss["version"],
        "epssScore": None,
        "epssPercentile": None,
        "kev": False,
        "ransomware": False,
        "kevAction": None,
        "kevDueDate": None,
        "vendor": vendor,
        "product": product,
        "published": str(cve.get("published") or _utc_now_iso()),
        "lastModified": str(cve["lastModified"]) if cve.get("lastModified") else None,
        "cwes": cwes[:6],
        "sources": ["NVD"],
        "zeroWireUrl": f"https://radar.cloudflare.com/zero-wire/cves/{cve_id}",
        "nvdUrl": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    }


def extract_nvd_cve_detail(vuln_wrapper: Any) -> Optional[Dict[str, Any]]:
    """Extract detailed CVE record from NVD 2.0 wrapper."""
    base = extract_nvd_cve_record(vuln_wrapper)
    if not base:
        return None
    cve = vuln_wrapper.get("cve") if isinstance(vuln_wrapper.get("cve"), dict) else {}
    descriptions = [d for d in (cve.get("descriptions") or []) if isinstance(d, dict)]
    en_desc = next((d for d in descriptions if d.get("lang") == "en"), descriptions[0] if descriptions else {})
    full_description = strip_markup(str(en_desc.get("value") or "")) or base["description"]

    cvss_vector: Optional[str] = None
    metrics = cve.get("metrics") if isinstance(cve.get("metrics"), dict) else {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        lst = metrics.get(key)
        if not isinstance(lst, list) or not lst:
            continue
        picked = next((m for m in lst if isinstance(m, dict) and m.get("type") == "Primary"), lst[0])
        vec_obj = picked.get("cvssData") if isinstance(picked, dict) and isinstance(picked.get("cvssData"), dict) else {}
        if isinstance(vec_obj.get("vectorString"), str):
            cvss_vector = vec_obj["vectorString"].strip()
            break

    refs: List[Dict[str, Any]] = []
    seen_hrefs: Set[str] = set()
    for r in cve.get("references") or []:
        if not isinstance(r, dict):
            continue
        href = is_safe_http_url(r.get("url"))
        if not href or href in seen_hrefs:
            continue
        seen_hrefs.add(href)
        rtags = [str(t) for t in (r.get("tags") or []) if t]
        refs.append({"url": href, "name": None, "tags": rtags})
        if len(refs) >= 20:
            break

    affected = []
    if base.get("vendor") or base.get("product"):
        affected.append(
            {
                "vendor": base["vendor"],
                "product": base["product"],
                "packageName": None,
                "modules": [],
                "versions": [],
                "defaultStatus": None,
            }
        )

    return {
        **base,
        "fullDescription": full_description,
        "assigner": str(cve["sourceIdentifier"]) if isinstance(cve.get("sourceIdentifier"), str) else None,
        "cvssVector": cvss_vector,
        "affected": affected,
        "cweDetails": [{"id": cid, "description": cid} for cid in base.get("cwes") or []],
        "solutions": [],
        "workarounds": [],
        "ssvc": None,
        "references": refs,
    }


def parse_zero_wire_feed_payload(raw_text: str, content_type: str = "") -> List[Dict[str, Any]]:
    """Parse Cloudflare Zero Wire JSON Feed, JSON array, or RSS/Atom XML payload."""
    trimmed = str(raw_text or "").strip()
    if not trimmed:
        return []

    if "json" in content_type.lower() or trimmed.startswith("{") or trimmed.startswith("["):
        try:
            parsed = json.loads(trimmed)
        except (json.JSONDecodeError, TypeError, ValueError):
            return []
        items = parsed if isinstance(parsed, list) else (parsed.get("items") if isinstance(parsed, dict) and isinstance(parsed.get("items"), list) else [])
        out: List[Dict[str, Any]] = []
        for raw_item in items:
            if not isinstance(raw_item, dict):
                continue
            hay = f"{raw_item.get('id', '')} {raw_item.get('url', '')} {raw_item.get('title', '')} {raw_item.get('summary', '')}"
            m = _CVE_ID_RE.search(hay)
            if not m:
                continue
            cve_id = m.group(0).upper()
            severity = "unknown"
            for t in raw_item.get("tags") or []:
                norm = normalize_severity(t)
                if norm != "unknown":
                    severity = norm
                    break
            out.append(
                {
                    "id": cve_id,
                    "title": truncate_text(strip_markup(str(raw_item.get("title") or cve_id)), 120),
                    "description": truncate_text(
                        strip_markup(str(raw_item.get("summary") or raw_item.get("content_text") or "")),
                        320,
                    ),
                    "published": _parse_any_date_iso(
                        str(raw_item.get("date_published") or raw_item.get("date_modified") or "")
                    ),
                    "severity": severity,
                }
            )
        return out

    # RSS <item> / Atom <entry> XML
    out = []
    for match in _ITEM_BLOCK_RE.finditer(trimmed):
        block = match.group(0)
        tm = _TITLE_TAG_RE.search(block)
        lm = _LINK_TAG_RE.search(block)
        dm = _DESC_TAG_RE.search(block)
        dt_m = _DATE_TAG_RE.search(block)

        title = strip_markup(tm.group(1) if tm else "")
        link = strip_markup((lm.group(1) or lm.group(2) or "") if lm else "")
        desc = strip_markup(dm.group(1) if dm else "")
        m = _CVE_ID_RE.search(f"{title} {link} {desc}")
        if not m:
            continue
        cve_id = m.group(0).upper()
        published = _parse_any_date_iso(strip_markup(dt_m.group(1)) if dt_m else "")
        out.append(
            {
                "id": cve_id,
                "title": truncate_text(title or cve_id, 120),
                "description": truncate_text(desc, 320),
                "published": published,
                "severity": "unknown",
            }
        )
    return out


def parse_cvss_vector(vector: Optional[str]) -> List[Dict[str, str]]:
    """Decode CVSS v4.0 / v3.x / v2.0 vector string into structured analyst attack-surface traits."""
    if not vector or not isinstance(vector, str):
        return []
    metrics: Dict[str, str] = {}
    for part in vector.strip().split("/"):
        if ":" not in part:
            continue
        k, v = part.split(":", 1)
        ku, vu = k.strip().upper(), v.strip().upper()
        if ku and ku != "CVSS":
            metrics[ku] = vu

    traits: List[Dict[str, str]] = []
    for code, label, table in (
        ("AV", "Attack Vector", _AV_MAP),
        ("PR", "Privileges", _PR_MAP),
        ("UI", "User Interaction", _UI_MAP),
        ("AC", "Complexity", _AC_MAP),
        ("S", "Scope", _SCOPE_MAP),
    ):
        raw_val = metrics.get(code)
        if raw_val and raw_val in table:
            val_text, tone = table[raw_val]
            traits.append({"code": f"{code}:{raw_val}", "label": label, "value": val_text, "tone": tone})

    c = metrics.get("VC") or metrics.get("C")
    i = metrics.get("VI") or metrics.get("I")
    a = metrics.get("VA") or metrics.get("A")
    if c or i or a:
        parts = [
            f"C: {_IMPACT_LEVEL.get(c, c)}" if c else None,
            f"I: {_IMPACT_LEVEL.get(i, i)}" if i else None,
            f"A: {_IMPACT_LEVEL.get(a, a)}" if a else None,
        ]
        summary = " · ".join(p for p in parts if p)
        high_cnt = sum(1 for x in (c, i, a) if x == "H")
        tone = "danger" if high_cnt >= 2 else ("warn" if high_cnt == 1 else "neutral")
        traits.append(
            {
                "code": f"{c or '-'}/{i or '-'}/{a or '-'}",
                "label": "CIA Impact",
                "value": summary,
                "tone": tone,
            }
        )
    return traits


def build_cve_briefing(detail: Dict[str, Any]) -> Dict[str, Any]:
    """Build deterministic verdict, takeaways, and remediation action steps strictly from CVE data."""
    cve_id = str(detail.get("id") or detail.get("cve_id") or "").upper()
    vendor = detail.get("vendor")
    product = detail.get("product")
    target_parts = [p for p in (vendor, product) if p]
    target_label = " / ".join(target_parts) if target_parts else "affected software"

    raw_title = str(detail.get("title") or "").strip()
    if raw_title and raw_title.upper() != cve_id:
        headline = raw_title
    elif target_parts:
        headline = f"{' '.join(target_parts)} Security Vulnerability"
    else:
        headline = f"{cve_id} Security Advisory"

    sev = normalize_severity(detail.get("severity"))
    kev = bool(detail.get("kev"))
    ransomware = bool(detail.get("ransomware"))
    cvss_score = detail.get("cvssScore")
    epss_score = detail.get("epssScore")
    epss_pct = detail.get("epssPercentile")
    kev_due = detail.get("kevDueDate")

    if kev or sev == "critical":
        verdict_level = "critical"
    elif sev == "high":
        verdict_level = "high"
    elif sev == "medium":
        verdict_level = "medium"
    else:
        verdict_level = "low"

    verdict_label = "MONITOR — Standard Vulnerability Triage"
    if ransomware:
        verdict_label = "ACT NOW — Active Exploitation & Ransomware Linked"
    elif kev:
        verdict_label = "PATCH IMMEDIATELY — Confirmed Active Exploitation (CISA KEV)"
    elif sev == "critical":
        verdict_label = "URGENT — Critical Severity Exposure"
    elif sev == "high":
        verdict_label = "PRIORITIZE — High-Severity Vulnerability"
    elif sev == "medium":
        verdict_label = "SCHEDULE — Moderate Risk Remediation"

    score_text = f"CVSS {float(cvss_score):.1f}" if isinstance(cvss_score, (int, float)) else f"Severity: {sev.upper()}"
    epss_text = (
        f" with {float(epss_score) * 100:.1f}% 30-day exploit probability"
        if isinstance(epss_score, (int, float))
        else ""
    )
    due_text = f" Mandatory federal remediation due {kev_due}." if kev_due else ""
    verdict_summary = f"{score_text} advisory affecting {target_label}{epss_text}.{due_text}".strip()

    traits = parse_cvss_vector(detail.get("cvssVector"))
    av = next((t for t in traits if t["code"].startswith("AV:")), None)
    pr = next((t for t in traits if t["code"].startswith("PR:")), None)
    ui = next((t for t in traits if t["code"].startswith("UI:")), None)
    scope = next((t for t in traits if t["code"].startswith("S:")), None)

    why_it_matters: List[str] = []
    if kev:
        why_it_matters.append(
            "Listed in the CISA Known Exploited Vulnerabilities (KEV) catalog with documented ransomware campaign usage."
            if ransomware
            else "Confirmed in-the-wild exploitation reported in the CISA Known Exploited Vulnerabilities (KEV) catalog."
        )
    elif isinstance(epss_score, (int, float)):
        pct_s = f"{float(epss_score) * 100:.1f}%"
        rank_s = f" ({round(float(epss_pct) * 100)}th percentile)" if isinstance(epss_pct, (int, float)) else ""
        why_it_matters.append(f"FIRST EPSS estimates a {pct_s} probability of exploitation within 30 days{rank_s}.")

    if av and pr and ui:
        remote = "remotely over the network" if av["code"] == "AV:N" else av["value"].lower()
        auth = "without authentication" if pr["code"] == "PR:N" else f"with {pr['value'].lower()}"
        click = "and requires zero user interaction" if ui["code"] == "UI:N" else f"with {ui['value'].lower()} user interaction"
        boundary = " — capable of crossing trust boundaries" if scope and scope["code"] == "S:C" else ""
        why_it_matters.append(f"Reachable {remote}, {auth}, {click}{boundary}.")
    elif av:
        pr_s = f" with {pr['value'].lower()} required" if pr else ""
        why_it_matters.append(f"Attack vector is {av['value']}{pr_s}.")

    ssvc = detail.get("ssvc") if isinstance(detail.get("ssvc"), dict) else None
    if ssvc and (ssvc.get("exploitation") or ssvc.get("automatable")):
        ssvc_parts = [
            f"Exploitation: {ssvc['exploitation']}" if ssvc.get("exploitation") else None,
            f"Automatable: {ssvc['automatable']}" if ssvc.get("automatable") else None,
            f"Technical impact: {ssvc['technicalImpact']}" if ssvc.get("technicalImpact") else None,
        ]
        why_it_matters.append(f"CISA SSVC assessment — {' · '.join(p for p in ssvc_parts if p)}.")

    affected = detail.get("affected") or []
    if affected:
        sample = ", ".join(
            (" ".join(x for x in (a.get("vendor"), a.get("product") or a.get("packageName")) if x) or "Target package")
            for a in affected[:3]
        )
        plural = "" if len(affected) == 1 else "s"
        why_it_matters.append(f"Affects {len(affected)} tracked component{plural} including {sample}.")

    cwe_details = detail.get("cweDetails") or []
    if cwe_details:
        c0 = cwe_details[0]
        why_it_matters.append(
            f"Root weakness: {c0['id']} ({c0['description']})."
            if c0.get("description") and c0["description"] != c0["id"]
            else f"Root weakness classified under {c0['id']}."
        )

    if not why_it_matters:
        why_it_matters.append("Review affected inventory and verify vendor patch guidance against deployed versions.")

    action_steps: List[str] = []
    if detail.get("kevAction"):
        action_steps.append(str(detail["kevAction"]))
    for sol in (detail.get("solutions") or [])[:2]:
        if sol and sol not in action_steps:
            action_steps.append(str(sol))
    for wa in (detail.get("workarounds") or [])[:2]:
        wa_step = f"Workaround: {wa}"
        if wa and wa_step not in action_steps:
            action_steps.append(wa_step)

    if not action_steps:
        ver_hints = [v for a in affected for v in (a.get("versions") or []) if v][:3]
        if ver_hints:
            action_steps.append(
                f"Inventory {target_label} instances running vulnerable ranges ({', '.join(ver_hints)}) and upgrade to the latest vendor-patched release."
            )
        else:
            action_steps.append(
                f"Verify whether {target_label} is deployed in your environment and apply vendor-supplied security updates."
            )

    if av and av["code"] == "AV:N":
        action_steps.append("Restrict external/untrusted network exposure and monitor edge WAF/IDS logs for anomalous payloads.")
    else:
        action_steps.append("Audit host/container inventories and verify least-privilege access controls on affected components.")

    return {
        "headline": headline,
        "verdictLevel": verdict_level,
        "verdictLabel": verdict_label,
        "verdictSummary": verdict_summary,
        "whyItMatters": why_it_matters,
        "actionSteps": action_steps,
    }


def _apply_kev_to_record(rec: Dict[str, Any], kev: Dict[str, Any]) -> None:
    rec["kev"] = True
    rec["ransomware"] = str(kev.get("knownRansomwareCampaignUse") or "") == "Known"
    req_action = str(kev.get("requiredAction") or "").strip()
    rec["kevAction"] = truncate_text(req_action, 200) if req_action else None
    rec["kevDueDate"] = kev.get("dueDate") or None
    rec["vendor"] = rec.get("vendor") or (kev.get("vendorProject") or None)
    rec["product"] = rec.get("product") or (kev.get("product") or None)
    vname = str(kev.get("vulnerabilityName") or "").strip()
    if vname and (rec.get("title") == rec.get("id") or not rec.get("vendor")):
        rec["title"] = vname
    short_desc = str(kev.get("shortDescription") or "").strip()
    if not rec.get("description") and short_desc:
        rec["description"] = truncate_text(short_desc, 320)
    if rec.get("severity") == "unknown":
        rec["severity"] = "high"
    if "CISA KEV" not in rec["sources"]:
        rec["sources"].append("CISA KEV")


def _kev_entry_to_record(kev: Dict[str, Any]) -> Dict[str, Any]:
    cve_id = str(kev.get("cveID") or "").upper().strip()
    vendor = str(kev.get("vendorProject") or "").strip() or None
    product = str(kev.get("product") or "").strip() or None
    title = str(kev.get("vulnerabilityName") or "").strip() or f"{vendor or ''} {product or ''}".strip() or cve_id
    req_action = str(kev.get("requiredAction") or "").strip()
    return {
        "id": cve_id,
        "title": title,
        "description": truncate_text(str(kev.get("shortDescription") or ""), 320),
        "severity": "high",
        "cvssScore": None,
        "cvssVersion": None,
        "epssScore": None,
        "epssPercentile": None,
        "kev": True,
        "ransomware": str(kev.get("knownRansomwareCampaignUse") or "") == "Known",
        "kevAction": truncate_text(req_action, 200) if req_action else None,
        "kevDueDate": kev.get("dueDate") or None,
        "vendor": vendor,
        "product": product,
        "published": _parse_any_date_iso(kev.get("dateAdded")),
        "lastModified": None,
        "cwes": [],
        "sources": ["CISA KEV"],
        "zeroWireUrl": f"https://radar.cloudflare.com/zero-wire/cves/{cve_id}",
        "nvdUrl": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    }


def _to_detail_record(base: Dict[str, Any]) -> Dict[str, Any]:
    affected = []
    if base.get("vendor") or base.get("product"):
        affected.append(
            {
                "vendor": base.get("vendor"),
                "product": base.get("product"),
                "packageName": None,
                "modules": [],
                "versions": [],
                "defaultStatus": None,
            }
        )
    return {
        **base,
        "fullDescription": base.get("fullDescription") or base.get("description") or "",
        "assigner": base.get("assigner"),
        "cvssVector": base.get("cvssVector"),
        "affected": base.get("affected") or affected,
        "cweDetails": base.get("cweDetails") or [{"id": c, "description": c} for c in (base.get("cwes") or [])],
        "solutions": base.get("solutions") or [],
        "workarounds": base.get("workarounds") or [],
        "ssvc": base.get("ssvc"),
        "references": base.get("references") or [],
    }


def _record_to_entity_attrs(rec: Dict[str, Any], briefing: Dict[str, Any], traits: List[Dict[str, str]]) -> Dict[str, Any]:
    attrs: Dict[str, Any] = {
        "cve_title": rec.get("title"),
        "severity": rec.get("severity"),
        "in_cisa_kev": bool(rec.get("kev")),
        "known_ransomware": "Known" if rec.get("ransomware") else "Unknown",
        "kev_action": rec.get("kevAction"),
        "kev_due_date": rec.get("kevDueDate"),
        "vendor": rec.get("vendor"),
        "product": rec.get("product"),
        "cwe_ids": rec.get("cwes") or [],
        "cwe_details": rec.get("cweDetails") or [],
        "cvss_v3_score": rec.get("cvssScore"),
        "cvss_version": rec.get("cvssVersion"),
        "cvss_vector": rec.get("cvssVector"),
        "cvss_traits": traits,
        "epss_score": rec.get("epssScore"),
        "epss_percentile": rec.get("epssPercentile"),
        "affected": rec.get("affected") or [],
        "solutions": rec.get("solutions") or [],
        "workarounds": rec.get("workarounds") or [],
        "ssvc": rec.get("ssvc"),
        "references": rec.get("references") or [],
        "zero_wire_url": rec.get("zeroWireUrl"),
        "nvd_url": rec.get("nvdUrl"),
        "cve_sources": rec.get("sources") or [],
        "deterministic_briefing": briefing,
        "full_description": rec.get("fullDescription") or rec.get("description") or "",
        "assigner": rec.get("assigner"),
        "cve_detail_hydrated_at": _utc_now_iso(),
    }
    return {k: v for k, v in attrs.items() if v is not None}


def _persist_cve_record_to_db(db: CTIGraphDB, rec: Dict[str, Any], source_id: str) -> None:
    detail = _to_detail_record(rec)
    traits = parse_cvss_vector(detail.get("cvssVector"))
    briefing = build_cve_briefing(detail)
    attrs = _record_to_entity_attrs(detail, briefing, traits)
    db.upsert_entity(
        entity_type="vulnerability",
        canonical_name=detail["id"],
        source_id=source_id,
        description=detail.get("fullDescription") or detail.get("description") or "",
        observed_at=_parse_any_date_iso(detail.get("published")),
        evidence_reference=detail.get("nvdUrl") or detail.get("zeroWireUrl") or "",
        attributes=attrs,
    )


def _fetch_kev_map(
    http: CachedHttpClient,
    *,
    force_refresh: bool = False,
) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]], Optional[str]]:
    try:
        res = http.get_cached_or_fetch(
            CISA_KEV_URL,
            ttl_seconds=900,
            force_refresh=force_refresh,
            source_id="cisa-kev",
        )
        status, body, _ = _unpack_http_result(res)
        if status != 200 or not body:
            return [], {}, f"CISA KEV unavailable (HTTP {status})."
        data = json.loads(body)
        vulns = [
            v for v in (data.get("vulnerabilities") or [])
            if isinstance(v, dict) and _STRICT_CVE_RE.fullmatch(str(v.get("cveID") or "").upper())
        ]
        vulns.sort(key=lambda v: str(v.get("dateAdded") or ""), reverse=True)
        kmap = {str(v["cveID"]).upper(): v for v in vulns}
        return vulns, kmap, None
    except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        return [], {}, f"CISA KEV unavailable ({exc})."


def sync_live_cve_watch(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    zero_wire_url: Optional[str] = None,
    ttl_seconds: int = 300,
    force_refresh: bool = False,
    limit: int = 120,
) -> Dict[str, Any]:
    """
    Synchronize live CVE intelligence combining CISA KEV, CIRCL CVE Record v5, NVD 2.0,
    optional Cloudflare Zero Wire feed (`radar.cloudflare.com`), and FIRST EPSS, persisting
    enriched records with CVSS vectors & deterministic briefings into SQLite.
    """
    ensure_cve_intel_sources(db)
    ttl = max(30, min(int(ttl_seconds), 3600))
    active_sources: List[str] = []
    warnings: List[str] = []
    by_id: Dict[str, Dict[str, Any]] = {}
    circl_details: Dict[str, Dict[str, Any]] = {}

    # 1. CISA KEV catalog
    kev_entries, kev_map, kev_warn = _fetch_kev_map(http, force_refresh=force_refresh)
    if kev_warn:
        warnings.append(kev_warn)
    if kev_entries:
        active_sources.append("CISA KEV")
        for k in kev_entries[:40]:
            rec = _kev_entry_to_record(k)
            by_id[rec["id"]] = rec

    # 2. CIRCL CVE Record v5 recent stream
    circl_records: List[Dict[str, Any]] = []
    try:
        res = http.get_cached_or_fetch(
            CIRCL_RECENT_CVELISTV5_URL,
            ttl_seconds=ttl,
            force_refresh=force_refresh,
            source_id="circl-cve-v5",
        )
        status, body, _ = _unpack_http_result(res)
        if status in (200, 304) and body:
            raw_json = json.loads(body)
            items = (
                raw_json
                if isinstance(raw_json, list)
                else (raw_json.get("results") or raw_json.get("data") or [])
            )
            for item in items:
                det = extract_cve_v5_detail(item)
                if det:
                    circl_records.append(det)
                    circl_details[det["id"]] = det
                else:
                    rec = extract_cve_v5_record(item)
                    if rec:
                        circl_records.append(rec)
        elif status == 304:
            if "CVE.org / CIRCL" not in active_sources:
                active_sources.append("CVE.org / CIRCL")
        else:
            warnings.append(f"CIRCL CVE Record v5 returned HTTP {status}.")
    except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        warnings.append(f"CIRCL CVE Record v5 unavailable ({exc}).")

    if circl_records and "CVE.org / CIRCL" not in active_sources:
        active_sources.append("CVE.org / CIRCL")

    # 3. NVD 2.0 recent stream (when NVD_API_KEY is set or CIRCL yielded no records)
    nvd_key = os.environ.get("NVD_API_KEY", "").strip()
    nvd_records: List[Dict[str, Any]] = []
    if nvd_key or not circl_records:
        try:
            end_dt = _utc_now()
            start_dt = end_dt - dt.timedelta(days=1)
            nvd_url = (
                f"{NVD_V2_BASE_URL}?pubStartDate={quote(start_dt.strftime('%Y-%m-%dT%H:%M:%S.000'))}"
                f"&pubEndDate={quote(end_dt.strftime('%Y-%m-%dT%H:%M:%S.000'))}&resultsPerPage=80&startIndex=0"
            )
            hdrs = {"apiKey": nvd_key} if nvd_key else {}
            res = http.get_cached_or_fetch(
                nvd_url,
                headers=hdrs,
                ttl_seconds=ttl,
                force_refresh=force_refresh,
                source_id="nvd-api",
            )
            status, body, _ = _unpack_http_result(res)
            if status == 200 and body:
                raw_vulns = json.loads(body).get("vulnerabilities") or []
                for w in raw_vulns:
                    rec = extract_nvd_cve_record(w)
                    if rec:
                        nvd_records.append(rec)
                if nvd_records:
                    active_sources.append("NVD 2.0")
            else:
                warnings.append(f"NVD 2.0 returned HTTP {status}.")
        except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            warnings.append(f"NVD 2.0 unavailable ({exc}).")

    for rec in circl_records + nvd_records:
        existing = by_id.get(rec["id"])
        if existing:
            if rec.get("cvssScore") is not None and existing.get("cvssScore") is None:
                existing["cvssScore"] = rec["cvssScore"]
                existing["cvssVersion"] = rec.get("cvssVersion")
            if rec.get("severity") != "unknown" and (existing.get("severity") == "unknown" or not existing.get("kev")):
                existing["severity"] = rec["severity"]
            if rec.get("cwes") and not existing.get("cwes"):
                existing["cwes"] = rec["cwes"]
            if rec.get("lastModified"):
                existing["lastModified"] = rec["lastModified"]
            if rec.get("description") and not existing.get("description"):
                existing["description"] = rec["description"]
            for fld in ("cvssVector", "affected", "cweDetails", "solutions", "workarounds", "ssvc", "references", "fullDescription", "assigner"):
                if rec.get(fld) and not existing.get(fld):
                    existing[fld] = rec[fld]
            for s in rec.get("sources") or []:
                if s not in existing["sources"]:
                    existing["sources"].append(s)
        else:
            khit = kev_map.get(rec["id"])
            if khit:
                _apply_kev_to_record(rec, khit)
            by_id[rec["id"]] = rec

    # 4. Optional Cloudflare Zero Wire feed (SSRF-allowlisted to radar.cloudflare.com)
    raw_zw = zero_wire_url if zero_wire_url is not None else os.environ.get("ZERO_WIRE_FEED_URL", "")
    valid_zw = validate_zero_wire_feed_url(raw_zw)
    if str(raw_zw or "").strip() and not valid_zw:
        warnings.append("Zero Wire URL rejected: only HTTPS URLs on radar.cloudflare.com are allowed.")
    elif valid_zw:
        try:
            res = http.get_cached_or_fetch(
                valid_zw,
                headers={"Accept": "application/feed+json, application/json, application/rss+xml, application/xml"},
                ttl_seconds=ttl,
                force_refresh=force_refresh,
                source_id="cloudflare-zero-wire",
            )
            status, body, hdrs = _unpack_http_result(res)
            if status == 200 and body:
                ct = str(hdrs.get("Content-Type") or hdrs.get("content-type") or "")
                zw_items = parse_zero_wire_feed_payload(body, ct)
                if zw_items:
                    active_sources.append("Zero Wire")
                for zw in zw_items:
                    ex = by_id.get(zw["id"])
                    if ex:
                        if "Zero Wire" not in ex["sources"]:
                            ex["sources"].append("Zero Wire")
                    else:
                        new_rec = {
                            "id": zw["id"],
                            "title": zw["title"],
                            "description": zw["description"],
                            "severity": zw["severity"],
                            "cvssScore": None,
                            "cvssVersion": None,
                            "epssScore": None,
                            "epssPercentile": None,
                            "kev": False,
                            "ransomware": False,
                            "kevAction": None,
                            "kevDueDate": None,
                            "vendor": None,
                            "product": None,
                            "published": zw["published"],
                            "lastModified": None,
                            "cwes": [],
                            "sources": ["Zero Wire"],
                            "zeroWireUrl": f"https://radar.cloudflare.com/zero-wire/cves/{zw['id']}",
                            "nvdUrl": f"https://nvd.nist.gov/vuln/detail/{zw['id']}",
                        }
                        khit = kev_map.get(zw["id"])
                        if khit:
                            _apply_kev_to_record(new_rec, khit)
                        by_id[zw["id"]] = new_rec
            else:
                warnings.append(f"Zero Wire feed returned HTTP {status}.")
        except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            warnings.append(f"Zero Wire feed unavailable ({exc}).")

    sorted_items = sorted(
        by_id.values(),
        key=lambda r: (
            str(r.get("published") or ""),
            1 if r.get("kev") else 0,
            float(r.get("cvssScore") if isinstance(r.get("cvssScore"), (int, float)) else -1.0),
        ),
        reverse=True,
    )[: max(1, int(limit))]

    # 5. Batch FIRST EPSS enrichment (chunks of 50)
    epss_hits = 0
    for idx in range(0, len(sorted_items), 50):
        chunk_ids = [item["id"] for item in sorted_items[idx : idx + 50]]
        try:
            res = http.get_cached_or_fetch(
                f"{FIRST_EPSS_URL}?cve={quote(','.join(chunk_ids))}",
                ttl_seconds=3600,
                force_refresh=force_refresh,
                source_id="first-epss",
            )
            status, body, _ = _unpack_http_result(res)
            if status == 200 and body:
                for row in json.loads(body).get("data") or []:
                    cid = str(row.get("cve") or "").upper()
                    try:
                        sc = float(row["epss"])
                        pct = float(row.get("percentile") or 0.0)
                    except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError):
                        continue
                    target_rec = by_id.get(cid)
                    if target_rec:
                        target_rec["epssScore"] = sc
                        target_rec["epssPercentile"] = pct
                        epss_hits += 1
        except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError):
            pass
    if epss_hits > 0 and "FIRST EPSS" not in active_sources:
        active_sources.append("FIRST EPSS")

    # 6. Persist merged CVEs into graph entities (+ optional legacy `cves`)
    persisted = 0
    for item in sorted_items:
        src_id = "circl-cve-v5" if "CVE.org / CIRCL" in item["sources"] else (
            "cloudflare-zero-wire" if "Zero Wire" in item["sources"] else (
                "cisa-kev" if "CISA KEV" in item["sources"] else "nvd-api"
            )
        )
        _persist_cve_record_to_db(db, item, src_id)
        persisted += 1

    return {
        "fetchedAt": _utc_now_iso(),
        "activeSources": active_sources,
        "warnings": warnings,
        "stats": {
            "total": len(sorted_items),
            "critical": sum(1 for i in sorted_items if i.get("severity") == "critical"),
            "high": sum(1 for i in sorted_items if i.get("severity") == "high"),
            "kev": sum(1 for i in sorted_items if i.get("kev")),
            "persisted": persisted,
        },
        "items": sorted_items,
    }


def fetch_cve_detail_record(
    db: CTIGraphDB,
    http: CachedHttpClient,
    cve_id: str,
    *,
    force_refresh: bool = False,
) -> Optional[Dict[str, Any]]:
    """
    Hydrate full single-CVE intelligence from CIRCL CVE Record v5 -> NVD 2.0 fallback,
    overlaying CISA KEV, FIRST EPSS, OSV/GHSA fixes, Nuclei PoC signals, CVSS traits, and
    the deterministic executive briefing, persisting all fields into `entities`.
    """
    cid = str(cve_id or "").strip().upper()
    if not _STRICT_CVE_RE.fullmatch(cid):
        return None
    ensure_cve_intel_sources(db)

    record: Optional[Dict[str, Any]] = None
    src_used = "circl-cve-v5"

    # 1. Primary: CIRCL CVE Record v5 (`cve.circl.lu/api/cve/<CVE>`)
    try:
        res = http.get_cached_or_fetch(
            CIRCL_CVE_V5_DETAIL_URL.format(cve_id=quote(cid)),
            ttl_seconds=1800,
            force_refresh=force_refresh,
            source_id="circl-cve-v5",
        )
        status, body, _ = _unpack_http_result(res)
        if status == 200 and body:
            record = extract_cve_v5_detail(json.loads(body))
    except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError):
        record = None

    # 2. Fallback: NVD API v2.0
    if not record:
        try:
            nvd_key = os.environ.get("NVD_API_KEY", "").strip()
            hdrs = {"apiKey": nvd_key} if nvd_key else {}
            res = http.get_cached_or_fetch(
                f"{NVD_V2_BASE_URL}?cveId={quote(cid)}",
                headers=hdrs,
                ttl_seconds=7 * 86400,
                force_refresh=force_refresh,
                source_id="nvd-api",
            )
            status, body, _ = _unpack_http_result(res)
            if status == 200 and body:
                vulns = json.loads(body).get("vulnerabilities") or []
                if vulns:
                    record = extract_nvd_cve_detail(vulns[0])
                    if record:
                        src_used = "nvd-api"
        except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError):
            record = None

    # 3. CISA KEV overlay
    _, kev_map, _ = _fetch_kev_map(http, force_refresh=False)
    kev_hit = kev_map.get(cid)
    if kev_hit:
        if record:
            _apply_kev_to_record(record, kev_hit)
        else:
            record = _to_detail_record(_kev_entry_to_record(kev_hit))
            src_used = "cisa-kev"

    if not record:
        return load_local_cve_detail(db, cid)

    # 4. FIRST EPSS single lookup
    try:
        res = http.get_cached_or_fetch(
            f"{FIRST_EPSS_URL}?cve={quote(cid)}",
            ttl_seconds=86400,
            force_refresh=force_refresh,
            source_id="first-epss",
        )
        status, body, _ = _unpack_http_result(res)
        if status == 200 and body:
            rows = json.loads(body).get("data") or []
            if rows:
                record["epssScore"] = float(rows[0]["epss"])
                record["epssPercentile"] = float(rows[0].get("percentile") or 0.0)
                if "FIRST EPSS" not in record["sources"]:
                    record["sources"].append("FIRST EPSS")
    except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError):
        pass

    # 5. Persist enriched detail into graph DB (unless read-only)
    traits = parse_cvss_vector(record.get("cvssVector"))
    briefing = build_cve_briefing(record)
    if not db.read_only:
        _persist_cve_record_to_db(db, record, src_used)

    # 6. Optional supply-chain (OSV/GHSA) & Nuclei PoC weaponization overlay
    if not db.read_only:
        try:
            from cti.threat_feeds import enrich_cve_or_ghsa_on_demand, enrich_cve_weaponization_signals

            notes: List[str] = []
            enrich_cve_or_ghsa_on_demand(db, http, cid, notes)
            enrich_cve_weaponization_signals(db, http, cid, notes)
        except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError):
            pass

    # Re-merge any stored OSV/Nuclei attributes from DB
    local_enriched = load_local_cve_detail(db, cid)
    if local_enriched:
        for k in ("osv_fixed_versions", "osv_affected_packages", "ghsa_ids", "poc_available", "nuclei_template_present"):
            if local_enriched.get(k) not in (None, "", [], {}, False):
                record[k] = local_enriched[k]

    record["cvssTraits"] = traits
    record["briefing"] = briefing
    return record


def load_local_cve_detail(db: CTIGraphDB, cve_id: str) -> Optional[Dict[str, Any]]:
    """Build detailed CVE record strictly from locally persisted `entities` and `cves` tables."""
    cid = str(cve_id or "").strip().upper()
    if not _STRICT_CVE_RE.fullmatch(cid):
        return None

    ent = db.conn.execute(
        "SELECT * FROM entities WHERE entity_type = 'vulnerability' AND UPPER(canonical_name) = ? LIMIT 1",
        (cid,),
    ).fetchone()
    kev_row = (
        db.conn.execute("SELECT * FROM cves WHERE UPPER(cve_id) = ? LIMIT 1", (cid,)).fetchone()
        if _table_exists(db, "cves")
        else None
    )
    if not ent and not kev_row:
        return None

    attrs: Dict[str, Any] = {}
    if ent:
        try:
            attrs = json.loads(ent["attributes_json"] or "{}")
        except (json.JSONDecodeError, TypeError, ValueError):
            attrs = {}

    cvss_score = attrs.get("cvss_v3_score")
    severity = normalize_severity(attrs.get("severity"))
    if severity == "unknown" and isinstance(cvss_score, (int, float)):
        severity = severity_from_score(cvss_score)
    if severity == "unknown" and kev_row:
        severity = "high"

    vendor = attrs.get("vendor") or (kev_row["vendor"] if kev_row else None)
    product = attrs.get("product") or (kev_row["product"] if kev_row else None)
    title = (
        attrs.get("cve_title")
        or (kev_row["vulnerability_name"] if kev_row else None)
        or (f"{vendor} {product}" if (vendor and product) else cid)
    )
    full_desc = (
        attrs.get("full_description")
        or (ent["description"] if ent and ent["description"] else None)
        or (kev_row["short_description"] if kev_row else "")
        or ""
    )
    cwes = attrs.get("cwe_ids") or []
    cwe_details = attrs.get("cwe_details") or [{"id": c, "description": c} for c in cwes]
    affected = attrs.get("affected") or (
        [{"vendor": vendor, "product": product, "packageName": None, "modules": [], "versions": [], "defaultStatus": None}]
        if (vendor or product)
        else []
    )

    obs_sources: List[str] = []
    if ent:
        obs_sources = [
            str(r["source_id"])
            for r in db.conn.execute(
                "SELECT DISTINCT source_id FROM entity_observations WHERE entity_id = ?",
                (ent["id"],),
            ).fetchall()
            if r["source_id"]
        ]

    detail: Dict[str, Any] = {
        "id": cid,
        "title": title,
        "description": truncate_text(full_desc, 320),
        "fullDescription": full_desc,
        "severity": severity,
        "cvssScore": float(cvss_score) if isinstance(cvss_score, (int, float)) else None,
        "cvssVersion": attrs.get("cvss_version"),
        "cvssVector": attrs.get("cvss_vector"),
        "epssScore": float(attrs["epss_score"]) if isinstance(attrs.get("epss_score"), (int, float)) else None,
        "epssPercentile": float(attrs["epss_percentile"]) if isinstance(attrs.get("epss_percentile"), (int, float)) else None,
        "kev": bool(attrs.get("in_cisa_kev") or kev_row),
        "ransomware": (
            str(attrs.get("known_ransomware") or (kev_row["known_ransomware"] if kev_row else "")).lower() == "known"
        ),
        "kevAction": attrs.get("kev_action") or (kev_row["required_action"] if kev_row else None),
        "kevDueDate": attrs.get("kev_due_date"),
        "vendor": vendor,
        "product": product,
        "published": (ent["first_seen_at"] if ent else None) or (kev_row["date_added"] if kev_row else ""),
        "lastModified": ent["last_seen_at"] if ent else None,
        "assigner": attrs.get("assigner"),
        "cwes": cwes,
        "cweDetails": cwe_details,
        "affected": affected,
        "solutions": attrs.get("solutions") or [],
        "workarounds": attrs.get("workarounds") or [],
        "ssvc": attrs.get("ssvc"),
        "references": attrs.get("references") or [],
        "sources": attrs.get("cve_sources") or obs_sources or ([str(kev_row["source"])] if kev_row else []),
        "zeroWireUrl": attrs.get("zero_wire_url") or f"https://radar.cloudflare.com/zero-wire/cves/{cid}",
        "nvdUrl": attrs.get("nvd_url") or f"https://nvd.nist.gov/vuln/detail/{cid}",
        "osv_fixed_versions": attrs.get("osv_fixed_versions"),
        "osv_affected_packages": attrs.get("osv_affected_packages"),
        "ghsa_ids": attrs.get("ghsa_ids"),
        "poc_available": bool(attrs.get("poc_available")),
        "nuclei_template_present": bool(attrs.get("nuclei_template_present")),
    }
    detail["cvssTraits"] = parse_cvss_vector(detail.get("cvssVector"))
    detail["briefing"] = build_cve_briefing(detail)

    from cti.pir import evaluate_pir_match, load_org_profile

    org_prof = load_org_profile(db.conn)
    if org_prof:
        pm = evaluate_pir_match(
            org_prof,
            text=f"{detail.get('title') or ''} {detail.get('fullDescription') or ''}",
            vendor=str(detail.get("vendor") or ""),
            product=str(detail.get("product") or ""),
            packages=detail.get("osv_affected_packages") or [],
        )
        if pm["matched"]:
            detail["pir_match"] = pm
            detail["impacts_org_stack"] = True
            detail["briefing"]["impacts_org_stack"] = True
            detail["briefing"]["org_stack_terms"] = pm["matched_terms"]

    return detail


def list_local_cves(
    db: CTIGraphDB,
    *,
    severity: Optional[str] = None,
    kev_only: bool = False,
    limit: int = 30,
) -> List[Dict[str, Any]]:
    """List locally tracked CVE records ordered by severity/KEV/recency."""
    rows = db.conn.execute(
        """
        SELECT canonical_name FROM entities
        WHERE entity_type = 'vulnerability' AND UPPER(canonical_name) LIKE 'CVE-%'
        ORDER BY COALESCE(NULLIF(last_observed_at,''), last_seen_at, first_seen_at) DESC
        LIMIT 250
        """
    ).fetchall()
    seen_ids: Set[str] = set()
    items: List[Dict[str, Any]] = []
    sev_filter = normalize_severity(severity) if severity else "unknown"

    def _add_if_matches(cid: str) -> None:
        if cid in seen_ids:
            return
        seen_ids.add(cid)
        det = load_local_cve_detail(db, cid)
        if not det:
            return
        if kev_only and not det.get("kev"):
            return
        if severity and sev_filter != "unknown" and det.get("severity") != sev_filter:
            return
        items.append(det)

    for r in rows:
        _add_if_matches(str(r["canonical_name"]).upper())

    if _table_exists(db, "cves"):
        for r in db.conn.execute("SELECT cve_id FROM cves ORDER BY date_added DESC LIMIT 250").fetchall():
            _add_if_matches(str(r["cve_id"]).upper())

    items.sort(
        key=lambda x: (
            1 if x.get("kev") else 0,
            _severity_rank(x.get("severity") or "unknown"),
            float(x.get("cvssScore") if isinstance(x.get("cvssScore"), (int, float)) else -1.0),
            float(x.get("epssScore") if isinstance(x.get("epssScore"), (int, float)) else -1.0),
            str(x.get("published") or ""),
        ),
        reverse=True,
    )
    return items[: max(1, int(limit))]
