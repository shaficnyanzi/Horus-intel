"""
Multi-Source CTI Collectors, Vulnerability Enrichers & Legacy Migrator
======================================================================
Integrates:
  1. Threat Research RSS (Wiz, Unit 42, Datadog, Google TI/Mandiant, Microsoft, Cisco Talos, CISA)
  2. Vulnerability Intelligence (CISA KEV + FIRST EPSS batch scoring + On-Demand NVD API v2)
  3. Malware & C2 Feeds (abuse.ch Feodo Tracker, ThreatFox, URLhaus, MalwareBazaar, SANS ISC)
  4. On-Demand Enrichment Connectors (GreyNoise Community, AlienVault OTX, VirusTotal v3, Local DNS)
"""

from __future__ import annotations

import datetime as dt
import hashlib
import html
import ipaddress
import json
import requests
import os
import re
import sqlite3
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote_plus, urlparse

import feedparser

from cti.database import CTIGraphDB, classify_hosting_provider_asn
from cti.http_client import CachedHttpClient
from cti.knowledge_base import (
    match_known_entities_in_text,
)
from cti.normalizer import (
    IPV4_RE,
    canonicalize_observable,
    check_warninglist,
    extract_observables_from_text,
    validate_cve_id,
)
from cti.scoring import parse_and_validate_timestamp

EXTENDED_RSS_FEEDS: Dict[str, Tuple[str, str]] = {
    "Wiz Cloud Threat Research": ("wiz-rss", "https://www.wiz.io/feed/rss.xml"),
    "Datadog Security Labs": ("datadog-rss", "https://securitylabs.datadoghq.com/rss/feed.xml"),
    "Palo Alto Unit 42": ("unit42-rss", "https://unit42.paloaltonetworks.com/feed/"),
    "Google Threat Intelligence / Mandiant": (
        "mandiant-rss",
        "https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/",
    ),
    "Cisco Talos Intelligence": (
        "talos-rss",
        "https://blog.talosintelligence.com/rss/",
    ),
    "Microsoft Security Intelligence": (
        "microsoft-rss",
        "https://www.microsoft.com/en-us/security/blog/feed/",
    ),
    "SafeDep Security Research": (
        "safedep-rss",
        "https://safedep.io/rss.xml",
    ),
    "CISA Cybersecurity Advisories": (
        "cisa-advisories",
        "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    ),
    "CERT-EU Threat Advisories": (
        "certeu-rss",
        "https://cert.europa.eu/publications/threat-intelligence-rss",
    ),
    "Proofpoint Threat Insight": (
        "proofpoint-rss",
        "https://www.proofpoint.com/us/threat-insight-blog.xml",
    ),
    "Cofense Threat Intelligence": (
        "cofense-rss",
        "https://cofense.com/feed",
    ),
    "OWASP GenAI Security Project": (
        "owasp-genai-rss",
        "https://genai.owasp.org/feed/",
    ),
    "Embrace The Red (AI/LLM Security)": (
        "embracethered-rss",
        "https://embracethered.com/blog/index.xml",
    ),
    "Trail of Bits Security Research": (
        "trailofbits-rss",
        "https://blog.trailofbits.com/feed/",
    ),
    "AWS Security Bulletins": (
        "aws-security-bulletins",
        "https://aws.amazon.com/security/security-bulletins/rss/feed/",
    ),
    "Google Cloud Security Bulletins": (
        "gcp-security-bulletins",
        "https://cloud.google.com/feeds/google-cloud-security-bulletins.xml",
    ),
    "SANS ISC Threat Diary": (
        "sans-isc-diary",
        "https://isc.sans.edu/rssfeed.xml",
    ),
    "The DFIR Report": (
        "dfir-report-rss",
        "https://thedfirreport.com/feed/",
    ),
    "Sublime Security Research": (
        "sublime-rss",
        "https://sublime.security/blog/rss.xml",
    ),
    "Huntress Threat Research": (
        "huntress-rss",
        "https://www.huntress.com/blog/rss.xml",
    ),
}

_RSS_IOC_EXTRACTION_DOMAINS: Dict[str, Tuple[str, ...]] = {
    "safedep-rss": ("supply-chain",),
    "sublime-rss": ("email", "phishing"),
    "proofpoint-rss": ("email", "phishing"),
    "cofense-rss": ("email", "phishing"),
    "dfir-report-rss": ("network", "email"),
    "huntress-rss": ("network", "email"),
    "mandiant-rss": ("network",),
    "talos-rss": ("network",),
    "unit42-rss": ("network", "phishing"),
    "microsoft-rss": ("network", "email"),
    "wiz-rss": ("cloud",),
    "datadog-rss": ("cloud",),
}

# Lazily registered research feed metadata (preserves baseline DEFAULT_SOURCES == 24)
LAZY_RESEARCH_SOURCES: Dict[str, Tuple[str, str, str, str, str]] = {
    "safedep-rss": (
        "SafeDep Security Research Blog",
        "B",
        "research-report",
        "https://safedep.io/blog",
        "Software supply-chain security research tracking malicious npm/PyPI packages, droppers, and AI agent compromises.",
    ),
    "proofpoint-rss": (
        "Proofpoint Threat Insight",
        "B",
        "research-report",
        "https://www.proofpoint.com/us/threat-insight-blog.xml",
        "Email security, BEC, credential phishing campaigns, and malicious messaging lure research.",
    ),
    "cofense-rss": (
        "Cofense Threat Intelligence",
        "B",
        "research-report",
        "https://cofense.com/feed",
        "Enterprise email security incident response, BEC/VEC, and active phishing campaign telemetry.",
    ),
    "owasp-genai-rss": (
        "OWASP GenAI Security Project",
        "B",
        "research-report",
        "https://genai.owasp.org/feed/",
        "Generative AI, LLM security risks, prompt injection, and agentic system vulnerability advisories.",
    ),
    "embracethered-rss": (
        "Embrace The Red (AI/LLM Security)",
        "B",
        "research-report",
        "https://embracethered.com/blog/index.xml",
        "Applied AI red-teaming research covering indirect prompt injection, tool/MCP hijacking, and copilot data exfiltration.",
    ),
    "trailofbits-rss": (
        "Trail of Bits Security Research",
        "B",
        "research-report",
        "https://blog.trailofbits.com/feed/",
        "Security engineering research covering AI/ML assurance, cryptography, software supply chain, and compiler/binary safety.",
    ),
    "aws-security-bulletins": (
        "AWS Security Bulletins",
        "A",
        "research-report",
        "https://aws.amazon.com/security/security-bulletins/rss/feed/",
        "Official Amazon Web Services security bulletins covering AWS services, SDKs, IAM, and cloud CVEs.",
    ),
    "gcp-security-bulletins": (
        "Google Cloud Security Bulletins",
        "A",
        "research-report",
        "https://cloud.google.com/feeds/google-cloud-security-bulletins.xml",
        "Official Google Cloud Platform security bulletins covering GCP services, GKE, IAM, and cloud CVEs.",
    ),
    "sans-isc-diary": (
        "SANS ISC Threat Diary",
        "B",
        "research-report",
        "https://isc.sans.edu/rssfeed.xml",
        "Daily SANS Internet Storm Center incident handler diaries covering scanning bursts, malware, and network exploits.",
    ),
    "dfir-report-rss": (
        "The DFIR Report",
        "A",
        "research-report",
        "https://thedfirreport.com/feed/",
        "In-depth post-intrusion DFIR case studies detailing real-world threat actor kill chains, C2 tooling, and BEC/ransomware TTPs.",
    ),
    "sublime-rss": (
        "Sublime Security Research",
        "B",
        "research-report",
        "https://sublime.security/blog/rss.xml",
        "Email security research covering Business Email Compromise (BEC), QR/AiTM phishing kits, OAuth abuse, and DMARC/SPF evasion.",
    ),
    "huntress-rss": (
        "Huntress Threat Research",
        "B",
        "research-report",
        "https://www.huntress.com/blog/rss.xml",
        "Managed threat hunting telemetry on SMB/enterprise intrusions, M365 BEC, RMM abuse, and active exploit campaigns.",
    ),
}

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss?cve={cves}"
NVD_CVE_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
ABUSECH_FEODO_JSON_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
THREATFOX_API_URL = "https://threatfox-api.abuse.ch/api/v1/"
THREATFOX_RECENT_EXPORT_URL = "https://threatfox.abuse.ch/export/json/recent/"
MALWAREBAZAAR_API_URL = "https://mb-api.abuse.ch/api/v1/"
GREYNOISE_COMMUNITY_URL = "https://api.greynoise.io/v3/community/{ip}"
OTX_IPV4_URL = "https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
VT_V3_URL = "https://www.virustotal.com/api/v3/{endpoint}/{value}"
SHODAN_INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"
CLOUDFLARE_DOH_URL = "https://cloudflare-dns.com/dns-query?name={domain}&type={rtype}"
CRTSH_DOMAIN_URL = "https://crt.sh/?q={domain}&output=json"
RDAP_IP_URL = "https://rdap.org/ip/{ip}"
RDAP_DOMAIN_URL = "https://rdap.org/domain/{domain}"
THREATBOOK_ARTEX_FEED_URL = "https://threatbook.io/hubfs/Feeds/ARTEX.txt"
THREATBOOK_CSAI_FEED_URL = "https://threatbook.io/hubfs/Feeds/CSAI.txt"

THREATBOOK_AGENTIC_FEEDS: Dict[str, Dict[str, Any]] = {
    "threatbook-artex": {
        "source_name": "ThreatBook ARTEX Real-Time IOC Feed",
        "url": THREATBOOK_ARTEX_FEED_URL,
        "admiralty_rating": "B",
        "tool_name": "ARTEX",
        "tool_aliases": ["ARTEX AI", "ARTEX Offensive Agent", "threatbook-artex"],
        "tool_description": (
            "Autonomous AI-assisted offensive red-teaming and exploitation agent "
            "tracked via real-time ThreatBook C2/scanner telemetry."
        ),
        "tags": ["ai-agent-offensive", "agentic-c2", "artex", "threatbook"],
        "rationale": "Real-time ThreatBook feed tracking active ARTEX autonomous offensive agent endpoints (ip:port).",
    },
    "threatbook-csai": {
        "source_name": "ThreatBook Cyberstrike AI Real-Time IOC Feed",
        "url": THREATBOOK_CSAI_FEED_URL,
        "admiralty_rating": "B",
        "tool_name": "Cyberstrike AI",
        "tool_aliases": ["Cyberstrike", "CyberStrike", "CyberStrikeAI", "CSAI", "threatbook-csai"],
        "tool_description": (
            "Autonomous AI-driven offensive security & exploitation framework (Cyberstrike / CSAI) "
            "tracked via real-time ThreatBook C2/scanner telemetry."
        ),
        "tags": ["ai-agent-offensive", "agentic-c2", "cyberstrike", "csai", "threatbook"],
        "rationale": "Real-time ThreatBook feed tracking active Cyberstrike AI (CSAI) offensive agent endpoints (ip:port).",
    },
}

HASH_HEX_RE = re.compile(r"^(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})$")
DOMAIN_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
)

PASSIVE_ENRICHMENT_SOURCES: Dict[str, Tuple[str, str, str, str, str]] = {
    "shodan-internetdb": (
        "Shodan InternetDB (Keyless)",
        "B",
        "enrichment",
        "https://internetdb.shodan.io",
        "Passive banner, open port, CPE, and vulnerability telemetry observed by Shodan internet sensors.",
    ),
    "cloudflare-doh": (
        "Cloudflare DNS-over-HTTPS (DoH)",
        "B",
        "enrichment",
        "https://cloudflare-dns.com/dns-query",
        "Authoritative public DNS resolution over encrypted HTTPS.",
    ),
    "crtsh-ct": (
        "crt.sh Certificate Transparency Logs",
        "B",
        "enrichment",
        "https://crt.sh",
        "Public X.509 Certificate Transparency log index.",
    ),
    "rdap-registry": (
        "RDAP Global Registration Directory",
        "A",
        "enrichment",
        "https://rdap.org",
        "Authoritative Regional Internet Registry (RIR) and Domain Registry ownership metadata.",
    ),
    "abusech-malwarebazaar": (
        "abuse.ch MalwareBazaar",
        "B",
        "enrichment",
        "https://bazaar.abuse.ch",
        "Curated malware sample repository and family telemetry.",
    ),
}


def enrich_domain_email_auth(
    http: CachedHttpClient,
    host_domain: str,
    *,
    ttl_seconds: int = 3600,
) -> Dict[str, Any]:
    """
    Query Cloudflare DNS-over-HTTPS for MX, TXT (SPF), and `_dmarc` TXT records
    to assess email authentication hygiene and spoofing risk for `host_domain`.
    """
    dom = str(host_domain or "").strip().lower().rstrip(".")
    mx_records: List[str] = []
    spf_record: Optional[str] = None
    spf_policy = "missing"
    dmarc_record: Optional[str] = None
    dmarc_policy = "missing"

    if not dom:
        return {
            "domain": dom,
            "mx_records": mx_records,
            "spf_record": spf_record,
            "spf_policy": spf_policy,
            "dmarc_record": dmarc_record,
            "dmarc_policy": dmarc_policy,
            "email_spoofing_risk": "HIGH",
        }

    # MX records (type 15)
    st_mx, body_mx, _ = http.get_cached_or_fetch(
        CLOUDFLARE_DOH_URL.format(domain=quote_plus(dom), rtype="MX"),
        headers={"Accept": "application/dns-json"},
        ttl_seconds=ttl_seconds,
    )
    if st_mx == 200 and body_mx:
        doh_mx = json.loads(body_mx)
        for ans in doh_mx.get("Answer") or []:
            if int(ans.get("type", 0)) == 15:
                parts = str(ans.get("data") or "").strip().split()
                host_part = (parts[-1] if parts else "").strip().rstrip(".").lower()
                if host_part and host_part not in mx_records:
                    mx_records.append(host_part)

    # Root TXT for SPF (type 16)
    st_txt, body_txt, _ = http.get_cached_or_fetch(
        CLOUDFLARE_DOH_URL.format(domain=quote_plus(dom), rtype="TXT"),
        headers={"Accept": "application/dns-json"},
        ttl_seconds=ttl_seconds,
    )
    if st_txt == 200 and body_txt:
        doh_txt = json.loads(body_txt)
        for ans in doh_txt.get("Answer") or []:
            if int(ans.get("type", 0)) == 16:
                txt_val = str(ans.get("data") or "").strip().strip('"').replace('" "', "")
                if txt_val.lower().startswith("v=spf1"):
                    spf_record = txt_val
                    low_spf = txt_val.lower()
                    if "+all" in low_spf:
                        spf_policy = "pass_all"
                    elif "-all" in low_spf:
                        spf_policy = "hardfail"
                    elif "~all" in low_spf:
                        spf_policy = "softfail"
                    elif "?all" in low_spf:
                        spf_policy = "neutral"
                    else:
                        spf_policy = "present"
                    break

    # _dmarc TXT record
    st_dmarc, body_dmarc, _ = http.get_cached_or_fetch(
        CLOUDFLARE_DOH_URL.format(domain=quote_plus(f"_dmarc.{dom}"), rtype="TXT"),
        headers={"Accept": "application/dns-json"},
        ttl_seconds=ttl_seconds,
    )
    if st_dmarc == 200 and body_dmarc:
        doh_dmarc = json.loads(body_dmarc)
        for ans in doh_dmarc.get("Answer") or []:
            if int(ans.get("type", 0)) == 16:
                txt_val = str(ans.get("data") or "").strip().strip('"').replace('" "', "")
                if txt_val.lower().startswith("v=dmarc1"):
                    dmarc_record = txt_val
                    m_pol = re.search(r"\bp\s*=\s*(reject|quarantine|none)\b", txt_val, re.IGNORECASE)
                    dmarc_policy = m_pol.group(1).lower() if m_pol else "present"
                    break

    if dmarc_policy in ("missing", "none") or spf_policy in ("missing", "pass_all"):
        spoofing_risk = "HIGH"
    elif dmarc_policy == "quarantine" or spf_policy in ("softfail", "neutral", "present"):
        spoofing_risk = "MEDIUM"
    else:
        spoofing_risk = "LOW"

    return {
        "domain": dom,
        "mx_records": mx_records,
        "spf_record": spf_record,
        "spf_policy": spf_policy,
        "dmarc_record": dmarc_record,
        "dmarc_policy": dmarc_policy,
        "email_spoofing_risk": spoofing_risk,
    }


def evaluate_cisa_kev_membership(
    cve_id: str,
    *,
    kev_catalog_cves: Optional[Set[str]] = None,
    snapshot_timestamp: Optional[str] = None,
    snapshot_version: Optional[str] = None,
    source_id: Optional[str] = None,
    explicit_in_kev: Optional[bool] = None,
) -> Dict[str, Any]:
    """
    Evaluate CISA KEV catalogue membership according to strict tri-state semantics:
      - True: positively matched against a verified KEV catalogue.
      - False: checked against a specific successfully retrieved KEV catalogue snapshot and not found.
      - None: not checked, unavailable, failed lookup or otherwise unknown.
    Records snapshot retrieval timestamp and version for membership decisions.
    Third-party RSS ingestion must NOT assign False merely because the RSS source does not establish KEV membership.
    KEV membership is independent of CVSS severity, CVE syntax, NVD enrichment, and source reliability.
    """
    canon_cve = str(cve_id).strip().upper()
    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    res: Dict[str, Any] = {
        "cve_id": canon_cve,
        "in_cisa_kev": None,
        "kev_check_status": "NOT_CHECKED",
        "kev_snapshot_timestamp": snapshot_timestamp,
        "kev_snapshot_version": snapshot_version,
        "checked_at": None,
        "rejection_reason": None,
    }

    # If source itself is authoritative CISA KEV or explicitly verified positive
    if (source_id and str(source_id).strip().lower() in ("cisa-kev", "cisa")) or explicit_in_kev is True:
        res["in_cisa_kev"] = True
        res["kev_check_status"] = "CONFIRMED_MEMBER"
        res["checked_at"] = snapshot_timestamp or now_iso
        return res

    # If a specific successfully retrieved KEV catalogue snapshot was provided
    if kev_catalog_cves is not None:
        res["checked_at"] = snapshot_timestamp or now_iso
        if canon_cve in kev_catalog_cves:
            res["in_cisa_kev"] = True
            res["kev_check_status"] = "CONFIRMED_MEMBER"
        else:
            # Negative membership decision: confirmed not in this specific snapshot
            res["in_cisa_kev"] = False
            res["kev_check_status"] = "CONFIRMED_NON_MEMBER"
        return res

    # If explicit_in_kev is False, check if snapshot info is provided
    if explicit_in_kev is False:
        res["in_cisa_kev"] = False
        res["kev_check_status"] = "CONFIRMED_NON_MEMBER"
        res["checked_at"] = snapshot_timestamp or now_iso
        return res

    # Default: Not checked / unknown (e.g. third-party RSS ingestion without KEV check)
    res["in_cisa_kev"] = None
    res["kev_check_status"] = "NOT_CHECKED"
    return res


def parse_and_validate_nvd_response(
    requested_cve: str,
    status_code: int,
    response_body: str,
) -> Dict[str, Any]:
    """
    Parse and strictly validate an NVD API v2.0 JSON response.
    An HTTP 200 response alone NEVER establishes CVE existence.
    Enforces:
      1. status_code must be 200.
      2. response_body must be valid JSON containing 'totalResults'.
      3. totalResults must be > 0 (typically 1). totalResults == 0 indicates absence in NVD.
      4. vulnerabilities array must not be empty.
      5. The returned vulnerability record must exactly match requested_cve (case-insensitive).
      6. The record must not be marked as rejected (vulnStatus == 'Rejected' or '** REJECT **' in description).
      7. Sets nvd_enriched = True ONLY when all criteria are satisfied.
      8. Distinguishes NVD absence from CVE non-existence; never invalidates a structurally valid CVE.
      9. Never fabricates CVSS, severity, or exploitation status.
    """
    canon_req = (requested_cve or "").strip().upper()
    result: Dict[str, Any] = {
        "is_success": False,
        "nvd_enriched": False,
        "nvd_status": "UNKNOWN",
        "total_results": 0,
        "requested_cve": canon_req,
        "matched_cve": None,
        "is_rejected": False,
        "rejection_reason": None,
        "cvss_v3_score": None,
        "severity": "UNKNOWN",
        "cwe_ids": [],
        "description": None,
        "error_message": None,
    }

    if status_code != 200:
        result["nvd_status"] = "HTTP_ERROR"
        result["error_message"] = f"NVD API returned non-200 status code: {status_code}"
        return result

    if not response_body or not str(response_body).strip():
        result["nvd_status"] = "EMPTY_RESPONSE"
        result["error_message"] = "NVD API returned an empty response body."
        return result

    try:
        data = json.loads(response_body)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        result["nvd_status"] = "MALFORMED_JSON"
        result["error_message"] = f"Failed to parse NVD JSON response: {exc}"
        return result

    if not isinstance(data, dict):
        result["nvd_status"] = "MALFORMED_JSON"
        result["error_message"] = "NVD JSON response is not a JSON object."
        return result

    total_results = data.get("totalResults", 0)
    try:
        total_results = int(total_results)
    except (TypeError, ValueError):
        total_results = 0
    result["total_results"] = total_results

    vulns = data.get("vulnerabilities", [])
    if total_results == 0 or not vulns:
        # NVD Absence: The CVE is not present in NVD (e.g. reserved or unanalyzed),
        # but this does NOT mean the CVE syntax is invalid or doesn't exist elsewhere.
        result["nvd_status"] = "NOT_FOUND"
        result["error_message"] = f"NVD returned 0 results for '{canon_req}'."
        return result

    # Find matching record in vulnerabilities
    matching_cve_obj = None
    for item in vulns:
        cve_obj = item.get("cve", {})
        cve_id_ret = str(cve_obj.get("id", "")).strip().upper()
        if cve_id_ret == canon_req:
            matching_cve_obj = cve_obj
            result["matched_cve"] = cve_id_ret
            break

    if not matching_cve_obj:
        # Mismatched CVE ID: totalResults > 0 but the ID returned does not match requested_cve!
        result["nvd_status"] = "MISMATCHED_CVE"
        returned_ids = [str(item.get("cve", {}).get("id", "")).upper() for item in vulns]
        result["error_message"] = (
            f"NVD response CVE ID mismatch: requested '{canon_req}', but response contained {returned_ids}."
        )
        return result

    # Check if CVE is rejected by MITRE / NVD
    vuln_status = str(matching_cve_obj.get("vulnStatus", "")).strip()
    descs = matching_cve_obj.get("descriptions", [])
    desc_texts = [str(d.get("value", "")) for d in descs if isinstance(d, dict)]
    combined_desc = " ".join(desc_texts)

    is_rejected = (
        vuln_status.lower() == "rejected"
        or "** REJECT **" in combined_desc
        or "**REJECT**" in combined_desc
    )
    if is_rejected:
        result["is_rejected"] = True
        result["nvd_status"] = "REJECTED"
        result["rejection_reason"] = (
            f"CVE record '{canon_req}' is marked as REJECTED in NVD (vulnStatus: '{vuln_status}')."
        )
        result["error_message"] = result["rejection_reason"]
        result["description"] = combined_desc[:500] if combined_desc else None
        return result

    # Extract CVSS v3.1 / v3.0 metrics without fabricating
    metrics = matching_cve_obj.get("metrics", {})
    cvss_v3 = None
    severity = "UNKNOWN"
    for metric_key in ("cvssMetricV31", "cvssMetricV30"):
        metric_list = metrics.get(metric_key, [])
        if metric_list and isinstance(metric_list, list):
            cvss_data = metric_list[0].get("cvssData", {})
            score = cvss_data.get("baseScore")
            if score is not None:
                try:
                    cvss_v3 = float(score)
                    base_sev = str(cvss_data.get("baseSeverity", "")).strip().upper()
                    if base_sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"):
                        severity = base_sev
                except (ValueError, TypeError):
                    pass
                break

    weaknesses = [
        desc.get("value")
        for w in matching_cve_obj.get("weaknesses", [])
        for desc in w.get("description", [])
        if isinstance(desc, dict) and desc.get("value", "").startswith("CWE-")
    ]

    result.update({
        "is_success": True,
        "nvd_enriched": True,
        "nvd_status": "MATCHED",
        "cvss_v3_score": cvss_v3,
        "severity": severity,
        "cwe_ids": weaknesses,
        "description": desc_texts[0][:500] if desc_texts else None,
    })
    return result


def migrate_legacy_tables_to_graph(
    legacy_conn: sqlite3.Connection, graph_db: CTIGraphDB
) -> Dict[str, int]:
    """
    Non-destructively migrate all rows from the existing `articles`, `cves`,
    and `indicators` tables into the canonical STIX 2.1 property graph,
    linking extracted CVEs and MITRE ATT&CK techniques with provenance.
    """
    stats = {"reports": 0, "vulnerabilities": 0, "indicators": 0, "edges": 0}
    cur = legacy_conn.cursor()

    source_map = {
        "Wiz Cloud Threat Research": "wiz-rss",
        "Datadog Security Labs": "datadog-rss",
        "Palo Alto Unit 42": "unit42-rss",
        "CISA KEV": "cisa-kev",
        "URLhaus": "abusech-urlhaus",
        "abuse.ch FeodoTracker": "abusech-feodo",
        "GreyNoise Community": "greynoise-community",
        "SANS ISC DShield": "sans-isc",
    }

    # 1. Migrate CVEs
    try:
        cve_rows = cur.execute("SELECT * FROM cves").fetchall()
    except sqlite3.OperationalError:
        cve_rows = []

    for row in cve_rows:
        raw_cve = str(row["cve_id"]).strip()
        src_raw = str(row["source"] or "")
        src_id = source_map.get(src_raw, "cisa-kev")
        mitre_list = json.loads(row["mitre_techniques"] or "[]")
        prov_list = json.loads(row["cloud_providers"] or "[]")
        ransom = str(row["known_ransomware"] or "Unknown")

        is_cisa = src_id == "cisa-kev" or "cisa" in src_raw.lower()
        cve_check = validate_cve_id(raw_cve, source_id=src_id, in_cisa_kev=is_cisa)
        if not cve_check["is_valid_format"]:
            continue

        cve_id = str(cve_check["canonical_id"])

        vid, is_new = graph_db.upsert_entity(
            entity_type="vulnerability",
            canonical_name=cve_id,
            original_value=raw_cve,
            source_id=src_id,
            sub_type="cve",
            description=str(row["short_description"] or ""),
            attributes={
                "vendor": row["vendor"],
                "product": row["product"],
                "vulnerability_name": row["vulnerability_name"],
                "date_added": row["date_added"],
                "required_action": row["required_action"],
                "known_ransomware": ransom,
                "in_cisa_kev": is_cisa,
                "cloud_providers": prov_list,
            },
            tags=prov_list + ([f"ransomware:{ransom}"] if ransom == "Known" else []),
            published_at=str(row["date_added"] or "") or None,
            collected_at=str(row["first_seen_at"] or "") or None,
        )
        if is_new:
            stats["vulnerabilities"] += 1

        for tid in mitre_list:
            tech_ent = graph_db.find_entity(tid, entity_type="attack-pattern")
            if tech_ent:
                _, r_new = graph_db.upsert_relationship(
                    source_id=vid,
                    relationship_type="USES_TECHNIQUE",
                    target_id=tech_ent["id"],
                    evidence_source_id=src_id,
                    epistemic_claim="ASSESSED",
                    evidence_snippet=f"Vulnerability {cve_id} ({row['vulnerability_name']}) enables technique {tid}.",
                    evidence_grade=3,
                )
                if r_new:
                    stats["edges"] += 1

    # 2. Migrate Indicators
    try:
        ind_rows = cur.execute("SELECT * FROM indicators").fetchall()
    except sqlite3.OperationalError:
        ind_rows = []

    for row in ind_rows:
        raw_val = str(row["indicator_value"]).strip()
        ind_type = str(row["indicator_type"] or "url")
        src_raw = str(row["source"])
        src_id = source_map.get(src_raw) or graph_db.register_source(
            src_raw, src_raw, admiralty_reliability="C", source_type="ioc-feed"
        )
        tags_list = json.loads(row["tags"] or "[]")
        mitre_list = json.loads(row["mitre_techniques"] or "[]")
        prov_list = json.loads(row["cloud_providers"] or "[]")
        threat_type = str(row["threat_type"] or "")

        row_keys = set(row.keys())
        orig_val = str(row["original_value"]) if ("original_value" in row_keys and row["original_value"]) else raw_val

        # Extract clean IP if formatted like `http://50.16.16.211:443/ (AMAZON-AES)`
        clean_val = raw_val
        asn_label = ""
        if " (" in raw_val and raw_val.endswith(")"):
            clean_val, asn_part = raw_val.split(" (", 1)
            asn_label = asn_part[:-1].strip()
        elif " (" in orig_val and orig_val.endswith(")"):
            _, asn_part = orig_val.split(" (", 1)
            asn_label = asn_part[:-1].strip()

        first_obs = str(row["first_observed_at"]) if ("first_observed_at" in row_keys and row["first_observed_at"]) else None
        last_obs = str(row["last_observed_at"]) if ("last_observed_at" in row_keys and row["last_observed_at"]) else None

        iid, is_new = graph_db.upsert_entity(
            entity_type="indicator",
            canonical_name=clean_val,
            original_value=orig_val,
            source_id=src_id,
            sub_type=ind_type,
            description=f"{threat_type} observed via {src_raw}",
            attributes={
                "threat_type": threat_type,
                "cloud_providers": prov_list,
                "asn_or_context": asn_label,
                "original_display": orig_val,
            },
            aliases=[],
            tags=list(tags_list) + prov_list,
            first_observed_at=first_obs,
            last_observed_at=last_obs,
            collected_at=str(row["last_seen_at"] or "") or None,
        )
        if is_new:
            stats["indicators"] += 1

        # Link to Malware if threat_type or tags match a known malware family (e.g. QakBot, Emotet)
        for candidate_mw in [threat_type] + [str(t) for t in tags_list]:
            mw_ent = (
                graph_db.find_entity(candidate_mw, entity_type="malware")
                or graph_db.find_entity(candidate_mw, entity_type="tool")
            )
            if mw_ent and mw_ent["entity_type"] in ("malware", "tool"):
                _, r_new = graph_db.upsert_relationship(
                    source_id=iid,
                    relationship_type="INDICATES",
                    target_id=mw_ent["id"],
                    evidence_source_id=src_id,
                    epistemic_claim="CONFIRMED" if src_id.startswith("abusech-") else "REPORTED",
                    evidence_snippet=f"{src_raw} classified indicator '{clean_val}' as associated with {mw_ent['canonical_name']}.",
                    evidence_grade=4,
                )
                if r_new:
                    stats["edges"] += 1

        # Link to Infrastructure ASN if present (keep hosting-provider context separate from adversary infrastructure)
        if asn_label and ind_type in ("c2-endpoint", "ipv4-scanner", "ipv4-addr"):
            prov_info = classify_hosting_provider_asn(asn_label)
            infra_desc = (
                f"Shared Cloud / Hosting Network Provider ({prov_info['normalized_provider_name']}): "
                f"{asn_label}. Hosting-provider context only; not adversary-controlled infrastructure."
                if prov_info.get("is_shared_provider")
                else f"Hosting ASN / Network Provider: {asn_label}"
            )
            infra_id, _ = graph_db.upsert_entity(
                entity_type="infrastructure",
                canonical_name=asn_label,
                original_value=asn_label,
                source_id=src_id,
                sub_type="asn-hosting",
                description=infra_desc,
                attributes=prov_info,
            )
            _, r_new = graph_db.upsert_relationship(
                source_id=iid,
                relationship_type="HOSTED_ON",
                target_id=infra_id,
                evidence_source_id=src_id,
                epistemic_claim="CONFIRMED",
                evidence_snippet=f"Indicator {clean_val} is hosted on network infrastructure '{asn_label}'.",
                evidence_grade=5,
            )
            if r_new:
                stats["edges"] += 1

        # Link to MITRE ATT&CK Techniques (skip raw ThreatBook bulk endpoints — no verified TTP telemetry)
        if src_id not in ("threatbook-artex", "threatbook-csai", "threatbook-cyberstrike"):
            for tid in mitre_list:
                tech_ent = graph_db.find_entity(tid, entity_type="attack-pattern")
                if tech_ent:
                    _, r_new = graph_db.upsert_relationship(
                        source_id=iid,
                        relationship_type="USES_TECHNIQUE",
                        target_id=tech_ent["id"],
                        evidence_source_id=src_id,
                        epistemic_claim="REPORTED",
                        evidence_snippet=f"Indicator signature '{clean_val}' maps to {tid}.",
                        evidence_grade=3,
                    )
                    if r_new:
                        stats["edges"] += 1

    # 3. Migrate Research Articles -> `report` entities & extract entity links
    try:
        art_rows = cur.execute("SELECT * FROM articles").fetchall()
    except sqlite3.OperationalError:
        art_rows = []

    for row in art_rows:
        title = str(row["title"]).strip()
        url = str(row["url"]).strip()
        summary = str(row["summary"] or "")
        src_raw = str(row["source"])
        src_id = source_map.get(src_raw) or graph_db.register_source(
            src_raw, src_raw, admiralty_reliability="B", source_type="research-report"
        )
        mitre_list = json.loads(row["mitre_techniques"] or "[]")
        cve_list = json.loads(row["extracted_cves"] or "[]")
        prov_list = json.loads(row["cloud_providers"] or "[]")

        rep_id, is_new = graph_db.upsert_entity(
            entity_type="report",
            canonical_name=title,
            original_value=title,
            source_id=src_id,
            sub_type="threat-research",
            description=summary,
            attributes={
                "url": url,
                "published_at": row["published_at"],
                "source_name": src_raw,
                "cloud_providers": prov_list,
            },
            aliases=[],
            tags=prov_list,
            published_at=str(row["published_at"] or "") or None,
            collected_at=str(row["first_seen_at"] or "") or None,
            evidence_reference=url,
        )
        if is_new:
            stats["reports"] += 1

        combined_text = f"{title} {summary}"
        _link_report_contents_to_graph(
            graph_db=graph_db,
            report_id=rep_id,
            report_title=title,
            source_id=src_id,
            text=combined_text,
            explicit_cves=cve_list,
            explicit_mitre=mitre_list,
        )

    return stats


def _link_report_contents_to_graph(
    *,
    graph_db: CTIGraphDB,
    report_id: str,
    report_title: str,
    source_id: str,
    text: str,
    explicit_cves: Sequence[str] = (),
    explicit_mitre: Sequence[str] = (),
) -> int:
    """
    Extract known entities (Threat Actors, Malware, Tools, Campaigns, Identities)
    and observables (CVEs, MITRE IDs, hashes, IPs) from a report and create
    evidence-backed `REPORTED_IN` edges plus guarded co-occurrence links.
    """
    edges_created = 0
    extracted = extract_observables_from_text(text)
    all_cves = sorted(set(explicit_cves) | set(extracted["cves"]))
    all_mitre = sorted(set(explicit_mitre) | set(extracted["mitre_techniques"]))

    matched_entities = match_known_entities_in_text(graph_db, text)
    mentioned_actors: List[Dict[str, str]] = []
    mentioned_malware: List[Dict[str, str]] = []
    mentioned_campaigns: List[Dict[str, str]] = []

    for item in matched_entities:
        eid = item["entity_id"]
        etype = item["entity_type"]
        _, r_new = graph_db.upsert_relationship(
            source_id=eid,
            relationship_type="REPORTED_IN",
            target_id=report_id,
            evidence_source_id=source_id,
            report_entity_id=report_id,
            epistemic_claim="CONFIRMED",
            evidence_snippet=f"Entity '{item['canonical_name']}' (matched '{item['matched_alias']}') is analyzed in report '{report_title[:90]}'.",
            evidence_grade=4,
        )
        if r_new:
            edges_created += 1

        if etype == "threat-actor":
            mentioned_actors.append(item)
        elif etype in ("malware", "tool"):
            mentioned_malware.append(item)
        elif etype == "campaign":
            mentioned_campaigns.append(item)

    # Link CVEs mentioned in the report (Phase 2B.3: validated format, unverified existence, REPORTED claim)
    cve_entity_ids: List[Tuple[str, str]] = []
    for cve_str in all_cves:
        cve_check = validate_cve_id(cve_str, source_id=source_id)
        if not cve_check["is_valid_format"]:
            continue
        canon_cve = str(cve_check["canonical_id"])
        vid, _ = graph_db.upsert_entity(
            entity_type="vulnerability",
            canonical_name=canon_cve,
            original_value=cve_str,
            source_id=source_id,
            sub_type="cve",
            description=f"Vulnerability referenced in threat research: {report_title[:100]}",
            source_claim_status="REPORTED",
            attributes={
                "in_cisa_kev": None,
                "cve_existence_status": "UNKNOWN_EXISTENCE",
            },
        )
        cve_entity_ids.append((vid, canon_cve))
        _, r_new = graph_db.upsert_relationship(
            source_id=vid,
            relationship_type="REPORTED_IN",
            target_id=report_id,
            evidence_source_id=source_id,
            report_entity_id=report_id,
            epistemic_claim="REPORTED",
            source_status="REPORTED",
            evidence_snippet=f"{canon_cve} is cited in threat research article '{report_title[:90]}'.",
            evidence_grade=3,
        )
        if r_new:
            edges_created += 1

    # Link MITRE ATT&CK Techniques mentioned in the report
    for tid in all_mitre:
        tech_ent = graph_db.find_entity(tid, entity_type="attack-pattern")
        if tech_ent:
            _, r_new = graph_db.upsert_relationship(
                source_id=tech_ent["id"],
                relationship_type="REPORTED_IN",
                target_id=report_id,
                evidence_source_id=source_id,
                report_entity_id=report_id,
                epistemic_claim="REPORTED",
                evidence_snippet=f"Technique {tid} mapped from report '{report_title[:90]}'.",
                evidence_grade=3,
            )
            if r_new:
                edges_created += 1

    # Co-occurrence links inside the same report:
    # PHASE 1 ANTI-OVER-ATTRIBUTION SAFEGUARD:
    # Unstructured text co-occurrence in a report is NEVER assigned REPORTED or CONFIRMED.
    # It is recorded strictly as UNVERIFIED (needs_review=True) pending explicit relational evidence.
    epistemic_cooccur = "UNVERIFIED"
    for actor in mentioned_actors:
        for vid, _cve_str in cve_entity_ids:
            _, r_new = graph_db.upsert_relationship(
                source_id=actor["entity_id"],
                relationship_type="EXPLOITS",
                target_id=vid,
                evidence_source_id=source_id,
                report_entity_id=report_id,
                epistemic_claim=epistemic_cooccur,
                source_status="UNVERIFIED",
                evidence_snippet=f"Co-referenced in report '{report_title[:80]}' (Status: {epistemic_cooccur}).",
                evidence_grade=2,
                needs_review=True,
                analytical_notes="Simple text co-occurrence in report; marked UNVERIFIED pending explicit relational evidence.",
            )
            if r_new:
                edges_created += 1

        for mw in mentioned_malware:
            _, r_new = graph_db.upsert_relationship(
                source_id=actor["entity_id"],
                relationship_type="USES",
                target_id=mw["entity_id"],
                evidence_source_id=source_id,
                report_entity_id=report_id,
                epistemic_claim=epistemic_cooccur,
                source_status="UNVERIFIED",
                evidence_snippet=f"Co-referenced in report '{report_title[:80]}' (Status: {epistemic_cooccur}).",
                evidence_grade=2,
                needs_review=True,
                analytical_notes="Simple text co-occurrence in report; marked UNVERIFIED pending explicit relational evidence.",
            )
            if r_new:
                edges_created += 1

    return edges_created


class MultiSourceCollector:
    """On-demand multi-source intelligence collector and enrichment coordinator."""

    def __init__(self, graph_db: CTIGraphDB, http_client: CachedHttpClient) -> None:
        self.db = graph_db
        self.http = http_client

    def sync_extended_research_feeds(
        self,
        *,
        only_sources: Optional[Sequence[str]] = None,
        force_refresh: bool = False,
    ) -> Tuple[int, List[str]]:
        """
        Fetch technical threat research feeds (Wiz, Datadog, Unit 42, Mandiant/Google TI,
        Cisco Talos, Microsoft Security, SafeDep) using TTL HTTP caching and extract entities.
        """
        new_reports = 0
        notes: List[str] = []
        src_filter = {s.strip().lower() for s in only_sources if str(s).strip()} if only_sources else None

        for feed_label, (src_id, feed_url) in EXTENDED_RSS_FEEDS.items():
            if src_filter is not None and src_id.lower() not in src_filter:
                continue
            try:
                if src_id in LAZY_RESEARCH_SOURCES:
                    s_name, s_rating, s_type, s_url, s_rat = LAZY_RESEARCH_SOURCES[src_id]
                    self.db.register_source(
                        source_id=src_id,
                        name=s_name,
                        admiralty_reliability=s_rating,
                        source_type=s_type,
                        url=s_url,
                        reliability_rationale=s_rat,
                    )

                res = self.http.get_cached_or_fetch(
                    feed_url,
                    ttl_seconds=3600,
                    force_refresh=force_refresh,
                    source_id=src_id,
                )
                if res.status_code == 304 or getattr(res, "is_304", False):
                    # Unchanged cache revalidation; avoid redundant parsing or artificial observations
                    if hasattr(self.http, "record_source_sync_completed"):
                        self.http.record_source_sync_completed(src_id)
                    continue

                if res.status_code != 200:
                    notes.append(f"{feed_label}: HTTP {res.status_code}")
                    continue

                parsed = feedparser.parse(res.text)
                if getattr(parsed, "bozo", False) and not parsed.entries:
                    notes.append(f"{feed_label}: Malformed XML feed: {getattr(parsed, 'bozo_exception', 'parse error')}")
                    continue

                extra_tags = ["supply-chain", "oss-malware", "safedep"] if src_id == "safedep-rss" else []
                for entry in parsed.entries[:20]:
                    title = getattr(entry, "title", "").strip()
                    link = getattr(entry, "link", "").strip()
                    if not title or not link:
                        continue
                    summary_raw = getattr(entry, "summary", "") or getattr(
                        entry, "description", ""
                    )
                    content_blocks = getattr(entry, "content", None) or []
                    content_html = " ".join(
                        str(blk.get("value") or "")
                        for blk in content_blocks
                        if isinstance(blk, dict)
                    )
                    full_text_clean = html.unescape(
                        re.sub(r"<[^>]+>", " ", f"{summary_raw} {content_html}")
                    )
                    full_text_clean = re.sub(r"\s+", " ", full_text_clean).strip()
                    summary_clean = html.unescape(re.sub(r"<[^>]+>", " ", summary_raw))
                    summary_clean = re.sub(r"\s+", " ", summary_clean).strip()[:1200]
                    pub_raw = getattr(entry, "published", "") or getattr(
                        entry, "updated", ""
                    )
                    pub_info = parse_and_validate_timestamp(pub_raw)
                    norm_pub = pub_info["normalized_utc"] if (pub_info["is_valid"] and not pub_info["is_future"]) else None

                    rep_id, is_new = self.db.upsert_entity(
                        entity_type="report",
                        canonical_name=title,
                        original_value=title,
                        source_id=src_id,
                        sub_type="threat-research",
                        description=summary_clean,
                        tags=extra_tags,
                        attributes={
                            "url": link,
                            "published_at": norm_pub or "",
                            "original_published_at": pub_raw or "",
                            "timestamp_status": pub_info["status"],
                            "source_name": feed_label,
                        },
                        aliases=[],
                        published_at=pub_raw or None,
                        evidence_reference=link,
                    )
                    if is_new:
                        new_reports += 1
                        _link_report_contents_to_graph(
                            graph_db=self.db,
                            report_id=rep_id,
                            report_title=title,
                            source_id=src_id,
                            text=f"{title} {full_text_clean}",
                        )
                        extract_domains = _RSS_IOC_EXTRACTION_DOMAINS.get(src_id)
                        if extract_domains:
                            from cti.threat_feeds import link_advisory_observables

                            link_advisory_observables(
                                self.db,
                                report_id=rep_id,
                                text=f"{title}\n{full_text_clean}",
                                source_id=src_id,
                                ref_url=link,
                                observed_at=norm_pub,
                                domains=extract_domains,
                                max_indicators=12,
                            )

                if hasattr(self.http, "record_source_sync_completed"):
                    self.http.record_source_sync_completed(src_id)
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                notes.append(f"{feed_label}: {exc}")

        return new_reports, notes

    def enrich_vulnerabilities_with_epss(
        self, max_cves: int = 400
    ) -> Tuple[int, Optional[str]]:
        """
        Batch-enrich CVEs stored in the SQLite graph with FIRST EPSS 30-day
        exploitation probability and percentile scores (100% free & keyless API).
        Prioritizes CVEs missing `epss_score` first, then most recently observed.
        """
        rows = self.db.conn.execute(
            """
            SELECT id, canonical_name, attributes_json
            FROM entities
            WHERE entity_type = 'vulnerability'
              AND UPPER(canonical_name) LIKE 'CVE-%'
            ORDER BY
              CASE WHEN CAST(COALESCE(json_extract(attributes_json, '$.epss_score'), 0) AS REAL) <= 0 THEN 0 ELSE 1 END ASC,
              COALESCE(NULLIF(last_observed_at, ''), last_seen_at) DESC
            LIMIT ?
            """,
            (max_cves,),
        ).fetchall()
        cve_map = {str(r["canonical_name"]).upper(): dict(r) for r in rows if str(r["canonical_name"]).upper().startswith("CVE-")}
        if not cve_map:
            return 0, None

        cve_list = sorted(cve_map.keys())
        updated = 0
        try:
            # Batch in chunks of 80 CVEs per request (FIRST API supports up to ~100/call)
            for idx in range(0, len(cve_list), 80):
                chunk = cve_list[idx : idx + 80]
                url = FIRST_EPSS_URL.format(cves=",".join(chunk))
                res = self.http.get_cached_or_fetch(
                    url, ttl_seconds=12 * 3600, source_id="first-epss"
                )
                if res.status_code == 304 or getattr(res, "is_304", False):
                    self.http.record_source_sync_completed("first-epss")
                    continue
                if res.status_code != 200:
                    continue
                payload = json.loads(res.text)
                for item in payload.get("data", []):
                    cve_id = str(item.get("cve", "")).upper()
                    if cve_id not in cve_map:
                        continue
                    epss_score = float(item.get("epss", 0.0))
                    percentile = float(item.get("percentile", 0.0))
                    ent = cve_map[cve_id]
                    attrs = json.loads(ent["attributes_json"] or "{}")
                    attrs["epss_score"] = round(epss_score, 5)
                    attrs["epss_percentile"] = round(percentile * 100.0, 2)
                    self.db.upsert_entity(
                        entity_type="vulnerability",
                        canonical_name=cve_id,
                        source_id="first-epss",
                        sub_type="cve",
                        attributes=attrs,
                    )
                    updated += 1
                self.http.record_source_sync_completed("first-epss")
            return updated, None
        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            return updated, f"FIRST EPSS: {exc}"

    def sync_threatfox_recent(self) -> Tuple[int, Optional[str]]:
        """
        Query abuse.ch ThreatFox API (when Auth-Key is configured) or keyless
        public recent export for IOCs explicitly linked to malware families.
        """
        auth_key = (
            os.environ.get("ABUSECH_AUTH_KEY")
            or os.environ.get("THREATFOX_API_KEY")
            or os.environ.get("URLHAUS_AUTH_KEY")
            or ""
        ).strip()
        headers = {"Accept": "application/json"}
        if auth_key:
            headers["Auth-Key"] = auth_key

        def _unpack(res_obj: Any) -> Tuple[int, str, bool]:
            if isinstance(res_obj, tuple):
                return int(res_obj[0]), str(res_obj[1] or ""), False
            return (
                int(getattr(res_obj, "status_code", 0)),
                str(getattr(res_obj, "text", "") or ""),
                bool(getattr(res_obj, "is_304", False)),
            )

        try:
            entries: List[Dict[str, Any]] = []
            if not auth_key:
                # abuse.ch retired unauthenticated ThreatFox exports (HTTP 410); skip cleanly without error
                return 0, None

            res = self.http.get_cached_or_fetch(
                THREATFOX_API_URL,
                method="POST",
                headers=headers,
                json_payload={"query": "get_iocs", "days": 3},
                ttl_seconds=1800,
                source_id="abusech-threatfox",
            )
            status, body, is_304 = _unpack(res)
            if is_304:
                self.http.record_source_sync_completed("abusech-threatfox")
                return 0, None
            if status == 200 and body:
                data = json.loads(body)
                if isinstance(data, dict) and data.get("query_status") == "ok":
                    entries = [u for u in (data.get("data") or []) if isinstance(u, dict)]

            added = 0
            for item in entries[:80]:
                ioc_val = str(item.get("ioc") or item.get("ioc_value") or "").strip()
                ioc_type = str(item.get("ioc_type") or "url").strip()
                malware_printable = str(item.get("malware_printable") or "").strip()
                threat_type = str(item.get("threat_type") or "botnet_cc").strip()
                raw_tags = item.get("tags") or []
                tags = (
                    [t.strip() for t in raw_tags.split(",") if t.strip()]
                    if isinstance(raw_tags, str)
                    else ([str(t).strip() for t in raw_tags if str(t).strip()] if isinstance(raw_tags, list) else [])
                )
                if not ioc_val:
                    continue

                iid, is_new = self.db.upsert_entity(
                    entity_type="indicator",
                    canonical_name=ioc_val,
                    source_id="abusech-threatfox",
                    sub_type=ioc_type,
                    description=f"ThreatFox {threat_type} indicator for {malware_printable or 'unknown malware'}",
                    attributes={
                        "malware_family": malware_printable,
                        "threat_type": threat_type,
                        "intel_domains": ["network"],
                    },
                    tags=tags,
                )
                if is_new:
                    added += 1

                if malware_printable and malware_printable.lower() not in ("unknown", "unknown malware"):
                    mw_id, _ = self.db.upsert_entity(
                        entity_type="malware",
                        canonical_name=malware_printable,
                        source_id="abusech-threatfox",
                        sub_type="malware",
                        description=f"Malware family tracked by abuse.ch ThreatFox: {malware_printable}",
                        attributes={"intel_domains": ["network"]},
                    )
                    self.db.upsert_relationship(
                        source_id=iid,
                        relationship_type="INDICATES",
                        target_id=mw_id,
                        evidence_source_id="abusech-threatfox",
                        epistemic_claim="CONFIRMED",
                        evidence_snippet=f"ThreatFox IOC record explicitly attributes '{ioc_val}' ({threat_type}) to {malware_printable}.",
                        evidence_grade=5,
                    )
            self.http.record_source_sync_completed("abusech-threatfox")
            return added, None
        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            return 0, f"ThreatFox: {exc}"

    def enrich_entity_on_demand(
        self, entity: Dict[str, Any]
    ) -> List[str]:
        """
        Perform lazy, on-demand enrichment for a specific entity under investigation:
          - Vulnerability (CVE) -> FIRST EPSS + NVD API v2.0 (CVSS v3, CWE, CPEs)
          - Indicator (IPv4 / Domain / URL) -> Local DNS, GreyNoise Community, optional OTX & VirusTotal v3
        Returns a list of enrichment log notes.
        """
        notes: List[str] = []
        etype = entity["entity_type"]
        cname = entity["canonical_name"]
        eid = entity["id"]
        sub_type = str(entity.get("sub_type") or "")

        from cti.governance import check_external_enrichment_allowed

        obs_tags: List[str] = []
        try:
            tag_rows = self.db.conn.execute(
                "SELECT tags_json FROM entity_observations WHERE entity_id = ?",
                (eid,),
            ).fetchall()
            for tr in tag_rows:
                parsed_t = json.loads(tr[0] or "[]")
                if isinstance(parsed_t, list):
                    obs_tags.extend(str(t) for t in parsed_t if t)
        except (sqlite3.Error, ValueError, TypeError):
            pass

        allowed_ext, block_reason = check_external_enrichment_allowed(entity, tags=obs_tags)
        if not allowed_ext:
            notes.append(str(block_reason))
            return notes

        if etype == "vulnerability" and cname.upper().startswith("CVE-"):
            # 1. FIRST EPSS single CVE lookup
            try:
                status, body, _ = self.http.get_cached_or_fetch(
                    FIRST_EPSS_URL.format(cves=cname.upper()), ttl_seconds=86400
                )
                if status == 200:
                    epss_data = json.loads(body).get("data", [])
                    if epss_data:
                        e_score = float(epss_data[0].get("epss", 0.0))
                        e_pct = float(epss_data[0].get("percentile", 0.0)) * 100.0
                        self.db.upsert_entity(
                            entity_type="vulnerability",
                            canonical_name=cname.upper(),
                            source_id="first-epss",
                            attributes={
                                "epss_score": round(e_score, 5),
                                "epss_percentile": round(e_pct, 2),
                            },
                        )
                        notes.append(f"Enriched {cname} via FIRST EPSS (Score: {e_score:.4f}, Percentile: {e_pct:.1f}%)")
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                notes.append(f"FIRST EPSS lookup skipped: {exc}")

            # 2. NVD API v2.0 lookup (cached 7 days)
            try:
                nvd_headers: Dict[str, str] = {}
                nvd_key = os.environ.get("NVD_API_KEY", "").strip()
                if nvd_key:
                    nvd_headers["apiKey"] = nvd_key
                status, body, _ = self.http.get_cached_or_fetch(
                    NVD_CVE_API_URL.format(cve_id=cname.upper()),
                    headers=nvd_headers,
                    ttl_seconds=7 * 86400,
                )
                nvd_res = parse_and_validate_nvd_response(cname.upper(), status, body)
                now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

                if nvd_res["is_success"] and nvd_res["nvd_enriched"]:
                    self.db.upsert_entity(
                        entity_type="vulnerability",
                        canonical_name=cname.upper(),
                        source_id="nvd-api",
                        attributes={
                            "cvss_v3_score": nvd_res["cvss_v3_score"],
                            "severity": nvd_res["severity"],
                            "cwe_ids": nvd_res["cwe_ids"],
                            "nvd_enriched": True,
                            "nvd_status": "MATCHED",
                            "nvd_checked_at": now_iso,
                        },
                    )
                    notes.append(
                        f"Enriched {cname} via NIST NVD v2 (CVSS: {nvd_res['cvss_v3_score']}, CWEs: {', '.join(nvd_res['cwe_ids']) or 'N/A'})"
                    )
                elif nvd_res["is_rejected"]:
                    self.db.upsert_entity(
                        entity_type="vulnerability",
                        canonical_name=cname.upper(),
                        source_id="nvd-api",
                        attributes={
                            "nvd_enriched": False,
                            "nvd_status": "REJECTED",
                            "nvd_rejection_reason": nvd_res["rejection_reason"],
                            "nvd_checked_at": now_iso,
                        },
                    )
                    notes.append(f"NVD v2 record rejected for {cname}: {nvd_res['rejection_reason']}")
                elif nvd_res["nvd_status"] == "NOT_FOUND":
                    # Record absence in NVD without invalidating the CVE or fabricating data
                    self.db.upsert_entity(
                        entity_type="vulnerability",
                        canonical_name=cname.upper(),
                        source_id="nvd-api",
                        attributes={
                            "nvd_enriched": False,
                            "nvd_status": "NOT_FOUND",
                            "nvd_checked_at": now_iso,
                        },
                    )
                    notes.append(f"NVD v2 returned 0 records for {cname} (NVD absence, not invalid CVE)")
                else:
                    notes.append(f"NVD v2 lookup unsuccessful for {cname}: {nvd_res.get('error_message')}")
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                notes.append(f"NVD v2 lookup skipped: {exc}")

            # 3. Supply-chain & PoC weaponization signals (OSV.dev, GHSA, Nuclei PoC / VulnCheck KEV)
            try:
                from cti.threat_feeds import (
                    enrich_cve_or_ghsa_on_demand,
                    enrich_cve_weaponization_signals,
                )

                enrich_cve_or_ghsa_on_demand(self.db, self.http, cname, notes)
                enrich_cve_weaponization_signals(self.db, self.http, cname, notes)
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                notes.append(f"Supply-chain/PoC enrichment skipped: {exc}")

            # 4. Deep CVE Record v5 hydration (CIRCL / CVE.org CVSS vector, SSVC, affected ranges, solutions)
            try:
                from cti.cve_intel import fetch_cve_detail_record

                cve_det = fetch_cve_detail_record(self.db, self.http, cname)
                if cve_det:
                    notes.append(
                        f"Hydrated {cname} CVE Record v5 / Briefing "
                        f"(Severity: {cve_det.get('severity')}, Verdict: {(cve_det.get('briefing') or {}).get('verdictLabel', 'N/A')})"
                    )
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                notes.append(f"CIRCL CVE Record v5 hydration skipped: {exc}")

        elif etype == "vulnerability" and cname.upper().startswith("GHSA-"):
            try:
                from cti.threat_feeds import enrich_cve_or_ghsa_on_demand

                enrich_cve_or_ghsa_on_demand(self.db, self.http, cname, notes)
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                notes.append(f"GHSA/OSV enrichment skipped: {exc}")

        elif etype == "cloud-resource":
            try:
                attrs = json.loads(entity.get("attributes_json") or "{}")
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError):
                attrs = {}
            pkg_list = attrs.get("packages") or attrs.get("container_packages") or []
            if isinstance(pkg_list, list) and pkg_list:
                try:
                    from cti.threat_feeds import scan_package_dependencies

                    pkg_res = scan_package_dependencies(
                        self.db,
                        self.http,
                        pkg_list[:30],
                        resource_canonical_name=cname,
                    )
                    notes.append(
                        f"OSV package scan for {cname}: {pkg_res['vulnerabilities_matched']} vulnerability match(es) across {pkg_res['packages_scanned']} package(s)"
                    )
                except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                    notes.append(f"OSV container package scan skipped: {exc}")

        elif etype == "indicator":
            # Extract IPv4 if indicator is an IP or URL/endpoint with IP host
            host_ip = ""
            if IPV4_RE.fullmatch(cname):
                host_ip = cname
            elif "://" in cname:
                parsed_host = urlparse(cname).hostname or ""
                if IPV4_RE.fullmatch(parsed_host):
                    host_ip = parsed_host
            elif ":" in cname:
                cand = cname.split(":", 1)[0]
                if IPV4_RE.fullmatch(cand):
                    host_ip = cand

            if host_ip and not host_ip.startswith("169.254."):
                # GreyNoise Community API lookup (cached 48h)
                try:
                    gn_headers = {"Accept": "application/json"}
                    gn_key = os.environ.get("GREYNOISE_API_KEY", "").strip()
                    if gn_key:
                        gn_headers["key"] = gn_key
                    status, body, _ = self.http.get_cached_or_fetch(
                        GREYNOISE_COMMUNITY_URL.format(ip=host_ip),
                        headers=gn_headers,
                        ttl_seconds=48 * 3600,
                    )
                    if status == 200:
                        gn_data = json.loads(body)
                        classification = gn_data.get("classification", "unknown")
                        riot = bool(gn_data.get("riot", False))
                        noise = bool(gn_data.get("noise", False))
                        actor_name = gn_data.get("name", "Unknown")
                        is_benign = riot or classification == "benign"
                        self.db.upsert_entity(
                            entity_type="indicator",
                            canonical_name=cname,
                            source_id="greynoise-community",
                            attributes={
                                "greynoise_classification": classification,
                                "greynoise_riot": riot,
                                "greynoise_noise": noise,
                                "greynoise_name": actor_name,
                            },
                            is_benign_claim=is_benign,
                        )
                        notes.append(
                            f"Enriched {host_ip} via GreyNoise Community (classification={classification}, noise={noise}, riot={riot})"
                        )
                except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                    notes.append(f"GreyNoise lookup skipped: {exc}")

                # Optional AlienVault OTX lookup if OTX_API_KEY is present
                otx_key = os.environ.get("OTX_API_KEY", "").strip()
                if otx_key:
                    try:
                        status, body, _ = self.http.get_cached_or_fetch(
                            OTX_IPV4_URL.format(ip=host_ip),
                            headers={"X-OTX-API-KEY": otx_key},
                            ttl_seconds=48 * 3600,
                        )
                        if status == 200:
                            otx_data = json.loads(body)
                            pulse_count = otx_data.get("pulse_info", {}).get("count", 0)
                            asn = otx_data.get("asn", "")
                            self.db.upsert_entity(
                                entity_type="indicator",
                                canonical_name=cname,
                                source_id="alienvault-otx",
                                attributes={"otx_pulse_count": pulse_count, "asn": asn},
                            )
                            notes.append(f"Enriched {host_ip} via AlienVault OTX ({pulse_count} pulses)")
                    except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                        notes.append(f"OTX lookup skipped: {exc}")

            # Optional VirusTotal v3 lookup if VT_API_KEY is set
            vt_key = os.environ.get("VT_API_KEY", "").strip()
            if vt_key and host_ip:
                try:
                    status, body, _ = self.http.get_cached_or_fetch(
                        VT_V3_URL.format(endpoint="ip_addresses", value=host_ip),
                        headers={"x-apikey": vt_key},
                        ttl_seconds=7 * 86400,
                    )
                    if status == 200:
                        vt_attrs = json.loads(body).get("data", {}).get("attributes", {})
                        stats_vt = vt_attrs.get("last_analysis_stats", {})
                        mal_count = int(stats_vt.get("malicious", 0))
                        as_owner = vt_attrs.get("as_owner", "")
                        self.db.upsert_entity(
                            entity_type="indicator",
                            canonical_name=cname,
                            source_id="virustotal-v3",
                            attributes={
                                "vt_malicious_engines": mal_count,
                                "vt_as_owner": as_owner,
                            },
                            is_benign_claim=(mal_count == 0 and int(stats_vt.get("harmless", 0)) > 10),
                        )
                        notes.append(f"Enriched {host_ip} via VirusTotal v3 ({mal_count} malicious detections)")
                except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                    notes.append(f"VirusTotal lookup skipped: {exc}")

            # Zero-key passive infrastructure enrichment for public IPv4 indicators
            if host_ip and not host_ip.startswith("169.254.") and not check_warninglist(host_ip, "ipv4-addr"):
                self._enrich_ip_passive(entity["id"], cname, host_ip, notes)

            # Domain / URL host passive enrichment (Cloudflare DoH + crt.sh + RDAP)
            host_domain = self._extract_domain_from_indicator(cname, sub_type)
            if host_domain:
                self._enrich_domain_passive(entity["id"], cname, host_domain, notes)

            # BGPView ASN/Anonymizer + AbuseIPDB + Cloudflare Radar + URLScan + Historical Passive DNS
            try:
                from cti.threat_feeds import (
                    enrich_indicator_cloudflare_radar,
                    enrich_indicator_historical_pdns,
                    enrich_indicator_urlscan,
                    enrich_ip_asn_and_anonymizer,
                )

                if host_ip and not host_ip.startswith("169.254.") and not check_warninglist(host_ip, "ipv4-addr"):
                    enrich_ip_asn_and_anonymizer(self.db, self.http, entity["id"], cname, host_ip, notes)
                if host_ip or host_domain:
                    enrich_indicator_cloudflare_radar(self.db, self.http, entity["id"], cname, host_ip, host_domain, notes)
                    enrich_indicator_urlscan(self.db, self.http, cname, host_ip, host_domain, notes)
                    enrich_indicator_historical_pdns(self.db, self.http, cname, host_ip, host_domain, notes)
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                notes.append(f"Extended IP/PDNS enrichment skipped: {exc}")

            # File Hash enrichment (VirusTotal /files + MalwareBazaar get_info)
            if HASH_HEX_RE.fullmatch(cname):
                self._enrich_hash_passive(entity["id"], cname, notes)

        elif etype == "infrastructure":
            m_asn = re.search(r"\bAS(\d+)\b", cname, re.IGNORECASE)
            if m_asn:
                try:
                    from cti.threat_feeds import enrich_asn_cloudflare_radar

                    enrich_asn_cloudflare_radar(
                        self.db,
                        self.http,
                        entity["id"],
                        cname,
                        int(m_asn.group(1)),
                        notes,
                        entity_type="infrastructure",
                    )
                except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                    notes.append(f"Cloudflare Radar infrastructure enrichment skipped: {exc}")

        return notes

    def _ensure_enrichment_source(self, source_id: str) -> str:
        """Lazily register passive enrichment source metadata without altering baseline seeds."""
        meta = PASSIVE_ENRICHMENT_SOURCES.get(source_id)
        if not meta:
            return source_id
        name, rating, stype, url, rationale = meta
        return self.db.register_source(
            source_id=source_id,
            name=name,
            admiralty_reliability=rating,
            source_type=stype,
            url=url,
            reliability_rationale=rationale,
        )

    @staticmethod
    def _extract_domain_from_indicator(cname: str, sub_type: str) -> str:
        """Return a valid public hostname if indicator is a domain or URL, else ''."""
        if IPV4_RE.fullmatch(cname) or HASH_HEX_RE.fullmatch(cname):
            return ""
        cand = ""
        if "://" in cname:
            cand = (urlparse(cname).hostname or "").strip().lower().rstrip(".")
        elif sub_type in ("domain-name", "url", "") and DOMAIN_HOST_RE.fullmatch(cname.strip().lower().rstrip(".")):
            cand = cname.strip().lower().rstrip(".")
        if not cand or IPV4_RE.fullmatch(cand) or not DOMAIN_HOST_RE.fullmatch(cand):
            return ""
        return cand

    def _enrich_ip_passive(
        self, indicator_id: str, cname: str, host_ip: str, notes: List[str]
    ) -> None:
        """Enrich public IPv4 via keyless Shodan InternetDB and RDAP registry."""
        # 1. Shodan InternetDB (keyless: open ports, hostnames, CPEs, tags, banner CVEs)
        try:
            status, body, _ = self.http.get_cached_or_fetch(
                SHODAN_INTERNETDB_URL.format(ip=host_ip),
                headers={"Accept": "application/json"},
                ttl_seconds=24 * 3600,
            )
            if status == 200:
                sdata = json.loads(body)
                ports = list(sdata.get("ports") or [])
                hostnames = list(sdata.get("hostnames") or [])
                tags = list(sdata.get("tags") or [])
                cpes = list(sdata.get("cpes") or [])
                vulns = list(sdata.get("vulns") or [])
                sid = self._ensure_enrichment_source("shodan-internetdb")
                self.db.upsert_entity(
                    entity_type="indicator",
                    canonical_name=cname,
                    source_id=sid,
                    attributes={
                        "internetdb_ports": ports[:30],
                        "internetdb_hostnames": hostnames[:20],
                        "internetdb_tags": tags[:20],
                        "internetdb_cpes": cpes[:20],
                        "internetdb_cves": vulns[:30],
                    },
                )
                notes.append(
                    f"Enriched {host_ip} via Shodan InternetDB ({len(ports)} open port(s), {len(vulns)} banner CVE(s))"
                )
        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            notes.append(f"Shodan InternetDB lookup skipped: {exc}")

        # 2. RDAP IP Registry lookup (ASN, Netblock, Organization, Cloud Provider classification)
        try:
            status, body, _ = self.http.get_cached_or_fetch(
                RDAP_IP_URL.format(ip=host_ip),
                headers={"Accept": "application/rdap+json, application/json"},
                ttl_seconds=7 * 86400,
            )
            if status == 200:
                rdata = json.loads(body)
                org_name = str(rdata.get("name") or rdata.get("handle") or "").strip()
                country = str(rdata.get("country") or "").strip()
                cidr_list = rdata.get("cidr0_cidrs") or []
                asn_val = ""
                for ent in rdata.get("entities") or []:
                    vcard = ent.get("vcardArray")
                    if isinstance(vcard, list) and len(vcard) > 1:
                        for prop in vcard[1]:
                            if isinstance(prop, list) and prop[0] == "fn" and not org_name:
                                org_name = str(prop[-1]).strip()
                if org_name or country:
                    sid = self._ensure_enrichment_source("rdap-registry")
                    cloud_info = classify_hosting_provider_asn(org_name, asn_val)
                    cloud_tag = (
                        cloud_info.get("provider_category")
                        if isinstance(cloud_info, dict)
                        else str(cloud_info or "")
                    )
                    cloud_provider_name = (
                        cloud_info.get("normalized_provider_name")
                        if isinstance(cloud_info, dict)
                        else ""
                    )
                    self.db.upsert_entity(
                        entity_type="indicator",
                        canonical_name=cname,
                        source_id=sid,
                        attributes={
                            "rdap_network_name": org_name,
                            "rdap_country": country,
                            "rdap_cidr_count": len(cidr_list),
                            **({"rdap_cloud_classification": cloud_tag} if cloud_tag else {}),
                            **({"rdap_cloud_provider": cloud_provider_name} if cloud_provider_name else {}),
                        },
                    )
                    if org_name:
                        infra_name = org_name
                        infra_id, _ = self.db.upsert_entity(
                            entity_type="infrastructure",
                            canonical_name=infra_name,
                            sub_type=cloud_tag or "network-allocation",
                            source_id=sid,
                            description=f"RDAP network allocation '{org_name}' ({country or 'N/A'})",
                        )
                        self.db.upsert_relationship(
                            source_id=indicator_id,
                            relationship_type="HOSTED_ON",
                            target_id=infra_id,
                            evidence_source_id=sid,
                            epistemic_claim="REPORTED",
                            evidence_snippet=f"RDAP IP registration maps {host_ip} to network '{org_name}' ({country or 'N/A'}).",
                            evidence_grade=4,
                            source_reference=RDAP_IP_URL.format(ip=host_ip),
                        )
                    notes.append(f"Enriched {host_ip} via RDAP ({org_name or 'Unknown org'}, {country or 'N/A'})")
        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            notes.append(f"RDAP IP lookup skipped: {exc}")

    def _enrich_domain_passive(
        self, indicator_id: str, cname: str, host_domain: str, notes: List[str]
    ) -> None:
        """Enrich domain/URL indicators via Cloudflare DoH, crt.sh, and RDAP."""
        # 1. Cloudflare DNS-over-HTTPS (A record resolution -> links public IPv4s)
        try:
            status, body, _ = self.http.get_cached_or_fetch(
                CLOUDFLARE_DOH_URL.format(domain=quote_plus(host_domain), rtype="A"),
                headers={"Accept": "application/dns-json"},
                ttl_seconds=3600,
            )
            if status == 200:
                doh = json.loads(body)
                resolved_ips: List[str] = []
                for ans in doh.get("Answer") or []:
                    if int(ans.get("type", 0)) == 1:
                        ip_cand = str(ans.get("data", "")).strip()
                        canon_ip, _ = canonicalize_observable(ip_cand, "ipv4-addr")
                        if IPV4_RE.fullmatch(canon_ip) and not check_warninglist(canon_ip, "ipv4-addr"):
                            resolved_ips.append(canon_ip)
                if resolved_ips:
                    sid = self._ensure_enrichment_source("cloudflare-doh")
                    self.db.upsert_entity(
                        entity_type="indicator",
                        canonical_name=cname,
                        source_id=sid,
                        attributes={"doh_resolved_ipv4": resolved_ips[:15]},
                    )
                    for rip in resolved_ips[:5]:
                        rip_id, _ = self.db.upsert_entity(
                            entity_type="indicator",
                            canonical_name=rip,
                            sub_type="ipv4-addr",
                            source_id=sid,
                            description=f"Active DNS A-record resolution for {host_domain}",
                        )
                        self.db.upsert_relationship(
                            source_id=indicator_id,
                            relationship_type="COMMUNICATES_WITH",
                            target_id=rip_id,
                            evidence_source_id=sid,
                            epistemic_claim="REPORTED",
                            evidence_snippet=f"Cloudflare DoH resolved {host_domain} A record -> {rip}.",
                            evidence_grade=4,
                            source_reference=CLOUDFLARE_DOH_URL.format(domain=quote_plus(host_domain), rtype="A"),
                        )
                    notes.append(f"Resolved {host_domain} via Cloudflare DoH -> {', '.join(resolved_ips[:5])}")
        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            notes.append(f"Cloudflare DoH lookup skipped: {exc}")

        # 2. Certificate Transparency (crt.sh) — discover SANs & issuers (skip shared cloud root domains)
        if not check_warninglist(host_domain, "domain-name"):
            try:
                status, body, _ = self.http.get_cached_or_fetch(
                    CRTSH_DOMAIN_URL.format(domain=quote_plus(host_domain)),
                    headers={"Accept": "application/json"},
                    ttl_seconds=24 * 3600,
                )
                if status == 200 and body.strip().startswith("["):
                    certs = json.loads(body)
                    san_names: Set[str] = set()
                    issuers: Set[str] = set()
                    for c in certs[:50]:
                        for line in str(c.get("name_value") or "").splitlines():
                            clean = line.strip().lower().lstrip("*.")
                            if clean and DOMAIN_HOST_RE.fullmatch(clean):
                                san_names.add(clean)
                        iss = str(c.get("issuer_name") or "").strip()
                        if iss:
                            issuers.add(iss[:120])
                    if san_names or issuers:
                        sid = self._ensure_enrichment_source("crtsh-ct")
                        self.db.upsert_entity(
                            entity_type="indicator",
                            canonical_name=cname,
                            source_id=sid,
                            attributes={
                                "crtsh_cert_count": len(certs),
                                "crtsh_san_domains": sorted(san_names)[:25],
                                "crtsh_issuers": sorted(issuers)[:10],
                            },
                        )
                        notes.append(
                            f"Enriched {host_domain} via crt.sh ({len(certs)} cert entries, {len(san_names)} unique SAN(s))"
                        )
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                notes.append(f"crt.sh CT lookup skipped: {exc}")

        # 3. RDAP Domain Lookup
        try:
            status, body, _ = self.http.get_cached_or_fetch(
                RDAP_DOMAIN_URL.format(domain=quote_plus(host_domain)),
                headers={"Accept": "application/rdap+json, application/json"},
                ttl_seconds=7 * 86400,
            )
            if status == 200:
                ddata = json.loads(body)
                events = {ev.get("eventAction"): ev.get("eventDate") for ev in (ddata.get("events") or [])}
                registrar = ""
                for ent in ddata.get("entities") or []:
                    if "registrar" in (ent.get("roles") or []):
                        vcard = ent.get("vcardArray")
                        if isinstance(vcard, list) and len(vcard) > 1:
                            for prop in vcard[1]:
                                if isinstance(prop, list) and prop[0] == "fn":
                                    registrar = str(prop[-1]).strip()
                if events or registrar:
                    sid = self._ensure_enrichment_source("rdap-registry")
                    self.db.upsert_entity(
                        entity_type="indicator",
                        canonical_name=cname,
                        source_id=sid,
                        attributes={
                            "rdap_registrar": registrar,
                            "rdap_registered_at": events.get("registration"),
                            "rdap_expires_at": events.get("expiration"),
                        },
                    )
                    notes.append(f"Enriched {host_domain} via RDAP (Registrar: {registrar or 'N/A'})")
        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            notes.append(f"RDAP domain lookup skipped: {exc}")

        # 4. Live Email Authentication Posture (MX / SPF / DMARC via Cloudflare DoH)
        if not check_warninglist(host_domain, "domain-name"):
            try:
                email_auth = enrich_domain_email_auth(self.http, host_domain, ttl_seconds=3600)
                if (
                    email_auth["mx_records"]
                    or email_auth["spf_record"]
                    or email_auth["dmarc_record"]
                ):
                    sid = self._ensure_enrichment_source("cloudflare-doh")
                    tags_to_add = (
                        ["email-spoofing-risk"]
                        if email_auth["email_spoofing_risk"] == "HIGH" and email_auth["mx_records"]
                        else []
                    )
                    self.db.upsert_entity(
                        entity_type="indicator",
                        canonical_name=cname,
                        source_id=sid,
                        tags=tags_to_add,
                        attributes={"email_auth": email_auth},
                    )
                    notes.append(
                        f"Email auth for {host_domain}: MX={len(email_auth['mx_records'])}, "
                        f"SPF={email_auth['spf_policy']}, DMARC={email_auth['dmarc_policy']} "
                        f"(spoof_risk={email_auth['email_spoofing_risk']})"
                    )
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                notes.append(f"Email auth DoH lookup skipped: {exc}")

    def _enrich_hash_passive(self, indicator_id: str, file_hash: str, notes: List[str]) -> None:
        """Enrich MD5 / SHA-1 / SHA-256 indicators via VirusTotal v3 & MalwareBazaar."""
        vt_key = os.environ.get("VT_API_KEY", "").strip()
        if vt_key:
            try:
                status, body, _ = self.http.get_cached_or_fetch(
                    VT_V3_URL.format(endpoint="files", value=file_hash),
                    headers={"x-apikey": vt_key},
                    ttl_seconds=7 * 86400,
                )
                if status == 200:
                    vt_attrs = json.loads(body).get("data", {}).get("attributes", {})
                    stats_vt = vt_attrs.get("last_analysis_stats", {})
                    mal_count = int(stats_vt.get("malicious", 0))
                    label = (vt_attrs.get("popular_threat_classification") or {}).get("suggested_threat_label") or ""
                    self.db.upsert_entity(
                        entity_type="indicator",
                        canonical_name=file_hash,
                        source_id="virustotal-v3",
                        attributes={
                            "vt_malicious_engines": mal_count,
                            "vt_file_type": vt_attrs.get("type_description", ""),
                            **({"vt_threat_label": label} if label else {}),
                        },
                    )
                    notes.append(f"Enriched hash {file_hash[:16]}... via VirusTotal v3 ({mal_count} malicious)")
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                notes.append(f"VirusTotal file lookup skipped: {exc}")

        mb_key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
        if mb_key:
            try:
                headers = {"Auth-Key": mb_key}
                status, body, _ = self.http.get_cached_or_fetch(
                    MALWAREBAZAAR_API_URL,
                    method="POST",
                    data_payload={"query": "get_info", "hash": file_hash},
                    headers=headers,
                    ttl_seconds=24 * 3600,
                )
                if status == 200:
                    mb_data = json.loads(body)
                    if mb_data.get("query_status") == "ok" and mb_data.get("data"):
                        sample = mb_data["data"][0]
                        sig = str(sample.get("signature") or "").strip()
                        sid = self._ensure_enrichment_source("abusech-malwarebazaar")
                        self.db.upsert_entity(
                            entity_type="indicator",
                            canonical_name=file_hash,
                            source_id=sid,
                            attributes={
                                "mb_signature": sig,
                                "mb_file_type": sample.get("file_type", ""),
                                "mb_tags": sample.get("tags") or [],
                            },
                        )
                        if sig:
                            mw_id, _ = self.db.upsert_entity(
                                entity_type="malware",
                                canonical_name=sig,
                                source_id=sid,
                                description=f"Malware family identified by MalwareBazaar for sample {file_hash[:16]}...",
                            )
                            self.db.upsert_relationship(
                                source_id=indicator_id,
                                relationship_type="INDICATES",
                                target_id=mw_id,
                                evidence_source_id=sid,
                                epistemic_claim="REPORTED",
                                evidence_snippet=f"MalwareBazaar sample {file_hash[:16]}... tagged with signature '{sig}'.",
                                evidence_grade=4,
                            )
                        notes.append(f"Enriched hash {file_hash[:16]}... via MalwareBazaar (signature={sig or 'None'})")
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                notes.append(f"MalwareBazaar lookup skipped: {exc}")

    def sync_threatbook_agentic_feeds(
        self,
        *,
        ttl_seconds: int = 1800,
        force_refresh: bool = False,
        sync_legacy_table: bool = False,
    ) -> Dict[str, Any]:
        """
        Fetch and synchronize real-time ThreatBook AI agentic offensive tool IOC feeds
        (`ARTEX.txt` and `CSAI.txt`) into CTIGraphDB (and optional legacy `indicators` table).
        Lazily registers source provenance without altering baseline seed invariants.
        """
        now_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        total_new_indicators = 0
        total_relationships = 0
        feeds_summary: Dict[str, Any] = {}
        notes: List[str] = []

        has_legacy_indicators = bool(
            self.db.conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='indicators'"
            ).fetchone()
        )

        for source_id, cfg in THREATBOOK_AGENTIC_FEEDS.items():
            tool_name = str(cfg["tool_name"])
            feed_url = str(cfg["url"])

            self.db.register_source(
                source_id=source_id,
                name=str(cfg["source_name"]),
                admiralty_reliability=str(cfg["admiralty_rating"]),
                source_type="threat-feed",
                url=feed_url,
                reliability_rationale=str(cfg["rationale"]),
            )

            existing_tool = self.db.find_entity(tool_name)
            tool_attrs_prev: Dict[str, Any] = {}
            if existing_tool:
                try:
                    tool_attrs_prev = json.loads(existing_tool.get("attributes_json") or "{}")
                except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError):
                    tool_attrs_prev = {}

            feed_stat: Dict[str, Any] = {
                "source_id": source_id,
                "tool_name": tool_name,
                "url": feed_url,
                "status": "SKIPPED",
                "from_cache": False,
                "last_updated_utc": tool_attrs_prev.get("last_feed_updated"),
                "raw_endpoints": 0,
                "unique_ips": 0,
                "new_indicators": 0,
                "relationships_synced": 0,
            }

            try:
                res = self.http.get_cached_or_fetch(
                    feed_url,
                    headers={"Accept": "text/plain"},
                    ttl_seconds=ttl_seconds,
                    force_refresh=force_refresh,
                    source_id=source_id,
                    timeout=8.0,
                    max_retries=0,
                )
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                feed_stat["status"] = "ERROR"
                feed_stat["error"] = str(exc)
                notes.append(f"{cfg['source_name']}: {exc}")
                feeds_summary[source_id] = feed_stat
                continue

            status_code = int(getattr(res, "status_code", res[0]))
            body_text = str(getattr(res, "text", res[1]) or "")
            from_cache = bool(getattr(res, "from_cache", res[2]))
            is_304 = bool(getattr(res, "is_304", False) or status_code == 304)
            err_msg = getattr(res, "error", None)
            feed_stat["from_cache"] = from_cache

            if status_code == 0 or (status_code not in (200, 304)):
                feed_stat["status"] = "UNAVAILABLE" if status_code == 0 else f"HTTP_{status_code}"
                if err_msg:
                    feed_stat["error"] = err_msg
                notes.append(f"{cfg['source_name']}: {err_msg or f'HTTP {status_code}'}")
                feeds_summary[source_id] = feed_stat
                if status_code == 0:
                    # Same origin (threatbook.io) is unreachable/offline; skip redundant rate-limit wait for remaining feeds
                    break
                continue

            digest = hashlib.sha256(body_text.encode("utf-8", errors="replace")).hexdigest()
            if not force_refresh and (
                is_304 or (tool_attrs_prev.get("last_feed_sha256") == digest and int(tool_attrs_prev.get("active_ioc_count") or 0) > 0)
            ):
                self.http.record_source_sync_completed(source_id)
                feed_stat["status"] = "UNCHANGED"
                feed_stat["unique_ips"] = int(tool_attrs_prev.get("active_ioc_count") or 0)
                feed_stat["raw_endpoints"] = int(tool_attrs_prev.get("endpoint_count") or 0)
                feeds_summary[source_id] = feed_stat
                continue

            parsed = parse_threatbook_agentic_feed(body_text)
            grouped_ips: Dict[str, List[int]] = parsed["grouped_ips"]
            top_ports = parsed["top_ports"]
            feed_updated_utc = parsed["last_updated_utc"]

            obs_ts = None
            if feed_updated_utc:
                ts_info = parse_and_validate_timestamp(feed_updated_utc)
                if ts_info.get("is_valid") and not ts_info.get("is_future"):
                    obs_ts = str(ts_info["normalized_utc"])

            sample_endpoints = [
                f"{ip}:{ports[0]}" if ports else ip
                for ip, ports in list(grouped_ips.items())[:15]
            ]

            tool_id, _ = self.db.upsert_entity(
                entity_type="tool",
                canonical_name=tool_name,
                sub_type="ai-offensive-agent",
                source_id=source_id,
                description=str(cfg["tool_description"]),
                aliases=list(cfg["tool_aliases"]),
                tags=list(cfg["tags"]),
                observed_at=obs_ts,
                evidence_reference=feed_url,
                attributes={
                    "agentic_category": "ai-offensive-agent",
                    "feed_source": source_id,
                    "feed_url": feed_url,
                    "last_feed_sha256": digest,
                    "last_feed_updated": feed_updated_utc or now_utc,
                    "active_ioc_count": len(grouped_ips),
                    "endpoint_count": parsed["raw_endpoint_count"],
                    "top_ports": top_ports[:15],
                    "sample_endpoints": sample_endpoints,
                },
            )

            new_iocs_for_feed = 0
            rels_for_feed = 0
            for ip_addr, ports in grouped_ips.items():
                ep_samples = [f"{ip_addr}:{p}" for p in ports[:10]] or [ip_addr]
                ioc_id, is_new = self.db.upsert_entity(
                    entity_type="indicator",
                    canonical_name=ip_addr,
                    sub_type="ipv4-addr",
                    source_id=source_id,
                    description=f"{tool_name} autonomous AI offensive agent endpoint ({', '.join(ep_samples)})",
                    tags=list(cfg["tags"]),
                    observed_at=obs_ts,
                    evidence_reference=feed_url,
                    attributes={
                        "agentic_tool": tool_name,
                        "agentic_c2_ports": ports[:30],
                        "agentic_endpoints": ep_samples,
                        "feed_last_updated": feed_updated_utc or "",
                        "ioc_tier": "bulk_ephemeral",
                        "ttl_days": 30,
                        "lifecycle_state": "active",
                    },
                )
                if is_new:
                    new_iocs_for_feed += 1

                _, rel_is_new = self.db.upsert_relationship(
                    source_id=ioc_id,
                    relationship_type="INDICATES",
                    target_id=tool_id,
                    evidence_source_id=source_id,
                    epistemic_claim="REPORTED",
                    evidence_snippet=(
                        f"{cfg['source_name']} lists {', '.join(ep_samples)} as an active "
                        f"{tool_name} endpoint (updated {feed_updated_utc or 'recent'})."
                    ),
                    evidence_grade=4,
                    observed_at=obs_ts,
                    source_reference=feed_url,
                )
                if rel_is_new:
                    rels_for_feed += 1

                if sync_legacy_table and has_legacy_indicators:
                    ip_hash = hashlib.sha256(ip_addr.encode("utf-8")).hexdigest()
                    self.db.conn.execute(
                        """
                        INSERT INTO indicators (
                            indicator_hash, indicator_value, original_value, indicator_type,
                            source, sources_json, threat_type, tags, mitre_techniques,
                            cloud_providers, confidence, first_observed_at, last_observed_at,
                            first_seen_at, last_seen_at, last_collected_at
                        ) VALUES (?, ?, ?, 'ipv4-addr', ?, ?, 'agentic-offensive-c2', ?, '[]', '["Multi-Cloud"]', 'high', ?, ?, ?, ?, ?)
                        ON CONFLICT(indicator_hash) DO UPDATE SET
                            last_seen_at = excluded.last_seen_at,
                            last_collected_at = excluded.last_collected_at
                        """,
                        (
                            ip_hash,
                            ip_addr,
                            ep_samples[0],
                            cfg["source_name"],
                            json.dumps([cfg["source_name"]]),
                            json.dumps(list(cfg["tags"])),
                            obs_ts,
                            obs_ts,
                            now_utc,
                            now_utc,
                            now_utc,
                        ),
                    )

            if sync_legacy_table and has_legacy_indicators:
                self.db.conn.commit()

            self.http.record_source_sync_completed(source_id)
            total_new_indicators += new_iocs_for_feed
            total_relationships += rels_for_feed
            feed_stat.update(
                {
                    "status": "SYNCED",
                    "last_updated_utc": feed_updated_utc or now_utc,
                    "raw_endpoints": parsed["raw_endpoint_count"],
                    "unique_ips": len(grouped_ips),
                    "new_indicators": new_iocs_for_feed,
                    "relationships_synced": rels_for_feed,
                    "top_ports": top_ports[:10],
                }
            )
            feeds_summary[source_id] = feed_stat

        return {
            "total_new_indicators": total_new_indicators,
            "total_relationships_synced": total_relationships,
            "feeds": feeds_summary,
            "notes": notes,
        }

    def sync_extended_threat_feeds(
        self,
        categories: Optional[Sequence[str]] = None,
        *,
        ttl_seconds: int = 3600,
        force_refresh: bool = False,
    ) -> Dict[str, Any]:
        """Synchronize Tor/FireHOL, URLhaus/OpenPhish/PhishStats, SSLBL/C2/Ransomware, and MISP."""
        from cti.threat_feeds import sync_extended_threat_feeds as _sync_ext

        return _sync_ext(
            self.db,
            self.http,
            categories=categories,
            ttl_seconds=ttl_seconds,
            force_refresh=force_refresh,
        )


def parse_threatbook_agentic_feed(raw_text: str) -> Dict[str, Any]:
    """
    Parse ThreatBook plain-text AI agentic C2 feeds (`ARTEX.txt` / `CSAI.txt`).
    Extracts `# Last updated: YYYY-MM-DD HH:MM:SS`, validates & canonicalizes public IPv4s,
    skips warninglist/private/malformed entries, and groups ports per IPv4.
    """
    last_updated_utc: Optional[str] = None
    grouped: Dict[str, Set[int]] = {}
    port_freq: Dict[int, int] = {}
    raw_endpoint_count = 0

    for raw_line in str(raw_text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("#"):
            m = re.search(r"Last\s+updated:\s*(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})", line, re.IGNORECASE)
            if m:
                last_updated_utc = f"{m.group(1)}T{m.group(2)}Z"
            continue

        host_part = line
        port_num: Optional[int] = None
        if ":" in line and line.count(":") == 1:
            h, p = line.split(":", 1)
            host_part = h.strip()
            try:
                p_val = int(p.strip())
                if 1 <= p_val <= 65535:
                    port_num = p_val
            except ValueError:
                port_num = None

        canon_ip, _ = canonicalize_observable(host_part, "ipv4-addr")
        if not IPV4_RE.fullmatch(canon_ip):
            continue
        ip_obj = ipaddress.ip_address(canon_ip)
        if ip_obj.is_link_local or ip_obj.is_loopback or ip_obj.is_multicast or check_warninglist(canon_ip, "ipv4-addr"):
            continue

        raw_endpoint_count += 1
        bucket = grouped.setdefault(canon_ip, set())
        if port_num is not None:
            bucket.add(port_num)
            port_freq[port_num] = port_freq.get(port_num, 0) + 1

    grouped_sorted = {ip: sorted(ports) for ip, ports in grouped.items()}
    top_ports = [
        {"port": port, "count": cnt}
        for port, cnt in sorted(port_freq.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    return {
        "last_updated_utc": last_updated_utc,
        "grouped_ips": grouped_sorted,
        "raw_endpoint_count": raw_endpoint_count,
        "top_ports": top_ports,
    }


def summarize_agentic_tool_monitoring(graph_db: CTIGraphDB) -> Dict[str, Any]:
    """
    Summarize tracked AI agentic offensive tools (`ARTEX`, `Cyberstrike AI`) and check
    for any cross-telemetry overlaps with cloud sign-ins, CloudTrail, or non-ThreatBook IOCs.
    """
    tool_rows = graph_db.conn.execute(
        """
        SELECT * FROM entities
        WHERE entity_type = 'tool'
          AND (
            LOWER(sub_type) = 'ai-offensive-agent'
            OR LOWER(canonical_name) IN ('artex', 'cyberstrike ai', 'cyberstrike', 'csai')
          )
        ORDER BY canonical_name ASC
        """
    ).fetchall()

    tools_report: List[Dict[str, Any]] = []
    all_overlaps: List[Dict[str, Any]] = []
    seen_overlap_ips: Set[str] = set()

    for trow in tool_rows:
        td = dict(trow)
        tid = str(td["id"])
        attrs: Dict[str, Any] = {}
        try:
            attrs = json.loads(td.get("attributes_json") or "{}")
        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError):
            attrs = {}

        # Linked indicator entities via INDICATES -> tool
        linked_inds = graph_db.conn.execute(
            """
            SELECT e.id, e.canonical_name, e.sub_type, e.confidence_score, e.attributes_json,
                   r.last_observed_at, r.last_seen_at
            FROM relationships r
            JOIN entities e ON r.source_id = e.id
            WHERE r.target_id = ? AND r.relationship_type = 'INDICATES' AND e.entity_type = 'indicator'
            ORDER BY r.last_seen_at DESC, e.canonical_name ASC
            """,
            (tid,),
        ).fetchall()

        port_counts: Dict[int, int] = {}
        samples: List[str] = []
        linked_ip_ids: List[str] = []
        for ir in linked_inds:
            linked_ip_ids.append(str(ir["id"]))
            try:
                iattrs = json.loads(ir["attributes_json"] or "{}")
            except (json.JSONDecodeError, TypeError, ValueError):
                iattrs = {}
            ports = iattrs.get("agentic_c2_ports") or []
            for p in ports:
                try:
                    pi = int(p)
                    port_counts[pi] = port_counts.get(pi, 0) + 1
                except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError):
                    pass
            if len(samples) < 10:
                if ports:
                    samples.append(f"{ir['canonical_name']}:{ports[0]}")
                else:
                    samples.append(str(ir["canonical_name"]))

        # Check overlap with non-ThreatBook telemetry (CloudTrail, Entra sign-in, other feeds/actors)
        if linked_ip_ids:
            # Query in bounded chunks of 400 IDs to stay well below SQLITE_MAX_VARIABLE_NUMBER
            for idx in range(0, len(linked_ip_ids), 400):
                chunk = linked_ip_ids[idx : idx + 400]
                ph = ",".join("?" for _ in chunk)
                ov_rows = graph_db.conn.execute(
                    f"""
                    SELECT DISTINCT
                        e_ip.canonical_name AS ip_address,
                        r.relationship_type,
                        CASE WHEN r.source_id = e_ip.id THEN e_other2.canonical_name ELSE e_other1.canonical_name END AS related_entity,
                        CASE WHEN r.source_id = e_ip.id THEN e_other2.entity_type ELSE e_other1.entity_type END AS related_type,
                        re.source_id AS evidence_source
                    FROM relationships r
                    JOIN entities e_ip ON (e_ip.id = r.source_id OR e_ip.id = r.target_id)
                    JOIN entities e_other1 ON e_other1.id = r.source_id
                    JOIN entities e_other2 ON e_other2.id = r.target_id
                    LEFT JOIN relationship_evidence re ON re.relationship_id = r.id
                    WHERE e_ip.id IN ({ph})
                      AND r.target_id != ?
                      AND COALESCE(re.source_id, '') NOT IN ('threatbook-artex', 'threatbook-csai')
                    LIMIT 50
                    """,
                    (*chunk, tid),
                ).fetchall()
                for ov in ov_rows:
                    ip_val = str(ov["ip_address"])
                    if ip_val not in seen_overlap_ips:
                        seen_overlap_ips.add(ip_val)
                    all_overlaps.append(
                        {
                            "tool": td["canonical_name"],
                            "ip_address": ip_val,
                            "relationship_type": ov["relationship_type"],
                            "related_entity": ov["related_entity"],
                            "related_type": ov["related_type"],
                            "evidence_source": ov["evidence_source"] or "unknown",
                        }
                    )

        top_ports = [
            {"port": p, "count": c}
            for p, c in sorted(port_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
        ] or (attrs.get("top_ports") or [])[:10]

        tools_report.append(
            {
                "id": tid,
                "canonical_name": td["canonical_name"],
                "feed_source": attrs.get("feed_source") or "",
                "feed_url": attrs.get("feed_url") or "",
                "last_feed_updated": attrs.get("last_feed_updated") or td.get("last_seen_at") or "",
                "active_ip_count": len(linked_inds) or int(attrs.get("active_ioc_count") or 0),
                "endpoint_count": int(attrs.get("endpoint_count") or len(linked_inds)),
                "top_ports": top_ports,
                "sample_endpoints": samples or (attrs.get("sample_endpoints") or [])[:10],
            }
        )

    ext_overlaps: Dict[str, Any] = {"cloud_indicator_overlap_count": 0, "overlaps": []}
    try:
        from cti.threat_feeds import summarize_extended_threat_overlaps

        ext_overlaps = summarize_extended_threat_overlaps(graph_db)
    except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError):
        pass

    return {
        "tracked_tools": tools_report,
        "total_active_agentic_ips": sum(int(t["active_ip_count"]) for t in tools_report),
        "cloud_and_network_overlaps": all_overlaps,
        "extended_cloud_threat_overlaps": ext_overlaps,
    }
