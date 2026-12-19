"""
Intelligence Domain Classification, Independent Ingestion & Dedicated Per-Domain Analysis
=========================================================================================
Organizes Horus-Intel's threat feeds, research advisories, CVEs, indicators, and telemetry
into clean analytical domains while keeping a single unified SQLite graph for cross-domain
pivoting when needed:

  1. `cve`          — CVE & Vulnerability Intelligence (KEV, CIRCL v5, NVD, Zero Wire, EPSS, Nuclei)
  2. `cloud`        — Cloud & Kubernetes Security Intelligence (Wiz, Datadog, AWS/Azure/GCP/K8s)
  3. `email`        — Email Security, BEC & Messaging Threats (Proofpoint, Cofense, M365 advisories)
  4. `phishing`     — Phishing Attacks, AiTM & Malicious URLs (OpenPhish, PhishStats, URLhaus)
  5. `network`      — Network Security, BGP/RPKI Routing, Botnets & C2 Infra (Tor, FireHOL, Radar, SSLBL, C2, ThreatFox, Ransomware, MISP)
  6. `ai`           — AI Security, Agentic Offensive Tools & LLM/MCP Threats (ThreatBook ARTEX/CSAI, OWASP GenAI, Embrace The Red, Trail of Bits)
  7. `supply-chain` — Software Supply Chain Attacks & Package Ecosystems (SafeDep, OSV.dev, GHSA, CI/CD)

Classification uses a hybrid model:
  - Dedicated feeds map 1-to-1 to their canonical primary domain.
  - Multi-topic advisories (Microsoft, Mandiant, Unit 42, Talos, CISA, CERT-EU, Wiz, Datadog,
    Trail of Bits, SafeDep) are also automatically tagged by content into matching domains.
"""

from __future__ import annotations

import datetime as dt
import json
import requests
import re
import sqlite3
from collections import Counter
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from cti.database import CTIGraphDB, normalize_source_id
from cti.http_client import CachedHttpClient

DOMAIN_ORDER: Tuple[str, ...] = (
    "cve",
    "cloud",
    "email",
    "phishing",
    "network",
    "ai",
    "supply-chain",
)

INTEL_DOMAINS: Dict[str, Dict[str, Any]] = {
    "cve": {
        "title": "CVE & Vulnerability Intelligence",
        "short_label": "CVE",
        "description": "CISA KEV, CIRCL CVE v5, NVD v2, Cloudflare Zero Wire, EPSS scores, OSV/GHSA reviewed CVEs, MSRC, Red Hat, and Nuclei PoCs.",
        "primary_sources": (
            "cisa-kev",
            "circl-cve-v5",
            "nvd-api",
            "cloudflare-zero-wire",
            "first-epss",
            "nuclei-poc-tracker",
            "enisa-euvd",
            "poc-in-github",
            "msrc-updates",
            "redhat-security-data",
            "osv-dev",
            "github-advisory",
        ),
    },
    "cloud": {
        "title": "Cloud & Kubernetes Security Intelligence",
        "short_label": "Cloud Intel",
        "description": "AWS, Azure/Entra, GCP, and Kubernetes identity/control-plane security research and posture telemetry.",
        "primary_sources": (
            "wiz-rss",
            "datadog-rss",
            "aws-security-bulletins",
            "gcp-security-bulletins",
            "cloud-provider-ip-ranges",
            "k8s-cve-feed",
            "aws-cloudtrail",
            "azure-activity",
            "cloud-posture",
            "entra-audit",
            "entra-oauth",
            "entra-signin",
            "gcp-audit",
            "k8s-audit",
            "cloud-knowledge-base",
        ),
    },
    "email": {
        "title": "Email Security, BEC & Messaging Threats",
        "short_label": "Email Security",
        "description": "Business Email Compromise (BEC/VEC), DMARC/SPF/DKIM abuse, OAuth/mailbox rules, and malicious messaging campaigns.",
        "primary_sources": (
            "proofpoint-rss",
            "cofense-rss",
            "sublime-rss",
            "dfir-report-rss",
            "huntress-rss",
        ),
    },
    "phishing": {
        "title": "Phishing Attacks, AiTM & Malicious URLs",
        "short_label": "Phishing Attacks",
        "description": "Active credential-harvesting URLs, Adversary-in-the-Middle (AiTM) kits, spoofed brand lures, and payload URL feeds.",
        "primary_sources": (
            "openphish",
            "phishstats",
            "cert-pl",
            "abusech-urlhaus",
        ),
    },
    "network": {
        "title": "Network Security, Routing, Botnets & C2",
        "short_label": "Network Security",
        "description": "Tor exits, FireHOL & Spamhaus DROP netblocks, Cloudflare Radar BGP/RPKI routing events, Feodo/SSLBL/C2 trackers, ThreatFox, and Ransomware.",
        "primary_sources": (
            "tor-exit-list",
            "firehol-level1",
            "spamhaus-drop",
            "emerging-threats",
            "cloudflare-radar",
            "sans-isc",
            "sans-isc-diary",
            "abusech-feodo",
            "abusech-sslbl",
            "c2-trackers",
            "abusech-threatfox",
            "abusech-bazaar",
            "ransomware-live",
            "misp-osint-feed",
            "malpedia",
            "etda-threat-groups",
            "greynoise-community",
            "alienvault-otx",
            "virustotal-v3",
            "local-dns-rdap",
            "talos-rss",
            "unit42-rss",
            "mandiant-rss",
            "microsoft-rss",
            "cisa-advisories",
            "certeu-rss",
            "dfir-report-rss",
            "huntress-rss",
        ),
    },
    "ai": {
        "title": "AI Security, Agentic Offensive Tools & LLM/MCP Threats",
        "short_label": "AI Security",
        "description": "Autonomous AI offensive frameworks (ARTEX, Cyberstrike AI), prompt injection, MCP/tool hijacking, MITRE ATLAS, and GenAI risks.",
        "primary_sources": (
            "threatbook-artex",
            "threatbook-csai",
            "owasp-genai-rss",
            "embracethered-rss",
            "trailofbits-rss",
            "mitre-atlas",
            "osv-ai-ecosystem",
        ),
    },
    "supply-chain": {
        "title": "Software Supply Chain Attacks & Package Ecosystems",
        "short_label": "Supply Chain",
        "description": "Malicious npm/PyPI/Go/Maven packages, CI/CD workflow compromises, typosquatting, SafeDep research, OpenSSF Malicious Packages, and GHSA malware advisories.",
        "primary_sources": (
            "safedep-rss",
            "ghsa-malware",
            "openssf-malicious-packages",
            "deps-dev",
        ),
    },
}

DOMAIN_ALIASES: Dict[str, str] = {
    "cve": "cve",
    "cves": "cve",
    "vuln": "cve",
    "vulns": "cve",
    "vulnerability": "cve",
    "vulnerabilities": "cve",
    "cloud": "cloud",
    "cloud-intel": "cloud",
    "cloud_intel": "cloud",
    "cloud-security": "cloud",
    "cloud_security": "cloud",
    "k8s": "cloud",
    "kubernetes": "cloud",
    "email": "email",
    "email-security": "email",
    "email_security": "email",
    "bec": "email",
    "messaging": "email",
    "phishing": "phishing",
    "phishing-attacks": "phishing",
    "phishing_attacks": "phishing",
    "phish": "phishing",
    "aitm": "phishing",
    "network": "network",
    "network-security": "network",
    "network_security": "network",
    "netsec": "network",
    "routing": "network",
    "bgp": "network",
    "c2": "network",
    "malware": "network",
    "anonymizers": "network",
    "ransomware": "network",
    "ai": "ai",
    "ai-security": "ai",
    "ai_security": "ai",
    "llm": "ai",
    "genai": "ai",
    "agentic": "ai",
    "supply-chain": "supply-chain",
    "supply_chain": "supply-chain",
    "supplychain": "supply-chain",
    "supply-chain-attacks": "supply-chain",
    "supplychain-attacks": "supply-chain",
    "packages": "supply-chain",
    "oss": "supply-chain",
}

SOURCE_PRIMARY_DOMAIN: Dict[str, str] = {
    src: dom
    for dom, meta in INTEL_DOMAINS.items()
    for src in meta["primary_sources"]
}

# Research/advisory sources that legitimately span multiple security domains
MULTI_TOPIC_SOURCES: frozenset[str] = frozenset({
    "mandiant-rss",
    "unit42-rss",
    "microsoft-rss",
    "talos-rss",
    "cisa-advisories",
    "certeu-rss",
    "wiz-rss",
    "datadog-rss",
    "trailofbits-rss",
    "safedep-rss",
    "proofpoint-rss",
    "cofense-rss",
    "sublime-rss",
    "dfir-report-rss",
    "huntress-rss",
    "gcp-security-bulletins",
})

# Specialized multi-topic sources whose primary domain always remains attached
SPECIALIZED_MULTI_TOPIC_SOURCES: frozenset[str] = frozenset({
    "wiz-rss",
    "datadog-rss",
    "safedep-rss",
    "proofpoint-rss",
    "cofense-rss",
    "sublime-rss",
    "gcp-security-bulletins",
})

DOMAIN_CONTENT_PATTERNS: Dict[str, re.Pattern[str]] = {
    "cve": re.compile(
        r"\b(?:cve-\d{4}-\d{4,}|cvss|cisa kev|zero[- ]day|epss|exploitability|patch tuesday)\b",
        re.IGNORECASE,
    ),
    "cloud": re.compile(
        r"\b(?:aws|amazon web services|azure|entra\s*id|gcp|google cloud|kubernetes|k8s|eks|gke|aks|"
        r"iam role|cloudtrail|s3 bucket|lambda|ec2|ecs|fargate|terraform|imds|workload identity|cloud posture)\b",
        re.IGNORECASE,
    ),
    "email": re.compile(
        r"\b(?:bec|business email compromise|vendor email compromise|dmarc|spf\b|dkim|smtp|bimi|"
        r"exchange online|microsoft 365|m365|office 365|o365|inbox rule|mailbox|mimecast|proofpoint|cofense|"
        r"webmail|roundcube|zimbra|outlook|imap|pop3|mail server|sender policy|"
        r"email gateway|spoof(?:ed)? email|spoof(?:ed)? domain|malicious attachment|html smuggling|invoice fraud|wire transfer|qr code email)\b",
        re.IGNORECASE,
    ),
    "phishing": re.compile(
        r"\b(?:phish(?:ing)?|smishing|vishing|aitm|adversary[- ]in[- ]the[- ]middle|evilginx|tycoon\s*2fa|"
        r"credential harvest(?:ing)?|fake login|spoofed portal|consent phishing|oauth phishing|quishing)\b",
        re.IGNORECASE,
    ),
    "network": re.compile(
        r"\b(?:bgp hijack|route leak|rpki|asn\b|autonomous system|botnet|cobalt strike|sliver c2|"
        r"c2 server|command[- ]and[- ]control|tor exit|ddos|sslbl|ja3|ransomware|firewall|vpn appliance|dns tunneling)\b",
        re.IGNORECASE,
    ),
    "ai": re.compile(
        r"\b(?:prompt injection|jailbreak|llm|large language model|genai|generative ai|agentic|"
        r"agent[- ]framework|coding agent|ai coding|"
        r"model context protocol|mcp server|ai agent|copilot|rag poisoning|model weights|huggingface|artex|cyberstrike)\b",
        re.IGNORECASE,
    ),
    "supply-chain": re.compile(
        r"\b(?:supply[- ]chain|npm\b|pypi\b|pip install|rubygems|crates\.io|maven|nuget|github actions|"
        r"ci/cd|dependency confusion|typosquatting|malicious package|lockfile|sbom|shai-hulud|xz utils)\b",
        re.IGNORECASE,
    ),
}

_URL_RE = re.compile(r"https?://[^\s)\"'>]+", re.IGNORECASE)

# Enforced allowlist of vetted CTI feed & security research hostnames (HTTPS-only)
TRUSTED_FEED_HOSTS: frozenset[str] = frozenset({
    "access.redhat.com",
    "api.abuseipdb.com",
    "api.bgpview.io",
    "api.cloudflare.com",
    "api.deps.dev",
    "api.first.org",
    "api.github.com",
    "api.greynoise.io",
    "api.mnemonic.no",
    "api.msrc.microsoft.com",
    "api.osv.dev",
    "api.ransomware.live",
    "api.securitytrails.com",
    "api.vulncheck.com",
    "apt.etda.or.th",
    "atlas.mitre.org",
    "attack.mitre.org",
    "aws.amazon.com",
    "bazaar.abuse.ch",
    "bgpview.io",
    "blog.talosintelligence.com",
    "blog.trailofbits.com",
    "cert.europa.eu",
    "check.torproject.org",
    "cloud.google.com",
    "cloudblog.withgoogle.com",
    "cloudflare-dns.com",
    "cofense.com",
    "crt.sh",
    "cve.circl.lu",
    "deps.dev",
    "docs.cloud.google.com",
    "embracethered.com",
    "euvdservices.enisa.europa.eu",
    "feodotracker.abuse.ch",
    "genai.owasp.org",
    "github.com",
    "hole.cert.pl",
    "internetdb.shodan.io",
    "ip-ranges.amazonaws.com",
    "iplists.firehol.org",
    "isc.sans.edu",
    "kubernetes.io",
    "mb-api.abuse.ch",
    "nvd.nist.gov",
    "openphish.com",
    "osv.dev",
    "osv-vulnerabilities.storage.googleapis.com",
    "otx.alienvault.com",
    "phishstats.info",
    "radar.cloudflare.com",
    "raw.githubusercontent.com",
    "rdap.arin.net",
    "rdap.org",
    "rules.emergingthreats.net",
    "safedep.io",
    "securitylabs.datadoghq.com",
    "securitytrails.com",
    "services.nvd.nist.gov",
    "sslbl.abuse.ch",
    "stat.ripe.net",
    "sublime.security",
    "thedfirreport.com",
    "threatbook.io",
    "threatfox-api.abuse.ch",
    "threatfox.abuse.ch",
    "tranco-list.eu",
    "unit42.paloaltonetworks.com",
    "urlhaus-api.abuse.ch",
    "urlhaus.abuse.ch",
    "urlscan.io",
    "vulncheck.com",
    "vulnerability.circl.lu",
    "www.abuseipdb.com",
    "www.circl.lu",
    "www.cisa.gov",
    "www.cloudflare.com",
    "www.gstatic.com",
    "www.huntress.com",
    "www.microsoft.com",
    "www.ox.security",
    "www.proofpoint.com",
    "www.ransomware.live",
    "www.spamhaus.org",
    "www.virustotal.com",
    "www.wiz.io",
})


def validate_trusted_feed_url(url: str) -> Tuple[bool, str]:
    """Verify a feed/source URL uses HTTPS and targets a vetted `TRUSTED_FEED_HOSTS` domain."""
    raw = str(url or "").strip()
    if not raw:
        return False, "Empty feed URL"
    parsed = urlparse(raw)
    if parsed.scheme.lower() != "https":
        return False, f"Untrusted URL scheme '{parsed.scheme}'; HTTPS required for {raw}"
    host = (parsed.hostname or "").lower()
    if not host or host not in TRUSTED_FEED_HOSTS:
        return False, f"Untrusted feed host '{host or '<missing>'}' in {raw}"
    return True, ""


def normalize_domain_id(raw: str) -> Optional[str]:
    """Normalize a user-supplied domain string or alias into a canonical domain ID."""
    key = str(raw or "").strip().lower().replace("_", "-")
    if not key:
        return None
    if key in INTEL_DOMAINS:
        return key
    return DOMAIN_ALIASES.get(key)


def parse_domain_list(raw: Optional[str], *, allow_all: bool = True) -> List[str]:
    """Parse `'all'` or a comma-separated domain list into deduplicated canonical domain IDs."""
    text = str(raw or "").strip()
    if not text:
        return list(DOMAIN_ORDER) if allow_all else []
    tokens = [t.strip() for t in text.split(",") if t.strip()]
    out: List[str] = []
    for tok in tokens:
        low = tok.lower()
        if low == "all":
            if not allow_all:
                raise ValueError(
                    f"'all' is not valid here; choose from: {', '.join(DOMAIN_ORDER)}"
                )
            return list(DOMAIN_ORDER)
        canon = normalize_domain_id(low)
        if not canon:
            raise ValueError(
                f"Unknown intelligence domain '{tok}'. Valid domains: {', '.join(DOMAIN_ORDER)}"
            )
        if canon not in out:
            out.append(canon)
    return out


def _safe_json_loads(raw: Any, default: Any) -> Any:
    if raw is None or raw == "":
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        parsed = json.loads(str(raw))
        return parsed if parsed is not None else default
    except (json.JSONDecodeError, TypeError, ValueError):
        return default


def classify_intel_domains(
    *,
    text: str = "",
    source_id: str = "",
    entity_type: str = "",
    sub_type: str = "",
    tags: Sequence[str] = (),
    attributes: Optional[Dict[str, Any]] = None,
    ignore_existing_markers: bool = False,
) -> List[str]:
    """
    Hybrid intelligence domain classifier:
      1. Preserves explicit `domain:<id>` tags and `attributes["intel_domains"]` unless `ignore_existing_markers=True`.
      2. Applies structural entity/attribute signals (CVE, cloud entity, agentic_tool, phishing, C2/anonymizer, malicious-package).
      3. Runs word-boundary regex classifiers for reports and multi-topic advisories.
      4. Falls back to or includes `SOURCE_PRIMARY_DOMAIN[normalize_source_id(source_id)]`.
    Returns deterministically ordered domain IDs (primary domain first if matched).
    """
    attrs = attributes or {}
    norm_src = normalize_source_id(source_id) if source_id else ""
    primary_dom = SOURCE_PRIMARY_DOMAIN.get(norm_src)

    matched: set[str] = set()

    # 1. Pre-persisted domain markers (skipped when recomputing authoritatively during hygiene backfill)
    if not ignore_existing_markers:
        for d in attrs.get("intel_domains") or []:
            canon = normalize_domain_id(str(d))
            if canon:
                matched.add(canon)
        for t in tags or ():
            ts = str(t or "").strip().lower()
            if ts.startswith("domain:"):
                canon = normalize_domain_id(ts.split(":", 1)[1])
                if canon:
                    matched.add(canon)

    # 2. Structural entity-type and attribute cues
    etype = str(entity_type or "").strip().lower()
    stype = str(sub_type or "").strip().lower()
    if etype == "vulnerability" or stype == "cve":
        matched.add("cve")
    if etype in ("cloud-principal", "cloud-resource", "cloud-policy"):
        matched.add("cloud")
    if attrs.get("agentic_tool"):
        matched.add("ai")
    if attrs.get("phishing_source") or attrs.get("urlhaus_threat"):
        matched.add("phishing")
    if (
        attrs.get("is_anonymizer")
        or attrs.get("is_spamhaus_drop")
        or attrs.get("c2_framework")
        or attrs.get("sslbl_port")
        or attrs.get("bgp_hijack")
        or attrs.get("ransomware_group")
    ):
        matched.add("network")
    is_supply_chain_malware = bool(
        attrs.get("is_malware_advisory")
        or stype in ("malicious-package", "malware-advisory")
        or (etype == "malware" and bool(attrs.get("ecosystem")))
        or str(attrs.get("osv_id") or "").upper().startswith("MAL-")
    )
    if is_supply_chain_malware:
        matched.add("supply-chain")

    # 3. Dedicated single-domain source always gets its primary domain
    # (Skip adding 'cve' onto non-CVE malware packages enriched/tracked via github-advisory)
    is_multi = norm_src in MULTI_TOPIC_SOURCES
    if primary_dom and (not is_multi or norm_src in SPECIALIZED_MULTI_TOPIC_SOURCES):
        if not (is_supply_chain_malware and primary_dom == "cve" and not attrs.get("cve_id")):
            matched.add(primary_dom)

    # 4. Content classification for research reports, general text, or multi-topic feeds
    tag_blob = " ".join(str(t) for t in (tags or ()) if not str(t).startswith("domain:"))
    haystack = " ".join(part for part in (text, tag_blob) if part).strip()
    run_content_regex = (etype in ("report", "")) or is_multi
    if run_content_regex and haystack:
        for dom_id, pattern in DOMAIN_CONTENT_PATTERNS.items():
            if pattern.search(haystack):
                matched.add(dom_id)
    elif etype == "indicator" and (attrs.get("aitm_phishing_candidate") or "aitm-candidate" in (tags or ())):
        matched.add("email")

    # Fallback for generic multi-topic sources with no content hit
    if not matched and primary_dom:
        matched.add(primary_dom)

    ordered: List[str] = []
    if is_supply_chain_malware:
        primary_dom = "supply-chain"
    if primary_dom and primary_dom in matched:
        ordered.append(primary_dom)
    for dom_id in DOMAIN_ORDER:
        if dom_id in matched and dom_id not in ordered:
            ordered.append(dom_id)
    return ordered


def sync_domain_feeds(
    db: Any,
    graph_db: CTIGraphDB,
    http_client: CachedHttpClient,
    *,
    domains: Sequence[str],
    force_refresh: bool = False,
    ttl_seconds: int = 1800,
    include_agentic_iocs: bool = False,
) -> Dict[str, Any]:
    """
    Independently ingest ONLY the feeds mapped to the specified intelligence domain(s).
    Preserves baseline `DEFAULT_SOURCES == 24` and isolates per-feed errors.
    """
    use_host_guardrail = (
        hasattr(http_client, "trusted_hosts")
        and getattr(http_client, "trusted_hosts", None) is None
        and not getattr(http_client, "allow_local", False)
    )
    prev_trusted_hosts = getattr(http_client, "trusted_hosts", None)
    if use_host_guardrail:
        http_client.trusted_hosts = TRUSTED_FEED_HOSTS
    try:
        return _sync_domain_feeds_impl(
            db,
            graph_db,
            http_client,
            domains=domains,
            force_refresh=force_refresh,
            ttl_seconds=ttl_seconds,
            include_agentic_iocs=include_agentic_iocs,
        )
    finally:
        if use_host_guardrail:
            http_client.trusted_hosts = prev_trusted_hosts


def _sync_domain_feeds_impl(
    db: Any,
    graph_db: CTIGraphDB,
    http_client: CachedHttpClient,
    *,
    domains: Sequence[str],
    force_refresh: bool = False,
    ttl_seconds: int = 1800,
    include_agentic_iocs: bool = False,
) -> Dict[str, Any]:
    from cti.collectors import MultiSourceCollector
    from cti.cve_intel import sync_live_cve_watch
    from cti.threat_feeds import sync_extended_threat_feeds

    requested: List[str] = []
    for d in domains:
        for item in parse_domain_list(d):
            if item not in requested:
                requested.append(item)
    if not requested:
        raise ValueError(f"No valid intelligence domain provided. Valid domains: {', '.join(DOMAIN_ORDER)}")

    collector = MultiSourceCollector(graph_db, http_client)
    feeds_results: Dict[str, Any] = {}
    by_domain: Dict[str, Dict[str, Any]] = {}
    errors: List[str] = []
    total_ingested = 0

    def _run_rss(sources: Sequence[str], key: str) -> int:
        if key in feeds_results:
            return int(feeds_results[key].get("ingested", 0))
        try:
            cnt, errs = collector.sync_extended_research_feeds(
                only_sources=sources,
                force_refresh=force_refresh,
            )
            feeds_results[key] = {"sources": list(sources), "ingested": cnt, "errors": errs}
            for e in errs:
                errors.append(f"{key}: {e}")
            return cnt
        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            feeds_results[key] = {"sources": list(sources), "ingested": 0, "error": str(exc)}
            errors.append(f"{key}: {exc}")
            return 0

    # Track per-RSS source deduplication across requested domains
    rss_ran: set[str] = set()

    def _rss_sources_once(sources: Sequence[str], key: str) -> int:
        pending = [s for s in sources if s not in rss_ran]
        if not pending:
            return 0
        rss_ran.update(pending)
        return _run_rss(pending, key)

    for dom in requested:
        dom_ingested = 0
        dom_feeds: List[str] = []

        if dom == "cve":
            try:
                snap = sync_live_cve_watch(graph_db, http_client, force_refresh=force_refresh)
                cves_cnt = int(snap.get("ingested") or snap.get("total_cves") or len(snap.get("items") or []))
                feeds_results["cve-watch"] = {
                    "sources": snap.get("activeSources") or [],
                    "ingested": cves_cnt,
                    "warnings": snap.get("warnings") or [],
                }
                dom_ingested += cves_cnt
                dom_feeds.append("cve-watch")
                for w in snap.get("warnings") or []:
                    errors.append(f"cve-watch: {w}")
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                feeds_results["cve-watch"] = {"ingested": 0, "error": str(exc)}
                errors.append(f"cve-watch: {exc}")

            try:
                cve_ext = sync_extended_threat_feeds(
                    graph_db, http_client, categories=["cve"], force_refresh=force_refresh
                )
                feeds_results["cve-feeds"] = cve_ext
                dom_ingested += int(cve_ext.get("total_ingested") or 0)
                dom_feeds.append("cve-feeds")
                errors.extend(cve_ext.get("errors") or [])
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                feeds_results["cve-feeds"] = {"total_ingested": 0, "error": str(exc)}
                errors.append(f"cve-feeds: {exc}")

            try:
                ep_cnt, ep_err = collector.enrich_vulnerabilities_with_epss(max_cves=400)
                feeds_results["first-epss"] = {"ingested": int(ep_cnt or 0), "error": ep_err}
                dom_ingested += int(ep_cnt or 0)
                dom_feeds.append("first-epss")
                if ep_err:
                    errors.append(f"first-epss: {ep_err}")
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                feeds_results["first-epss"] = {"ingested": 0, "error": str(exc)}
                errors.append(f"first-epss: {exc}")

        elif dom == "cloud":
            try:
                cld_res = sync_extended_threat_feeds(
                    graph_db, http_client, categories=["cloud"], force_refresh=force_refresh
                )
                feeds_results["cloud-feeds"] = cld_res
                dom_ingested += int(cld_res.get("total_ingested") or 0)
                dom_feeds.append("cloud-feeds")
                errors.extend(cld_res.get("errors") or [])
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                feeds_results["cloud-feeds"] = {"total_ingested": 0, "error": str(exc)}
                errors.append(f"cloud-feeds: {exc}")

            cnt = _rss_sources_once(
                (
                    "aws-security-bulletins",
                    "gcp-security-bulletins",
                    "wiz-rss",
                    "datadog-rss",
                ),
                "cloud-rss",
            )
            dom_ingested += cnt
            dom_feeds.append("cloud-rss")

        elif dom == "email":
            cnt = _rss_sources_once(
                (
                    "proofpoint-rss",
                    "cofense-rss",
                    "microsoft-rss",
                    "sublime-rss",
                    "dfir-report-rss",
                    "huntress-rss",
                ),
                "email-rss",
            )
            dom_ingested += cnt
            dom_feeds.append("email-rss")

        elif dom == "phishing":
            try:
                ph_res = sync_extended_threat_feeds(
                    graph_db, http_client, categories=["phishing"], force_refresh=force_refresh
                )
                feeds_results["phishing-feeds"] = ph_res
                dom_ingested += int(ph_res.get("total_ingested") or 0)
                dom_feeds.append("phishing-feeds")
                errors.extend(ph_res.get("errors") or [])
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                feeds_results["phishing-feeds"] = {"total_ingested": 0, "error": str(exc)}
                errors.append(f"phishing-feeds: {exc}")

            cnt = _rss_sources_once(("proofpoint-rss", "cofense-rss"), "phishing-rss")
            dom_ingested += cnt
            dom_feeds.append("phishing-rss")

        elif dom == "network":
            try:
                net_res = sync_extended_threat_feeds(
                    graph_db,
                    http_client,
                    categories=["anonymizers", "c2", "routing", "ransomware", "network", "misp"],
                    force_refresh=force_refresh,
                )
                feeds_results["network-feeds"] = net_res
                dom_ingested += int(net_res.get("total_ingested") or 0)
                dom_feeds.append("network-feeds")
                errors.extend(net_res.get("errors") or [])
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                feeds_results["network-feeds"] = {"total_ingested": 0, "error": str(exc)}
                errors.append(f"network-feeds: {exc}")

            try:
                tf_cnt, tf_err = collector.sync_threatfox_recent()
                feeds_results["threatfox"] = {"ingested": tf_cnt, "error": tf_err}
                dom_ingested += int(tf_cnt or 0)
                dom_feeds.append("threatfox")
                if tf_err:
                    errors.append(f"threatfox: {tf_err}")
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                feeds_results["threatfox"] = {"ingested": 0, "error": str(exc)}
                errors.append(f"threatfox: {exc}")

            cnt = _rss_sources_once(
                (
                    "sans-isc-diary",
                    "talos-rss",
                    "unit42-rss",
                    "mandiant-rss",
                    "cisa-advisories",
                    "certeu-rss",
                    "dfir-report-rss",
                    "huntress-rss",
                ),
                "network-rss",
            )
            dom_ingested += cnt
            dom_feeds.append("network-rss")

        elif dom == "ai":
            if include_agentic_iocs:
                try:
                    tb_res = collector.sync_threatbook_agentic_feeds(
                        ttl_seconds=max(60, int(ttl_seconds)),
                        force_refresh=force_refresh,
                        sync_legacy_table=False,
                    )
                    tb_cnt = int(tb_res.get("total_new_indicators") or 0)
                    feeds_results["threatbook-agentic"] = tb_res
                    dom_ingested += tb_cnt
                    dom_feeds.append("threatbook-agentic")
                    for note in tb_res.get("notes") or []:
                        errors.append(f"threatbook-agentic: {note}")
                except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                    feeds_results["threatbook-agentic"] = {"total_new_indicators": 0, "error": str(exc)}
                    errors.append(f"threatbook-agentic: {exc}")

            try:
                ai_ext_res = sync_extended_threat_feeds(
                    graph_db, http_client, categories=["ai"], force_refresh=force_refresh
                )
                feeds_results["ai-feeds"] = ai_ext_res
                dom_ingested += int(ai_ext_res.get("total_ingested") or 0)
                dom_feeds.append("ai-feeds")
                errors.extend(ai_ext_res.get("errors") or [])
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                feeds_results["ai-feeds"] = {"total_ingested": 0, "error": str(exc)}
                errors.append(f"ai-feeds: {exc}")

            cnt = _rss_sources_once(
                ("owasp-genai-rss", "embracethered-rss", "trailofbits-rss"),
                "ai-rss",
            )
            dom_ingested += cnt
            dom_feeds.append("ai-rss")

        elif dom == "supply-chain":
            try:
                sc_res = sync_extended_threat_feeds(
                    graph_db, http_client, categories=["supply-chain"], force_refresh=force_refresh
                )
                feeds_results["supply-chain-feeds"] = sc_res
                dom_ingested += int(sc_res.get("total_ingested") or 0)
                dom_feeds.append("supply-chain-feeds")
                errors.extend(sc_res.get("errors") or [])
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                feeds_results["supply-chain-feeds"] = {"total_ingested": 0, "error": str(exc)}
                errors.append(f"supply-chain-feeds: {exc}")

        by_domain[dom] = {
            "domain": dom,
            "title": INTEL_DOMAINS[dom]["title"],
            "ingested": dom_ingested,
            "feed_groups": dom_feeds,
        }
        total_ingested += dom_ingested

    return {
        "domains": requested,
        "total_ingested": total_ingested,
        "by_domain": by_domain,
        "feeds": feeds_results,
        "errors": errors,
    }


def _classify_entity_with_observations(
    *,
    canonical_name: str,
    description: str,
    entity_type: str,
    sub_type: str,
    attrs: Dict[str, Any],
    sources: Sequence[str],
    tags: Sequence[str],
    ignore_existing_markers: bool = False,
) -> List[str]:
    """Compute canonical domain list across an entity's metadata and all its observation sources."""
    primary_src = sources[0] if sources else ""
    url_val = str(attrs.get("url") or "")
    domains = classify_intel_domains(
        text=f"{canonical_name} {description} {url_val}",
        source_id=primary_src,
        entity_type=entity_type,
        sub_type=sub_type,
        tags=tags,
        attributes=attrs,
        ignore_existing_markers=ignore_existing_markers,
    )
    if len(sources) > 1:
        extra_set = set(domains)
        for sec_src in sources[1:]:
            sec_dom = SOURCE_PRIMARY_DOMAIN.get(normalize_source_id(sec_src))
            if sec_dom and sec_src not in MULTI_TOPIC_SOURCES:
                extra_set.add(sec_dom)
        if extra_set:
            primary_dom = "" if ignore_existing_markers else str(attrs.get("primary_domain") or "")
            if primary_dom not in extra_set:
                primary_dom = domains[0] if domains else ""
            if primary_dom and primary_dom in extra_set:
                domains = [primary_dom] + [d for d in DOMAIN_ORDER if d in extra_set and d != primary_dom]
            else:
                domains = [d for d in DOMAIN_ORDER if d in extra_set]
    return domains


def backfill_entity_domains(conn: sqlite3.Connection, *, recompute: bool = True) -> Dict[str, Any]:
    """
    Idempotently backfill `entities.attributes_json['intel_domains']`,
    `entities.attributes_json['primary_domain']`, and `entity_observations.tags_json`
    (`domain:<id>`) across existing graph rows without mutating `observation_history`.
    When `recompute=True` (default), stale/misclassified `domain:*` tags and `intel_domains`
    are replaced cleanly from authoritative classification rules.
    """
    obs_rows = conn.execute(
        """
        SELECT id, entity_id, source_id, tags_json
        FROM entity_observations
        ORDER BY collected_at DESC, id DESC
        """
    ).fetchall()
    ent_sources: Dict[str, List[str]] = {}
    ent_tags: Dict[str, List[str]] = {}
    obs_by_entity: Dict[str, List[Tuple[int, List[str]]]] = {}

    for r in obs_rows:
        obs_id = int(r[0])
        eid = str(r[1])
        sid = str(r[2] or "").strip()
        if sid:
            srcs = ent_sources.setdefault(eid, [])
            if sid not in srcs:
                srcs.append(sid)
        parsed_tags = [str(t or "").strip() for t in _safe_json_loads(r[3], []) if str(t or "").strip()]
        obs_by_entity.setdefault(eid, []).append((obs_id, parsed_tags))
        for ts in parsed_tags:
            tlist = ent_tags.setdefault(eid, [])
            if ts not in tlist:
                tlist.append(ts)

    ent_rows = conn.execute(
        """
        SELECT id, entity_type, canonical_name, sub_type, description, attributes_json
        FROM entities
        WHERE COALESCE(is_revoked, 0) = 0
        """
    ).fetchall()

    entities_scanned = len(ent_rows)
    entities_updated = 0
    observations_updated = 0
    domain_counts: Counter[str] = Counter()

    for er in ent_rows:
        eid = str(er[0])
        etype = str(er[1] or "")
        cname = str(er[2] or "")
        stype = str(er[3] or "")
        desc = str(er[4] or "")
        attrs = _safe_json_loads(er[5], {})
        if not isinstance(attrs, dict):
            attrs = {}

        sources = ent_sources.get(eid) or []
        tags = ent_tags.get(eid) or []
        computed = _classify_entity_with_observations(
            canonical_name=cname,
            description=desc,
            entity_type=etype,
            sub_type=stype,
            attrs=attrs,
            sources=sources,
            tags=tags,
            ignore_existing_markers=recompute,
        )
        for d in computed:
            domain_counts[d] += 1

        primary_dom = computed[0] if computed else ""
        if attrs.get("intel_domains") != computed or attrs.get("primary_domain") != primary_dom:
            if computed:
                attrs["intel_domains"] = computed
                attrs["primary_domain"] = primary_dom
                conn.execute(
                    "UPDATE entities SET attributes_json = ? WHERE id = ?",
                    (json.dumps(attrs), eid),
                )
                entities_updated += 1

        domain_tags = {f"domain:{d}" for d in computed}
        if domain_tags:
            for obs_id, existing_obs_tags in obs_by_entity.get(eid, []):
                base_obs_tags = (
                    [t for t in existing_obs_tags if not str(t).startswith("domain:")]
                    if recompute
                    else list(existing_obs_tags)
                )
                merged_obs_tags = sorted(set(base_obs_tags) | domain_tags)
                if merged_obs_tags != sorted(set(existing_obs_tags)):
                    conn.execute(
                        "UPDATE entity_observations SET tags_json = ? WHERE id = ?",
                        (json.dumps(merged_obs_tags), obs_id),
                    )
                    observations_updated += 1

    return {
        "entities_scanned": entities_scanned,
        "entities_updated": entities_updated,
        "observations_updated": observations_updated,
        "domain_counts": {d: int(domain_counts.get(d, 0)) for d in DOMAIN_ORDER},
    }


def _load_domain_classified_entities(graph_db: CTIGraphDB) -> List[Dict[str, Any]]:
    """
    Load all non-revoked entities together with aggregated observation source_ids and tags
    in two read-only SQL queries. Uses persisted `attributes_json["intel_domains"]` when present
    and falls back to `classify_intel_domains` for legacy/un-backfilled rows.
    """
    obs_rows = graph_db.conn.execute(
        """
        SELECT entity_id, source_id, tags_json
        FROM entity_observations
        ORDER BY collected_at DESC, id DESC
        """
    ).fetchall()
    ent_sources: Dict[str, List[str]] = {}
    ent_tags: Dict[str, List[str]] = {}
    for row in obs_rows:
        eid = str(row["entity_id"])
        sid = str(row["source_id"] or "").strip()
        if sid:
            srcs = ent_sources.setdefault(eid, [])
            if sid not in srcs:
                srcs.append(sid)
        for t in _safe_json_loads(row["tags_json"], []):
            ts = str(t or "").strip()
            if ts:
                tlist = ent_tags.setdefault(eid, [])
                if ts not in tlist:
                    tlist.append(ts)

    ent_cols = {
        str(r[1]) for r in graph_db.conn.execute("PRAGMA table_info(entities)").fetchall()
    }
    provider_expr = "provider" if "provider" in ent_cols else "NULL AS provider"
    ent_rows = graph_db.conn.execute(
        f"""
        SELECT id, entity_type, canonical_name, original_value, sub_type, description,
               attributes_json, first_observed_at, last_observed_at, first_seen_at, last_seen_at,
               confidence_score, freshness_score, operational_relevance_score,
               warninglist_match, is_revoked, {provider_expr}
        FROM entities
        WHERE COALESCE(is_revoked, 0) = 0
        ORDER BY COALESCE(last_observed_at, last_seen_at) DESC, confidence_score DESC
        """
    ).fetchall()

    items: List[Dict[str, Any]] = []
    for er in ent_rows:
        eid = str(er["id"])
        attrs = _safe_json_loads(er["attributes_json"], {})
        if not isinstance(attrs, dict):
            attrs = {}
        sources = ent_sources.get(eid) or []
        primary_src = sources[0] if sources else ""
        tags = ent_tags.get(eid) or []
        cname = str(er["canonical_name"] or "")
        desc = str(er["description"] or "")
        persisted = [
            d for d in (attrs.get("intel_domains") or [])
            if isinstance(d, str) and d in INTEL_DOMAINS
        ]
        if persisted:
            domains = persisted
        else:
            domains = _classify_entity_with_observations(
                canonical_name=cname,
                description=desc,
                entity_type=str(er["entity_type"] or ""),
                sub_type=str(er["sub_type"] or ""),
                attrs=attrs,
                sources=sources,
                tags=tags,
            )

        items.append(
            {
                "id": eid,
                "entity_type": str(er["entity_type"] or ""),
                "canonical_name": cname,
                "original_value": str(er["original_value"] or cname),
                "sub_type": str(er["sub_type"] or ""),
                "description": desc,
                "attributes": attrs,
                "provider": er["provider"],
                "sources": sources,
                "primary_source": primary_src,
                "tags": tags,
                "domains": domains,
                "last_ts": str(
                    attrs.get("published_at")
                    or er["last_observed_at"]
                    or er["last_seen_at"]
                    or er["first_seen_at"]
                    or ""
                ),
                "confidence_score": float(er["confidence_score"] or 0.0),
                "freshness_score": float(er["freshness_score"] or 0.0),
                "warninglist_match": er["warninglist_match"],
                "lifecycle_state": str(attrs.get("lifecycle_state") or "active"),
                "is_expired": str(attrs.get("lifecycle_state") or "").lower() == "expired",
            }
        )
    return items


def _parse_iso_dt(raw: str) -> Optional[dt.datetime]:
    s = str(raw or "").strip()
    if not s:
        return None
    if len(s) == 10 and s[4] == "-" and s[7] == "-":
        s = s + "T00:00:00Z"
    try:
        parsed = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def summarize_all_domains(graph_db: CTIGraphDB, *, days: int = 30) -> Dict[str, Any]:
    """
    Generate a read-only cross-domain coverage matrix across all 7 intelligence domains.
    Excludes expired bulk ephemeral IOCs from active entity counts while reporting their count.
    """
    all_items = _load_domain_classified_entities(graph_db)
    items = [i for i in all_items if not i.get("is_expired")]
    expired_total = len(all_items) - len(items)
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=max(1, int(days)))
    summary: Dict[str, Dict[str, Any]] = {
        dom: {
            "domain": dom,
            "title": INTEL_DOMAINS[dom]["title"],
            "short_label": INTEL_DOMAINS[dom]["short_label"],
            "total_entities": 0,
            "reports": 0,
            "indicators": 0,
            "vulnerabilities": 0,
            "expired_bulk_indicators": 0,
            "recent_entities": 0,
            "sources": set(),
        }
        for dom in DOMAIN_ORDER
    }

    for item in all_items:
        if item.get("is_expired"):
            for dom in item["domains"]:
                summary[dom]["expired_bulk_indicators"] += 1
            continue
        item_dt = _parse_iso_dt(item["last_ts"])
        is_recent = bool(item_dt and item_dt >= cutoff)
        for dom in item["domains"]:
            bucket = summary[dom]
            bucket["total_entities"] += 1
            etype = item["entity_type"]
            if etype == "report":
                bucket["reports"] += 1
            elif etype == "indicator":
                bucket["indicators"] += 1
            elif etype == "vulnerability":
                bucket["vulnerabilities"] += 1
            if is_recent:
                bucket["recent_entities"] += 1
            for src in item["sources"]:
                bucket["sources"].add(src)

    rows: List[Dict[str, Any]] = []
    for dom in DOMAIN_ORDER:
        b = summary[dom]
        srcs = sorted(b.pop("sources"))
        b["active_sources"] = srcs
        b["active_source_count"] = len(srcs)
        rows.append(b)

    return {
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "recent_window_days": max(1, int(days)),
        "total_graph_entities": len(items),
        "expired_bulk_indicators": expired_total,
        "domains": rows,
    }


def _extract_domain_specific_metrics(
    domain: str,
    matched_items: List[Dict[str, Any]],
    graph_db: CTIGraphDB,
) -> Dict[str, Any]:
    """Compute bespoke domain KPIs for the requested intelligence domain."""
    if domain == "cve":
        vulns = [i for i in matched_items if i["entity_type"] == "vulnerability"]
        sev_counts: Counter[str] = Counter()
        kev_cnt = 0
        poc_cnt = 0
        zero_click_cnt = 0
        vendor_counts: Counter[str] = Counter()
        epss_rows: List[Dict[str, Any]] = []
        for v in vulns:
            a = v["attributes"]
            sev = str(a.get("severity") or a.get("cvss_severity") or "unknown").lower()
            sev_counts[sev] += 1
            if a.get("in_cisa_kev") or a.get("kev"):
                kev_cnt += 1
            if a.get("poc_available") or a.get("nuclei_template_present"):
                poc_cnt += 1
            vec = str(a.get("cvss_vector") or "")
            if "AV:N" in vec and "PR:N" in vec and "UI:N" in vec:
                zero_click_cnt += 1
            vendor = str(a.get("vendor") or "").strip()
            if vendor:
                vendor_counts[vendor] += 1
            if a.get("epss_score") is not None:
                try:
                    epss_rows.append({"cve_id": v["canonical_name"], "epss_score": float(a["epss_score"])})
                except (TypeError, ValueError):
                    pass
        epss_rows.sort(key=lambda x: x["epss_score"], reverse=True)
        return {
            "total_cves": len(vulns),
            "kev_count": kev_cnt,
            "poc_or_nuclei_count": poc_cnt,
            "zero_click_network_unauth_count": zero_click_cnt,
            "severity_breakdown": dict(sev_counts.most_common()),
            "top_vendors": [{"vendor": k, "count": v} for k, v in vendor_counts.most_common(8)],
            "top_epss": epss_rows[:5],
        }

    if domain == "cloud":
        prov_counts: Counter[str] = Counter()
        cloud_principals = sum(1 for i in matched_items if i["entity_type"] == "cloud-principal")
        cloud_resources = sum(1 for i in matched_items if i["entity_type"] == "cloud-resource")
        cloud_policies = sum(1 for i in matched_items if i["entity_type"] == "cloud-policy")
        for i in matched_items:
            blob = f"{i['canonical_name']} {i['description']} {i.get('provider') or ''}"
            for pname, pat in (
                ("AWS", r"\b(?:aws|amazon web services|cloudtrail|s3|iam|eks)\b"),
                ("Azure / Entra", r"\b(?:azure|entra|microsoft 365|aks)\b"),
                ("GCP", r"\b(?:gcp|google cloud|gke|bigquery)\b"),
                ("Kubernetes", r"\b(?:kubernetes|k8s|eks|gke|aks|kubelet|pod)\b"),
            ):
                if re.search(pat, blob, re.IGNORECASE):
                    prov_counts[pname] += 1
        overlaps = graph_db.conn.execute(
            """
            SELECT COUNT(*) FROM relationships r
            JOIN entities es ON es.id = r.source_id
            WHERE r.relationship_type = 'COMMUNICATES_WITH'
              AND es.entity_type IN ('cloud-principal', 'cloud-resource')
            """
        ).fetchone()[0]
        return {
            "provider_breakdown": dict(prov_counts.most_common()),
            "cloud_principals": cloud_principals,
            "cloud_resources": cloud_resources,
            "cloud_policies": cloud_policies,
            "k8s_cve_advisories": sum(1 for i in matched_items if "k8s-cve-feed" in i["sources"]),
            "aws_bulletins": sum(1 for i in matched_items if "aws-security-bulletins" in i["sources"]),
            "cloud_to_indicator_overlaps": int(overlaps or 0),
        }

    if domain == "email":
        theme_counts: Counter[str] = Counter()
        for i in matched_items:
            blob = f"{i['canonical_name']} {i['description']}"
            for label, pat in (
                ("BEC / Vendor Email Compromise", r"\b(?:bec|business email compromise|vendor email compromise|wire transfer|invoice fraud)\b"),
                ("Auth & Spoofing (DMARC/SPF/DKIM)", r"\b(?:dmarc|spf\b|dkim|spoof)\b"),
                ("OAuth / Mailbox Rule Abuse", r"\b(?:oauth|consent|inbox rule|mailbox|exchange online|m365|o365)\b"),
                ("Malicious Attachments & Lures", r"\b(?:attachment|html smuggling|onenote|iso\b|lnk\b|svg\b|quishing)\b"),
            ):
                if re.search(pat, blob, re.IGNORECASE):
                    theme_counts[label] += 1
        return {
            "theme_breakdown": dict(theme_counts.most_common()),
            "dedicated_email_reports": sum(
                1 for i in matched_items if i["entity_type"] == "report" and i["primary_source"] in ("proofpoint-rss", "cofense-rss")
            ),
            "cross_feed_email_reports": sum(
                1 for i in matched_items if i["entity_type"] == "report" and i["primary_source"] not in ("proofpoint-rss", "cofense-rss")
            ),
        }

    if domain == "phishing":
        phish_inds = [i for i in matched_items if i["entity_type"] == "indicator"]
        by_source: Counter[str] = Counter()
        host_counts: Counter[str] = Counter()
        tld_counts: Counter[str] = Counter()
        fp_suppressed = 0
        for ind in phish_inds:
            for s in ind["sources"]:
                if s in ("openphish", "phishstats", "cert-pl", "abusech-urlhaus", "proofpoint-rss", "cofense-rss"):
                    by_source[s] += 1
            a = ind["attributes"]
            if a.get("fp_suppression_warning") or ind.get("warninglist_match"):
                fp_suppressed += 1
            host = ""
            m_url = _URL_RE.search(ind["canonical_name"])
            if m_url:
                host = (urlparse(m_url.group(0)).hostname or "").lower()
            elif "." in ind["canonical_name"] and " " not in ind["canonical_name"]:
                host = ind["canonical_name"].split(":")[0].lower()
            if host:
                host_counts[host] += 1
                tld = "." + host.rsplit(".", 1)[-1]
                tld_counts[tld] += 1
        return {
            "phishing_indicators_count": len(phish_inds),
            "aitm_and_phishing_reports": sum(1 for i in matched_items if i["entity_type"] == "report"),
            "by_feed_source": dict(by_source.most_common()),
            "top_hosts": [{"host": k, "count": v} for k, v in host_counts.most_common(8)],
            "top_tlds": dict(tld_counts.most_common(8)),
            "fp_suppressed_or_allowlisted": fp_suppressed,
        }

    if domain == "network":
        anonymizers = 0
        c2_count = 0
        bgp_events = 0
        rpki_invalid = 0
        ransomware_cnt = 0
        asn_counts: Counter[str] = Counter()
        for i in matched_items:
            a = i["attributes"]
            if a.get("is_anonymizer"):
                anonymizers += 1
            if a.get("c2_framework") or a.get("sslbl_port"):
                c2_count += 1
            if a.get("bgp_hijack") or "bgp" in str(i["sub_type"]).lower():
                bgp_events += 1
            if a.get("rpki_status") in ("invalid", "invalid_asn"):
                rpki_invalid += 1
            if a.get("ransomware_group") or "ransomware-live" in i["sources"]:
                ransomware_cnt += 1
            asn = str(a.get("asn_or_context") or a.get("asn") or "").strip()
            if asn:
                asn_counts[asn] += 1
        return {
            "anonymizer_indicators": anonymizers,
            "c2_and_sslbl_indicators": c2_count,
            "feodo_c2_indicators": sum(
                1 for i in matched_items if "abusech-feodo" in i["sources"] and i["entity_type"] == "indicator"
            ),
            "emerging_threats_ips": sum(
                1 for i in matched_items if "emerging-threats" in i["sources"] and i["entity_type"] == "indicator"
            ),
            "spamhaus_drop_netblocks": sum(
                1 for i in matched_items if "spamhaus-drop" in i["sources"] and i["entity_type"] == "indicator"
            ),
            "bgp_routing_events": bgp_events,
            "rpki_invalid_routes": rpki_invalid,
            "ransomware_entities": ransomware_cnt,
            "top_hosting_asns": [{"asn": k, "count": v} for k, v in asn_counts.most_common(8)],
        }

    if domain == "ai":
        artex_cnt = 0
        csai_cnt = 0
        theme_counts = Counter()
        for i in matched_items:
            a = i["attributes"]
            tool = str(a.get("agentic_tool") or "").lower()
            if "artex" in tool or "threatbook-artex" in i["sources"]:
                artex_cnt += 1
            if "cyberstrike" in tool or "threatbook-csai" in i["sources"]:
                csai_cnt += 1
            blob = f"{i['canonical_name']} {i['description']}"
            for label, pat in (
                ("Prompt Injection & Jailbreaks", r"\b(?:prompt injection|indirect prompt|jailbreak)\b"),
                ("MCP / Tool / Agent Hijacking", r"\b(?:mcp\b|model context protocol|tool hijacking|copilot|agentic)\b"),
                ("Autonomous Offensive C2", r"\b(?:artex|cyberstrike)\b"),
                ("Model / Weights & RAG Poisoning", r"\b(?:model weights|huggingface|rag poisoning|pickle|safetensors)\b"),
            ):
                if re.search(pat, blob, re.IGNORECASE):
                    theme_counts[label] += 1
        return {
            "threatbook_artex_iocs": artex_cnt,
            "threatbook_csai_iocs": csai_cnt,
            "mitre_atlas_techniques": sum(1 for i in matched_items if "mitre-atlas" in i["sources"]),
            "ai_security_reports": sum(1 for i in matched_items if i["entity_type"] == "report"),
            "theme_breakdown": dict(theme_counts.most_common()),
        }

    # supply-chain
    eco_counts: Counter[str] = Counter()
    linked_cves: set[str] = set()
    for i in matched_items:
        a = i["attributes"]
        eco = str(a.get("ecosystem") or "").strip()
        if eco:
            eco_counts[eco] += 1
        blob = f"{i['canonical_name']} {i['description']}"
        for label, pat in (
            ("npm", r"\bnpm\b"),
            ("PyPI", r"\b(?:pypi|pip install)\b"),
            ("Go", r"\bgolang\b|\bgo module"),
            ("Maven / Java", r"\bmaven\b"),
            ("CI/CD (GitHub Actions)", r"\b(?:github actions|ci/cd|workflow)\b"),
            ("Container / Image", r"\b(?:docker|container image|oci)\b"),
        ):
            if re.search(pat, blob, re.IGNORECASE) and not eco:
                eco_counts[label] += 1
        for m in re.findall(r"\bCVE-\d{4}-\d{4,}\b", blob, re.IGNORECASE):
            linked_cves.add(m.upper())
    return {
        "ecosystem_breakdown": dict(eco_counts.most_common()),
        "supply_chain_reports": sum(1 for i in matched_items if i["entity_type"] == "report"),
        "linked_cves_count": len(linked_cves),
        "sample_linked_cves": sorted(linked_cves)[:10],
    }


_DOMAIN_RECOMMENDATIONS: Dict[str, List[str]] = {
    "cve": [
        "Prioritize internet-exposed assets matching CISA KEV and zero-click (`AV:N/PR:N/UI:N`) advisories.",
        "Run `pkg-scan` and Nuclei/edge WAF virtual patching for CVEs with public PoCs pending maintenance windows.",
    ],
    "cloud": [
        "Audit cross-account IAM/STS trust policies, workload identity bindings, and OAuth consent grants.",
        "Correlate `COMMUNICATES_WITH` egress against Tor/FireHOL/C2 overlap signals via `cloud-scan` & `investigate`.",
    ],
    "email": [
        "Enforce strict DMARC (`p=reject`), SPF/DKIM alignment, and monitor InboxRule / forwarding changes across M365/Entra.",
        "Gate high-privilege OAuth app consents to mitigate consent phishing and BEC/VEC lateral movement.",
    ],
    "phishing": [
        "Block verified active phishing hosts/URLs at SWG/DNS resolvers after excluding Top-100k Tranco allowlist FPs.",
        "Enforce phishing-resistant MFA (FIDO2/WebAuthn) to neutralize AiTM reverse-proxy token replay.",
    ],
    "network": [
        "Validate RPKI/BGP origin announcements for critical CIDR blocks and sinkhole/block confirmed C2/SSLBL endpoints.",
        "Monitor cloud egress to Tor exit relays and shared hosting ASNs flagged across multiple independent feeds.",
    ],
    "ai": [
        "Alert on cloud/network telemetry overlapping ThreatBook ARTEX or Cyberstrike AI agentic C2 IPs (`ai-agents`).",
        "Sandbox MCP servers/tool calls, enforce strict least-privilege OAuth scopes for copilots, and pin verified model weights.",
    ],
    "supply-chain": [
        "Pin lockfiles and verify hashes/provenance before installing npm/PyPI dependencies flagged in SafeDep or OSV.",
        "Restrict CI/CD secrets and outbound egress from build runners to block token/credential exfiltration packages.",
    ],
}


def analyze_domain(
    graph_db: CTIGraphDB,
    domain: str,
    *,
    days: int = 30,
    limit: int = 15,
    use_llm: bool = False,
    llm_model: Optional[str] = None,
    llm_provider: str = "auto",
) -> Dict[str, Any]:
    """
    Analyze a single intelligence domain independently (strictly read-only on `graph_db`).
    """
    dom = normalize_domain_id(domain)
    if not dom:
        raise ValueError(
            f"Unknown intelligence domain '{domain}'. Valid domains: {', '.join(DOMAIN_ORDER)}"
        )

    all_items = _load_domain_classified_entities(graph_db)
    matched_all = [item for item in all_items if dom in item["domains"]]
    expired_bulk_cnt = sum(1 for item in matched_all if item.get("is_expired"))
    matched = [item for item in matched_all if not item.get("is_expired")]
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=max(1, int(days)))

    source_counts: Counter[str] = Counter()
    recent_count = 0
    primary_source_matches = 0
    content_classified_matches = 0
    mitre_counts: Counter[str] = Counter()

    reports: List[Dict[str, Any]] = []
    indicators: List[Dict[str, Any]] = []
    vulnerabilities: List[Dict[str, Any]] = []

    for item in matched:
        dt_val = _parse_iso_dt(item["last_ts"])
        if dt_val and dt_val >= cutoff:
            recent_count += 1
        for src in item["sources"]:
            source_counts[src] += 1

        prim = normalize_source_id(item["primary_source"]) if item["primary_source"] else ""
        if SOURCE_PRIMARY_DOMAIN.get(prim) == dom and prim not in MULTI_TOPIC_SOURCES:
            primary_source_matches += 1
        elif item["domains"] and item["domains"][0] == dom:
            primary_source_matches += 1
        else:
            content_classified_matches += 1

        for tid in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", f"{item['canonical_name']} {item['description']}"):
            mitre_counts[tid.upper()] += 1

        if item["entity_type"] == "report":
            reports.append(
                {
                    "id": item["id"],
                    "title": item["canonical_name"],
                    "source_id": item["primary_source"],
                    "published_at": item["last_ts"],
                    "url": item["attributes"].get("url") or "",
                    "domains": item["domains"],
                    "summary": item["description"][:400],
                }
            )
        elif item["entity_type"] == "indicator":
            indicators.append(
                {
                    "id": item["id"],
                    "value": item["canonical_name"],
                    "sub_type": item["sub_type"],
                    "sources": item["sources"],
                    "confidence_score": round(item["confidence_score"], 1),
                    "last_seen": item["last_ts"],
                    "warninglist_match": item["warninglist_match"],
                }
            )
        elif item["entity_type"] == "vulnerability":
            a = item["attributes"]
            vulnerabilities.append(
                {
                    "id": item["id"],
                    "cve_id": item["canonical_name"],
                    "severity": str(a.get("severity") or a.get("cvss_severity") or "unknown").lower(),
                    "cvss_score": a.get("cvss_v3_score") or a.get("cvssScore"),
                    "epss_score": a.get("epss_score"),
                    "kev": bool(a.get("in_cisa_kev") or a.get("kev")),
                    "sources": item["sources"],
                    "last_seen": item["last_ts"],
                }
            )

    domain_metrics = _extract_domain_specific_metrics(dom, matched, graph_db)
    cap = max(1, int(limit))
    report: Dict[str, Any] = {
        "domain": dom,
        "title": INTEL_DOMAINS[dom]["title"],
        "short_label": INTEL_DOMAINS[dom]["short_label"],
        "description": INTEL_DOMAINS[dom]["description"],
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "recent_window_days": max(1, int(days)),
        "summary": {
            "total_entities": len(matched),
            "reports": len(reports),
            "indicators": len(indicators),
            "vulnerabilities": len(vulnerabilities),
            "expired_bulk_indicators": expired_bulk_cnt,
            "recent_entities": recent_count,
            "primary_source_matches": primary_source_matches,
            "content_classified_matches": content_classified_matches,
            "source_count": len(source_counts),
        },
        "domain_metrics": domain_metrics,
        "source_breakdown": [
            {"source_id": k, "count": v} for k, v in source_counts.most_common(15)
        ],
        "top_mitre_techniques": [
            {"technique": k, "count": v} for k, v in mitre_counts.most_common(10)
        ],
        "top_reports": reports[:cap],
        "top_indicators": indicators[:cap],
        "top_vulnerabilities": vulnerabilities[:cap],
        "defender_recommendations": list(_DOMAIN_RECOMMENDATIONS.get(dom, [])),
        "llm_analysis": None,
    }

    if use_llm:
        from cti.llm_analyst import draft_domain_analysis_with_llm

        llm_res = draft_domain_analysis_with_llm(
            report,
            edition_date=report["generated_at"][:10],
            model=llm_model,
            provider=llm_provider,
        )
        report["llm_analysis"] = llm_res
        if llm_res.get("status") == "OK" and llm_res.get("markdown"):
            report["briefing_markdown"] = str(llm_res["markdown"])
        else:
            report["briefing_markdown"] = render_domain_analysis_markdown(report)
    else:
        report["briefing_markdown"] = render_domain_analysis_markdown(report)

    return report


def render_domain_analysis_markdown(report: Dict[str, Any]) -> str:
    """Render a deterministic, strictly evidence-locked Markdown report for a single domain."""
    s = report.get("summary") or {}
    lines: List[str] = [
        f"# {report.get('title')} — Intelligence Briefing",
        f"*{report.get('description')}*",
        "",
        (
            f"**Date:** {str(report.get('generated_at') or '')[:10]} | "
            f"**Domain:** `{report.get('domain')}` | "
            f"**Matched Entities:** {s.get('total_entities', 0)} | "
            f"**Active Sources:** {s.get('source_count', 0)}"
        ),
        "",
        "## Domain Threat Landscape",
        f"- **Reports:** {s.get('reports', 0)} | **Indicators:** {s.get('indicators', 0)} | **CVEs:** {s.get('vulnerabilities', 0)}",
        f"- **Recent ({report.get('recent_window_days', 30)}d):** {s.get('recent_entities', 0)} | **Primary Matches:** {s.get('primary_source_matches', 0)} | **Hybrid Content Matches:** {s.get('content_classified_matches', 0)}",
    ]
    dm = report.get("domain_metrics") or {}
    if dm:
        lines.append("")
        lines.append("### Domain Metrics")
        for k, v in dm.items():
            lines.append(f"- **{k}:** `{json.dumps(v) if isinstance(v, (dict, list)) else v}`")

    lines.extend(["", "## Key Findings & Priority Signals"])
    top_reps = report.get("top_reports") or []
    top_vulns = report.get("top_vulnerabilities") or []
    top_inds = report.get("top_indicators") or []
    if top_reps:
        for r in top_reps[:8]:
            url_part = f" ([link]({r['url']}))" if r.get("url") else ""
            lines.append(f"- **[{r.get('source_id') or 'report'}]** {r.get('title')}{url_part}")
    if top_vulns:
        for v in top_vulns[:8]:
            kev_flag = " [KEV]" if v.get("kev") else ""
            lines.append(f"- **{v.get('cve_id')}**{kev_flag} — severity `{v.get('severity')}`, cvss `{v.get('cvss_score')}`")
    if top_inds and not top_reps and not top_vulns:
        for i in top_inds[:10]:
            lines.append(f"- `{i.get('value')}` ({i.get('sub_type') or 'indicator'}) — {', '.join(i.get('sources') or [])}")
    if not top_reps and not top_vulns and not top_inds:
        lines.append("- No entities ingested yet for this domain. Run `sync --domain <domain>` to ingest domain feeds.")

    lines.extend(["", "## Actionable Defender Controls"])
    for rec in report.get("defender_recommendations") or []:
        lines.append(f"- {rec}")

    lines.extend(["", "## Verified Sources"])
    srcs = report.get("source_breakdown") or []
    if srcs:
        for sb in srcs[:10]:
            lines.append(f"- `{sb['source_id']}` ({sb['count']} items)")
    else:
        lines.append("- None ingested yet for this domain")
    return "\n".join(lines) + "\n"


def render_domain_analysis_rich(report: Dict[str, Any], console: Console) -> None:
    """Render an isolated single-domain analysis report in Rich terminal panels and tables."""
    s = report.get("summary") or {}
    console.print(
        Panel(
            f"[bold]{report.get('description')}[/bold]\n\n"
            f"[cyan]Domain:[/cyan] {report.get('domain')}   "
            f"[cyan]Total Entities:[/cyan] {s.get('total_entities', 0)}   "
            f"[cyan]Reports:[/cyan] {s.get('reports', 0)}   "
            f"[cyan]Indicators:[/cyan] {s.get('indicators', 0)}   "
            f"[cyan]CVEs:[/cyan] {s.get('vulnerabilities', 0)}\n"
            f"[cyan]Active Sources:[/cyan] {s.get('source_count', 0)}   "
            f"[cyan]Recent ({report.get('recent_window_days', 30)}d):[/cyan] {s.get('recent_entities', 0)}   "
            f"[cyan]Primary vs Content-Classified:[/cyan] {s.get('primary_source_matches', 0)} / {s.get('content_classified_matches', 0)}",
            title=f"[bold green]Horus-Intel Domain Analysis: {report.get('title')}[/bold green]",
            border_style="green",
        )
    )

    dm = report.get("domain_metrics") or {}
    if dm:
        mtbl = Table(title="Domain-Specific Telemetry & Risk Signals", box=box.ROUNDED, expand=True)
        mtbl.add_column("Metric", style="cyan", no_wrap=True)
        mtbl.add_column("Value", style="white")
        for k, v in dm.items():
            val_str = json.dumps(v) if isinstance(v, (dict, list)) else str(v)
            mtbl.add_row(str(k), val_str)
        console.print(mtbl)

    if report.get("top_reports"):
        rtbl = Table(title="Latest Domain Research & Advisories", box=box.ROUNDED, expand=True)
        rtbl.add_column("Source", style="cyan", no_wrap=True)
        rtbl.add_column("Published", style="green", no_wrap=True)
        rtbl.add_column("Domains", style="yellow", no_wrap=True)
        rtbl.add_column("Title", style="bold white", ratio=3)
        for r in report["top_reports"]:
            rtbl.add_row(
                str(r.get("source_id") or ""),
                str(r.get("published_at") or "")[:10],
                ", ".join(r.get("domains") or []),
                str(r.get("title") or ""),
            )
        console.print(rtbl)

    if report.get("top_vulnerabilities"):
        vtbl = Table(title="Top Domain Vulnerabilities", box=box.ROUNDED, expand=True)
        vtbl.add_column("CVE", style="bold red", no_wrap=True)
        vtbl.add_column("Severity", style="yellow", no_wrap=True)
        vtbl.add_column("CVSS", justify="right", no_wrap=True)
        vtbl.add_column("EPSS", justify="right", no_wrap=True)
        vtbl.add_column("KEV", no_wrap=True)
        vtbl.add_column("Sources", style="cyan")
        for v in report["top_vulnerabilities"]:
            vtbl.add_row(
                str(v.get("cve_id") or ""),
                str(v.get("severity") or ""),
                str(v.get("cvss_score") if v.get("cvss_score") is not None else "N/A"),
                str(v.get("epss_score") if v.get("epss_score") is not None else "N/A"),
                "YES" if v.get("kev") else "no",
                ", ".join(v.get("sources") or []),
            )
        console.print(vtbl)

    if report.get("top_indicators"):
        itbl = Table(title="Top Domain Indicators", box=box.ROUNDED, expand=True)
        itbl.add_column("Indicator", style="bold yellow", ratio=2)
        itbl.add_column("Type", style="cyan", no_wrap=True)
        itbl.add_column("Conf", justify="right", no_wrap=True)
        itbl.add_column("Sources", style="green")
        for ind in report["top_indicators"]:
            itbl.add_row(
                str(ind.get("value") or "")[:90],
                str(ind.get("sub_type") or ""),
                str(ind.get("confidence_score") or ""),
                ", ".join(ind.get("sources") or []),
            )
        console.print(itbl)

    llm_res = report.get("llm_analysis")
    if llm_res and llm_res.get("status") == "OK" and llm_res.get("markdown"):
        badge = "Local Private Ollama" if llm_res.get("local_private") else "External Cloud LLM"
        console.print(
            Panel(
                str(llm_res["markdown"]),
                title=f"[bold bright_blue]AI Domain Briefing ({str(llm_res.get('provider') or 'llm').upper()}: {llm_res.get('model')} | {badge})[/bold bright_blue]",
                border_style="bright_blue",
            )
        )
    elif llm_res and llm_res.get("error"):
        console.print(
            Panel(
                f"[yellow]{llm_res['error']}[/yellow]",
                title="[bold yellow]AI Domain Briefing Unavailable (Showing Deterministic Analysis)[/bold yellow]",
                border_style="yellow",
            )
        )


def render_all_domains_matrix_rich(matrix: Dict[str, Any], console: Console) -> None:
    """Render the 7-domain overview matrix in Rich format."""
    tbl = Table(
        title=f"Horus-Intel Intelligence Domain Matrix ({matrix.get('total_graph_entities', 0)} Graph Entities)",
        box=box.ROUNDED,
        header_style="bold cyan",
        expand=False,
    )
    tbl.add_column("Domain ID", style="bold cyan", no_wrap=True)
    tbl.add_column("Category", style="bold white", no_wrap=True)
    tbl.add_column("Entities", justify="right", no_wrap=True)
    tbl.add_column("Reports", justify="right", no_wrap=True)
    tbl.add_column("Indicators", justify="right", no_wrap=True)
    tbl.add_column("CVEs", justify="right", no_wrap=True)
    tbl.add_column(f"Recent ({matrix.get('recent_window_days', 30)}d)", justify="right", style="green", no_wrap=True)
    tbl.add_column("Sources", justify="right", style="yellow", no_wrap=True)

    for row in matrix.get("domains") or []:
        tbl.add_row(
            str(row.get("domain")),
            str(row.get("short_label")),
            str(row.get("total_entities", 0)),
            str(row.get("reports", 0)),
            str(row.get("indicators", 0)),
            str(row.get("vulnerabilities", 0)),
            str(row.get("recent_entities", 0)),
            str(row.get("active_source_count", 0)),
        )
    console.print(tbl)
