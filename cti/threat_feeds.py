"""
Extended Multi-Source Threat Feeds, Supply-Chain Advisories & Historical PDNS
==============================================================================
Implements five high-impact CTI capabilities without adding third-party package
dependencies and while keeping `DEFAULT_SOURCES` backward-compatible via lazy
source registration (`ensure_extended_feed_source`):

1. Cloud / Entra / AiTM Anonymizer, Hosting & Phishing / URL C2 Feeds:
   - Tor Bulk Exit List (`tor-exit-list`)
   - FireHOL Level 1 / Proxy Netsets (`firehol-level1`)
   - BGPView / Team Cymru IP-to-ASN & hosting/anonymizer classification (`bgpview-asn`)
   - Optional AbuseIPDB v2 (`abuseipdb`, `ABUSEIPDB_API_KEY`)
   - Active abuse.ch URLhaus collector (`abusech-urlhaus`)
   - OpenPhish (`openphish`) & PhishStats (`phishstats`)
   - Optional URLScan.io public search / API (`urlscan-io`, `URLSCAN_API_KEY`)

2. Cloud Supply-Chain & Container Vulnerability Advisories:
   - OSV.dev API (`osv-dev`) for PyPI / npm / Go / Maven / Alpine / Debian packages
   - GitHub Advisory Database (`github-advisory`, optional `GITHUB_TOKEN`)
   - Package & Kubernetes container manifest scanning (`scan_package_dependencies`)

3. Multi-Framework C2, SSLBL, Ransomware & Early Weaponization Signals:
   - abuse.ch SSLBL malicious IP & JA3 certificate fingerprints (`abusech-sslbl`)
   - Multi-framework C2 trackers (Cobalt Strike / Sliver / Havoc / Mythic / Brute Ratel) (`c2-trackers`)
   - Ransomware.live recent victim tracking (`ransomware-live`)
   - ProjectDiscovery Nuclei / Trickest CVE PoC & optional VulnCheck KEV signals (`nuclei-poc-tracker`, `vulncheck-kev`)

4. Historical Passive DNS for `as_of` Temporal Correlation:
   - Mnemonic PassiveDNS (keyless), plus optional CIRCL PDNS (`CIRCL_PDNS_USER`/`CIRCL_PDNS_PASS`)
     and SecurityTrails (`SECURITYTRAILS_API_KEY`), preserving explicit
     `valid_from` / `valid_until` bounds on `COMMUNICATES_WITH` edges.
"""

from __future__ import annotations

import base64
import csv
import datetime as dt
import io
import ipaddress
import json
import sqlite3
import requests
import os
import re
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote_plus, urlparse

from cti.database import CTIGraphDB, classify_hosting_provider_asn
from cti.http_client import CachedHttpClient
from cti.normalizer import (
    HASH_LENGTH_TO_TYPE,
    canonicalize_indicator_subtype,
    check_warninglist,
    validate_cve_id,
)


def normalize_cve_id(raw_cve: str) -> str:
    res = validate_cve_id(raw_cve)
    return str(res.get("canonical_id") or "") if res.get("is_valid") else ""

# ---------------------------------------------------------------------------
# Feed URLs & Defaults
# ---------------------------------------------------------------------------
TOR_BULK_EXIT_URL = "https://check.torproject.org/torbulkexitlist"
FIREHOL_LEVEL1_URL = "https://iplists.firehol.org/files/firehol_level1.netset"
BGPVIEW_IP_URL = "https://api.bgpview.io/ip/{ip}"
ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
URLHAUS_RECENT_JSON_URL = "https://urlhaus.abuse.ch/downloads/json_recent/"
URLHAUS_RECENT_CSV_URL = "https://urlhaus.abuse.ch/downloads/csv_recent/"
URLHAUS_API_RECENT_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/"
THREATFOX_RECENT_JSON_EXPORT_URL = "https://threatfox.abuse.ch/export/json/recent/"
MALWAREBAZAAR_API_URL = "https://mb-api.abuse.ch/api/v1/"
MALWAREBAZAAR_RECENT_CSV_URL = "https://bazaar.abuse.ch/export/csv/recent/"
ENISA_EUVD_EXPLOITED_URL = "https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities"
ENISA_EUVD_CRITICAL_URL = "https://euvdservices.enisa.europa.eu/api/criticalvulnerabilities"
POC_IN_GITHUB_CVE_URL = (
    "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{year}/{cve_id}.json"
)
MISP_WARNINGLIST_RAW_URL = (
    "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/{list_name}/list.json"
)
MISP_WARNINGLIST_CORE_NAMES: Tuple[str, ...] = (
    "cloudflare",
    "google",
    "public-dns-v4",
    "googlebot",
)
AWS_IP_RANGES_URL = "https://ip-ranges.amazonaws.com/ip-ranges.json"
GCP_IP_RANGES_URL = "https://www.gstatic.com/ipranges/cloud.json"
CLOUDFLARE_IPV4_RANGES_URL = "https://www.cloudflare.com/ips-v4"
CLOUDFLARE_IPV6_RANGES_URL = "https://www.cloudflare.com/ips-v6"
OSV_AI_ECOSYSTEM_PACKAGES: Tuple[Tuple[str, str], ...] = (
    ("PyPI", "langchain"),
    ("PyPI", "langchain-core"),
    ("PyPI", "langchain-community"),
    ("PyPI", "llama-index"),
    ("PyPI", "vllm"),
    ("PyPI", "transformers"),
    ("PyPI", "torch"),
    ("PyPI", "mlflow"),
    ("PyPI", "gradio"),
    ("PyPI", "ray"),
    ("PyPI", "litellm"),
    ("PyPI", "mcp"),
    ("npm", "@modelcontextprotocol/sdk"),
    ("npm", "langchain"),
    ("PyPI", "fastmcp"),
    ("PyPI", "crewai"),
    ("PyPI", "pydantic-ai"),
    ("PyPI", "open-webui"),
    ("PyPI", "autogen-agentchat"),
    ("PyPI", "smolagents"),
    ("PyPI", "ollama"),
    ("PyPI", "openai-agents"),
    ("npm", "n8n"),
)
OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
CERT_PL_PHISHING_URL = "https://hole.cert.pl/domains/v2/domains.txt"
PHISHSTATS_API_URL = "https://phishstats.info:2096/api/phishing?_where=(score,gt,5)&_size=100&_sort=-date"
URLSCAN_SEARCH_URL = "https://urlscan.io/api/v1/search/?q={query}&size=10"

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
OSV_BULK_MODIFIED_CSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/modified_id.csv"
OSV_SUPPLY_CHAIN_ECOSYSTEMS: Tuple[str, ...] = ("npm", "PyPI", "Go", "crates.io", "Maven")
GITHUB_ADVISORIES_URL = "https://api.github.com/advisories"
GHSA_MALWARE_FEED_URL = "https://api.github.com/advisories?type=malware&per_page=30"
GHSA_CRITICAL_FEED_URL = "https://api.github.com/advisories?type=reviewed&severity=critical&per_page=20"
MITRE_ATLAS_STIX_URL = "https://raw.githubusercontent.com/mitre-atlas/atlas-navigator-data/main/dist/stix-atlas.json"
SPAMHAUS_DROP_JSON_URL = "https://www.spamhaus.org/drop/drop_v4.json"
EMERGING_THREATS_COMPROMISED_URL = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
K8S_OFFICIAL_CVE_FEED_URL = "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json"

SSLBL_IP_CSV_URL = "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv"
SSLBL_JA3_CSV_URL = "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv"
C2_TRACKER_ALL_CSV_URL = "https://raw.githubusercontent.com/montysecurity/C2-Tracker/main/data/all.csv"
C2_TRACKER_FRAMEWORK_TXT_URLS: Tuple[Tuple[str, str], ...] = (
    ("Cobalt Strike", "https://raw.githubusercontent.com/montysecurity/C2-Tracker/main/data/Cobalt%20Strike%20C2%20IPs.txt"),
    ("Sliver", "https://raw.githubusercontent.com/montysecurity/C2-Tracker/main/data/Sliver%20C2%20IPs.txt"),
    ("Havoc", "https://raw.githubusercontent.com/montysecurity/C2-Tracker/main/data/Havoc%20C2%20IPs.txt"),
    ("Mythic", "https://raw.githubusercontent.com/montysecurity/C2-Tracker/main/data/Mythic%20C2%20IPs.txt"),
    ("Brute Ratel", "https://raw.githubusercontent.com/montysecurity/C2-Tracker/main/data/Brute%20Ratel%20C4%20IPs.txt"),
)
FEODO_TRACKER_JSON_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
MSRC_CVRF_UPDATES_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
REDHAT_CVE_FEED_URL = "https://access.redhat.com/hydra/rest/securitydata/cve.json?per_page=25"
RANSOMWARE_LIVE_RECENT_URL = "https://api.ransomware.live/v2/recentvictims"
NUCLEI_CVE_INDEX_URL = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
VULNCHECK_KEV_URL = "https://api.vulncheck.com/v3/index/vulncheck-kev?cve={cve}"

MNEMONIC_PDNS_URL = "https://api.mnemonic.no/pdns/v3/{query}"
CIRCL_PDNS_URL = "https://www.circl.lu/pdns/query/{query}"
SECURITYTRAILS_DOMAIN_PDNS_URL = "https://api.securitytrails.com/v1/history/{domain}/dns/a"


# ---------------------------------------------------------------------------
# Bulk Ephemeral IOC Tiering (Default TTL Days)
# ---------------------------------------------------------------------------
BULK_EPHEMERAL_SOURCES: Dict[str, int] = {
    "tor-exit-list": 14,
    "firehol-level1": 14,
    "openphish": 14,
    "phishstats": 14,
    "cert-pl": 14,
    "threatbook-artex": 30,
    "threatbook-csai": 30,
    "threatbook-cyberstrike": 30,
}


def bulk_ioc_tier_attributes(source_id: str) -> Dict[str, Any]:
    """Return bulk-ephemeral lifecycle tier attributes when `source_id` is a high-churn list."""
    ttl = BULK_EPHEMERAL_SOURCES.get(str(source_id or "").strip().lower())
    if ttl is None:
        return {}
    return {
        "ioc_tier": "bulk_ephemeral",
        "ttl_days": int(ttl),
        "lifecycle_state": "active",
    }


# ---------------------------------------------------------------------------
# Lazy Extended Source Metadata Registry (preserves DEFAULT_SOURCES == 24)
# ---------------------------------------------------------------------------
EXTENDED_FEED_SOURCES: Dict[str, Tuple[str, str, str, str, str]] = {
    "tor-exit-list": (
        "Tor Bulk Exit List",
        "B",
        "network_feed",
        TOR_BULK_EXIT_URL,
        "Authoritative list of active Tor exit relay IPv4 addresses published by the Tor Project.",
    ),
    "firehol-level1": (
        "FireHOL Level 1 / Proxy & Anonymizer Netsets",
        "B",
        "network_feed",
        FIREHOL_LEVEL1_URL,
        "Aggregated high-confidence malicious IP/CIDR, botnet, and anonymizer netsets curated by FireHOL.",
    ),
    "bgpview-asn": (
        "BGPView IP-to-ASN & Prefix Lookup",
        "B",
        "whois_rdap",
        "https://bgpview.io",
        "Public BGP/RPKI ASN and prefix ownership registry for infrastructure & hosting classification.",
    ),
    "abuseipdb": (
        "AbuseIPDB Community Reputation API",
        "B",
        "commercial_api",
        "https://www.abuseipdb.com",
        "Crowdsourced abusive IP, Tor, VPN, and residential proxy classification with confidence scores.",
    ),
    "abusech-urlhaus": (
        "abuse.ch URLhaus",
        "A",
        "malware_feed",
        "https://urlhaus.abuse.ch",
        "Curated malicious URL and payload distribution intelligence operated by abuse.ch.",
    ),
    "openphish": (
        "OpenPhish Active Phishing Feed",
        "B",
        "malware_feed",
        OPENPHISH_FEED_URL,
        "Continuous feed of verified active phishing & credential-harvesting URLs.",
    ),
    "phishstats": (
        "PhishStats Real-Time Phishing Feed",
        "B",
        "malware_feed",
        "https://phishstats.info",
        "Real-time scored phishing URL, domain, and brand-impersonation telemetry.",
    ),
    "cert-pl": (
        "CERT Polska Phishing Warning List",
        "A",
        "phishing_feed",
        "https://hole.cert.pl",
        "Official CERT Polska (NASK) vetted daily phishing and smishing domain warning list.",
    ),
    "urlscan-io": (
        "URLScan.io Public Search API",
        "B",
        "sandbox",
        "https://urlscan.io",
        "Automated web sandbox verdicts, DOM/brand detection, and phishing infrastructure telemetry.",
    ),
    "osv-dev": (
        "OSV.dev Open Source Vulnerability Database",
        "A",
        "vulnerability_catalog",
        "https://osv.dev",
        "Google-backed distributed open-source vulnerability schema across PyPI, npm, Go, Maven, and Linux distros.",
    ),
    "github-advisory": (
        "GitHub Advisory Database (GHSA)",
        "A",
        "vulnerability_catalog",
        "https://github.com/advisories",
        "Reviewed security advisories, GHSA↔CVE mappings, and patched package versions maintained by GitHub.",
    ),
    "ghsa-malware": (
        "GitHub Advisory Database (Malware Packages)",
        "A",
        "supply_chain_feed",
        "https://github.com/advisories?query=type%3Amalware",
        "GitHub Advisory Database malicious package feed tracking compromised npm, PyPI, Go, Maven, and NuGet packages.",
    ),
    "openssf-malicious-packages": (
        "OpenSSF Malicious Packages (OSV Bulk)",
        "A",
        "supply_chain_feed",
        "https://osv.dev",
        "OpenSSF Malicious Packages (MAL-*) repository ingested via keyless OSV ecosystem bulk feeds across npm, PyPI, Go, crates.io, and Maven.",
    ),
    "abusech-sslbl": (
        "abuse.ch SSL Blacklist (SSLBL)",
        "A",
        "malware_feed",
        "https://sslbl.abuse.ch",
        "Malicious botnet/C2 TLS server IPs and JA3 client/server fingerprints maintained by abuse.ch.",
    ),
    "c2-trackers": (
        "Multi-Framework Open C2 Trackers",
        "B",
        "malware_feed",
        C2_TRACKER_ALL_CSV_URL,
        "Continuous internet-wide fingerprinting of Cobalt Strike, Sliver, Havoc, Mythic, and Brute Ratel C2 servers.",
    ),
    "ransomware-live": (
        "Ransomware.live Victim & Leak Tracker",
        "B",
        "threat_report",
        "https://www.ransomware.live",
        "Aggregated ransomware extortion group leak-site claims and victim telemetry.",
    ),
    "nuclei-poc-tracker": (
        "Nuclei Templates & Exploit PoC Index",
        "B",
        "vulnerability_catalog",
        "https://github.com/projectdiscovery/nuclei-templates",
        "Early-warning index of CVEs with public automated Nuclei templates or Trickest/GitHub PoC exploits.",
    ),
    "vulncheck-kev": (
        "VulnCheck Known Exploited Vulnerabilities",
        "A",
        "vulnerability_catalog",
        "https://vulncheck.com",
        "Expanded Known Exploited Vulnerabilities (KEV) and weaponization telemetry.",
    ),
    "mnemonic-pdns": (
        "Mnemonic PassiveDNS API",
        "B",
        "passive_dns",
        "https://api.mnemonic.no/pdns/v3/",
        "Historical Passive DNS resolution corpus for temporal IP↔domain infrastructure correlation.",
    ),
    "circl-pdns": (
        "CIRCL Passive DNS API",
        "A",
        "passive_dns",
        "https://www.circl.lu/services/passive-dns/",
        "Authoritative historical Passive DNS operated by CIRCL.",
    ),
    "securitytrails-pdns": (
        "SecurityTrails Historical DNS API",
        "B",
        "passive_dns",
        "https://securitytrails.com",
        "Commercial historical DNS A/AAAA/MX/NS change timeline.",
    ),
    "cloudflare-radar": (
        "Cloudflare Radar Security & Routing Telemetry",
        "A",
        "network_telemetry",
        "https://radar.cloudflare.com/security/",
        "Global domain popularity rankings, ASN classification, BGP hijack/route-leak telemetry, and Internet attack analytics.",
    ),
    "cloudflare-urlscanner": (
        "Cloudflare URL Scanner API",
        "B",
        "sandbox",
        "https://radar.cloudflare.com/scan",
        "Automated URL inspection verdicts, resolved hosts, and phishing telemetry via Cloudflare Security Center.",
    ),
    "tranco-ranking": (
        "Tranco Top-Sites Domain Ranking List",
        "A",
        "network_telemetry",
        "https://tranco-list.eu/",
        "Manipulation-resistant research top-1M domain ranking aggregating Cloudflare Radar, Chrome UX, Cisco Umbrella, and Majestic.",
    ),
    "ripestat-rpki": (
        "RIPEstat Network Info & RPKI Validation API",
        "A",
        "network_telemetry",
        "https://stat.ripe.net/",
        "Authoritative RIPE NCC routing registry and RPKI ROA validation state (valid / invalid_asn / invalid_length / unknown).",
    ),
    "mitre-atlas": (
        "MITRE ATLAS AI/ML Adversarial Threat Matrix",
        "A",
        "knowledge_base",
        "https://atlas.mitre.org/",
        "Authoritative MITRE ATLAS adversarial tactics and techniques targeting AI/ML models, LLMs, and agentic systems (AML.T*).",
    ),
    "spamhaus-drop": (
        "Spamhaus DROP Spammer & Botnet Netblocks",
        "A",
        "network_feed",
        "https://www.spamhaus.org/drop/",
        "Don't Route Or Peer (DROP) high-confidence hijacked/bulletproof netblocks abused by spammers, BEC operators, and botnets.",
    ),
    "emerging-threats": (
        "Proofpoint Emerging Threats Compromised IPs",
        "B",
        "network_feed",
        EMERGING_THREATS_COMPROMISED_URL,
        "Community-curated list of actively compromised hosts conducting SSH/RDP brute-force, exploit scanning, and botnet activity.",
    ),
    "k8s-cve-feed": (
        "Kubernetes Official Security CVE Feed",
        "A",
        "vulnerability_catalog",
        "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/",
        "Authoritative Kubernetes SIG Security CVE feed with CVSS ratings and upstream issue advisories.",
    ),
    "abusech-feodo": (
        "abuse.ch Feodo Tracker Botnet C2 Feed",
        "A",
        "network_feed",
        FEODO_TRACKER_JSON_URL,
        "Authoritative abuse.ch Feodo Tracker feed of active botnet C2 IPv4 endpoints (Emotet, QakBot, Pikabot, Dridex).",
    ),
    "msrc-updates": (
        "Microsoft Security Response Center (MSRC) CVRF Updates",
        "A",
        "vulnerability_catalog",
        MSRC_CVRF_UPDATES_URL,
        "Official Microsoft Security Response Center monthly security update releases and CVRF index.",
    ),
    "redhat-security-data": (
        "Red Hat Security Data CVE Feed",
        "A",
        "vulnerability_catalog",
        REDHAT_CVE_FEED_URL,
        "Official Red Hat Product Security CVE API providing CVSSv3 vectors, CWEs, severity, and kernel/enterprise Linux flaw data.",
    ),
    "enisa-euvd": (
        "ENISA European Vulnerability Database (EUVD)",
        "A",
        "vulnerability-feed",
        ENISA_EUVD_EXPLOITED_URL,
        "Official European Union Agency for Cybersecurity (ENISA) catalog of actively exploited vulnerabilities and vendor advisories.",
    ),
    "poc-in-github": (
        "PoC-in-GitHub Public Exploit Index",
        "B",
        "vulnerability_catalog",
        "https://github.com/nomi-sec/PoC-in-GitHub",
        "Automated index mapping CVEs to public Proof-of-Concept exploit repositories on GitHub.",
    ),
    "cloud-provider-ip-ranges": (
        "Official Cloud Provider IP Ranges (AWS / GCP)",
        "A",
        "knowledge-base",
        AWS_IP_RANGES_URL,
        "Official published IPv4/IPv6 CIDR blocks operated by AWS and Google Cloud Platform for benign-vs-malicious attribution.",
    ),
    "osv-ai-ecosystem": (
        "OSV.dev AI/ML & MCP Ecosystem Vulnerabilities",
        "A",
        "vulnerability_catalog",
        "https://osv.dev/",
        "Targeted vulnerability stream across core AI/LLM/agentic packages (langchain, llama-index, vllm, transformers, mlflow, mcp).",
    ),
    "deps-dev": (
        "Google Open Source Insights (deps.dev)",
        "A",
        "supply_chain_intel",
        "https://deps.dev/",
        "Authoritative open-source package metadata, source repository links, advisories, and OpenSSF Scorecard ratings.",
    ),
}

IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
GHSA_RE = re.compile(r"^GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}$", re.IGNORECASE)
JA3_RE = re.compile(r"^[0-9a-f]{32}$", re.IGNORECASE)

ANONYMIZER_HOSTING_KEYWORDS: Tuple[Tuple[str, str], ...] = (
    ("tor ", "anonymizer-tor"),
    ("mullvad", "anonymizer-vpn"),
    ("nordvpn", "anonymizer-vpn"),
    ("protonvpn", "anonymizer-vpn"),
    ("expressvpn", "anonymizer-vpn"),
    ("surfshark", "anonymizer-vpn"),
    ("private internet access", "anonymizer-vpn"),
    ("digitalocean", "cloud-hosting"),
    ("hetzner", "cloud-hosting"),
    ("ovh", "cloud-hosting"),
    ("vultr", "cloud-hosting"),
    ("linode", "cloud-hosting"),
    ("akamai", "cloud-hosting"),
    ("choopa", "cloud-hosting"),
    ("contabo", "cloud-hosting"),
    ("frantech", "bulletproof-hosting"),
    ("buyvm", "cloud-hosting"),
    ("tzulo", "anonymizer-proxy"),
    ("m247", "anonymizer-vpn"),
    ("datacamp", "anonymizer-vpn"),
)

# Canonical normalization map for multi-framework C2 trackers
C2_FRAMEWORK_ALIASES: Dict[str, str] = {
    "cobaltstrike": "Cobalt Strike",
    "cobalt strike": "Cobalt Strike",
    "cobalt-strike": "Cobalt Strike",
    "sliver": "Sliver",
    "havoc": "Havoc",
    "mythic": "Mythic",
    "bruteratel": "Brute Ratel C4",
    "brute ratel": "Brute Ratel C4",
    "bruteratelc4": "Brute Ratel C4",
    "brute-ratel": "Brute Ratel C4",
    "metasploit": "Metasploit",
    "covenant": "Covenant",
    "empire": "Empire",
    "deimos": "DeimosC2",
    "deimosc2": "DeimosC2",
    "poshc2": "PoshC2",
    "asyncrat": "AsyncRAT",
    "dcrat": "DCRat",
    "remcos": "Remcos",
}


# ---------------------------------------------------------------------------
# Small Reusable Helpers
# ---------------------------------------------------------------------------


def ensure_extended_feed_source(db: CTIGraphDB, source_id: str) -> str:
    """Lazily register extended CTI feed metadata without altering baseline seeds."""
    meta = EXTENDED_FEED_SOURCES.get(source_id)
    if not meta:
        return source_id
    name, rating, stype, url, rationale = meta
    return db.register_source(
        source_id=source_id,
        name=name,
        admiralty_reliability=rating,
        source_type=stype,
        url=url,
        reliability_rationale=rationale,
    )


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_ts_iso(value: Any, fallback: Optional[str] = None) -> Optional[str]:
    """Normalize epoch seconds/millis or ISO-like timestamps to `YYYY-MM-DDTHH:MM:SSZ`."""
    if value is None or value == "":
        return fallback
    if isinstance(value, (int, float)):
        sec = float(value)
        if sec > 1e12:
            sec /= 1000.0
        try:
            return dt.datetime.fromtimestamp(sec, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, TypeError, OverflowError):
            return fallback
    raw = str(value).strip()
    if not raw:
        return fallback
    if raw.isdigit():
        return _parse_ts_iso(int(raw), fallback=fallback)
    for cand in (raw, raw.replace(" ", "T")):
        clean = cand[:-1] + "+00:00" if cand.endswith("Z") else cand
        try:
            parsed = dt.datetime.fromisoformat(clean)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.timezone.utc)
            return parsed.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, TypeError, OverflowError):
            pass
    for fmt in ("%Y-%m-%d", "%Y-%m-%d %H:%M:%S", "%Y/%m/%d"):
        try:
            parsed = dt.datetime.strptime(raw[:19], fmt).replace(tzinfo=dt.timezone.utc)
            return parsed.strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, TypeError, OverflowError):
            pass
    return fallback


_NON_ROUTABLE_V4_NETS: Tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)


def _is_valid_public_ipv4(ip_str: str) -> bool:
    """Return True if `ip_str` is a valid routable/public IPv4 (allowing TEST-NET docs for offline tests)."""
    try:
        addr = ipaddress.IPv4Address(ip_str.strip())
    except (ValueError, TypeError):
        return False
    return not any(addr in net for net in _NON_ROUTABLE_V4_NETS)


def _is_valid_public_cidr(cidr_str: str) -> bool:
    """Return True if `cidr_str` is a valid non-RFC1918/non-loopback IPv4 network prefix."""
    try:
        net = ipaddress.IPv4Network(cidr_str.strip(), strict=False)
    except (ValueError, TypeError):
        return False
    return net.prefixlen >= 8 and not any(net.overlaps(bad) for bad in _NON_ROUTABLE_V4_NETS)


def _extract_host(indicator_value: str) -> Tuple[str, str]:
    """Return `(host_ip, host_domain)` extracted from an IP, domain, host:port, or URL."""
    raw = (indicator_value or "").strip()
    if not raw:
        return "", ""
    if _is_valid_public_ipv4(raw):
        return raw, ""
    host = raw
    if "://" in raw:
        host = (urlparse(raw).hostname or "").strip().lower().rstrip(".")
    elif ":" in raw and not raw.startswith("["):
        cand = raw.split(":", 1)[0].strip().lower()
        if IPV4_RE.fullmatch(cand) or DOMAIN_RE.fullmatch(cand):
            host = cand
    else:
        host = raw.lower().rstrip(".")
    if _is_valid_public_ipv4(host):
        return host, ""
    if DOMAIN_RE.fullmatch(host):
        return "", host
    return "", ""


def _classify_asn_anonymizer(org_name: str, asn_str: str = "") -> str:
    """Classify ASN/organization descriptions into cloud, VPN, Tor, or hosting hints."""
    low = f"{org_name} {asn_str}".lower()
    for kw, label in ANONYMIZER_HOSTING_KEYWORDS:
        if kw in low:
            return label
    cloud_res = classify_hosting_provider_asn(org_name, asn_str)
    if isinstance(cloud_res, dict) and cloud_res.get("provider_category"):
        return str(cloud_res["provider_category"])
    return ""


def _normalize_c2_framework_name(raw_name: str) -> str:
    clean = re.sub(r"\s+", " ", (raw_name or "").strip())
    if not clean:
        return "Unknown C2"
    low = clean.lower().replace("_", " ")
    for key, canon in C2_FRAMEWORK_ALIASES.items():
        if key in low:
            return canon
    return clean.title() if clean.islower() else clean


def _safe_host_tags_from_pdns(
    db: CTIGraphDB,
    source_entity_id: str,
    target_entity_id: str,
    *,
    sid: str,
    snippet: str,
    ref_url: str,
    first_seen: Optional[str],
    last_seen: Optional[str],
    rel_attrs: Dict[str, Any],
) -> None:
    """Persist temporally bounded `COMMUNICATES_WITH` edge for Passive DNS."""
    obs = last_seen or first_seen or _utc_now_iso()
    db.upsert_relationship(
        source_id=source_entity_id,
        relationship_type="COMMUNICATES_WITH",
        target_id=target_entity_id,
        evidence_source_id=sid,
        epistemic_claim="REPORTED",
        evidence_snippet=snippet,
        evidence_grade=4,
        observed_at=obs,
        source_reference=ref_url,
        valid_from=first_seen or obs,
        valid_until=last_seen or obs,
        relationship_attributes=rel_attrs,
    )


# ---------------------------------------------------------------------------
# Pillar 1: Anonymizer, Hosting, Phishing & active URLhaus Feeds
# ---------------------------------------------------------------------------


def _non_200_feed_result(source_id: str, status: int, body: Optional[str]) -> Optional[Dict[str, Any]]:
    """Return early feed result for 304 Not Modified or non-200 HTTP failures."""
    if status == 304:
        return {"source": source_id, "status": 304, "ingested": 0, "not_modified": True}
    if status != 200 or not body:
        return {"source": source_id, "status": status, "ingested": 0, "error": f"HTTP {status}"}
    return None


def _sync_ipv4_line_feed(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    source_id: str,
    url: str,
    infra_name: str,
    infra_sub_type: str,
    infra_description: str,
    indicator_desc_fmt: str,
    snippet_fmt: str,
    tags: Sequence[str],
    base_attrs: Dict[str, Any],
    evidence_grade: int = 4,
    ttl_seconds: int = 3600,
    force_refresh: bool = False,
    max_ips: int = 2500,
) -> Dict[str, Any]:
    """Shared pipeline for newline-delimited public IPv4 feeds with `HOSTED_ON` graph linking."""
    status, body, from_cache = http.get_cached_or_fetch(
        url,
        headers={"Accept": "text/plain"},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id=source_id,
    )
    early = _non_200_feed_result(source_id, status, body)
    if early is not None:
        return early

    sid = ensure_extended_feed_source(db, source_id)
    now_iso = _utc_now_iso()
    infra_id, _ = db.upsert_entity(
        entity_type="infrastructure",
        canonical_name=infra_name,
        sub_type=infra_sub_type,
        source_id=sid,
        description=infra_description,
        observed_at=now_iso,
        attributes={**base_attrs, "feed_url": url},
    )

    ingested = 0
    skipped = 0
    for line in body.splitlines():
        cand = line.split("#", 1)[0].strip()
        if not cand:
            continue
        if not _is_valid_public_ipv4(cand) or check_warninglist(cand, "ipv4-addr"):
            skipped += 1
            continue
        if ingested >= max_ips:
            break
        tier_attrs = bulk_ioc_tier_attributes(source_id)
        eid, _ = db.upsert_entity(
            entity_type="indicator",
            canonical_name=cand,
            sub_type="ipv4-addr",
            source_id=sid,
            description=indicator_desc_fmt.format(ip=cand),
            tags=list(tags),
            observed_at=now_iso,
            evidence_reference=url,
            attributes={**base_attrs, **tier_attrs},
        )
        db.upsert_relationship(
            source_id=eid,
            relationship_type="HOSTED_ON",
            target_id=infra_id,
            evidence_source_id=sid,
            epistemic_claim="REPORTED",
            evidence_snippet=snippet_fmt.format(ip=cand),
            evidence_grade=evidence_grade,
            observed_at=now_iso,
            source_reference=url,
            relationship_attributes=dict(base_attrs),
        )
        ingested += 1

    return {
        "source": source_id,
        "status": status,
        "from_cache": bool(from_cache),
        "ingested": ingested,
        "skipped": skipped,
    }


def sync_tor_exit_list(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    url: str = TOR_BULK_EXIT_URL,
    ttl_seconds: int = 3600,
    force_refresh: bool = False,
    max_ips: int = 2500,
) -> Dict[str, Any]:
    """Ingest Tor Bulk Exit List IPv4 relay nodes into canonical `indicator` + `HOSTED_ON`."""
    return _sync_ipv4_line_feed(
        db,
        http,
        source_id="tor-exit-list",
        url=url,
        infra_name="Tor Exit Relay Network",
        infra_sub_type="anonymizer-network",
        infra_description="Public Tor exit relays observed on the Tor Bulk Exit List.",
        indicator_desc_fmt="Active Tor exit relay node ({ip}).",
        snippet_fmt="Tor Project bulk exit list reports {ip} as an active Tor exit relay.",
        tags=["anonymizer", "tor-exit"],
        base_attrs={
            "is_anonymizer": True,
            "anonymizer_type": "tor-exit",
            "anonymizer_sources": ["tor-exit-list"],
        },
        evidence_grade=5,
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        max_ips=max_ips,
    )


def sync_emerging_threats_feed(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    url: str = EMERGING_THREATS_COMPROMISED_URL,
    ttl_seconds: int = 3600,
    force_refresh: bool = False,
    max_ips: int = 500,
) -> Dict[str, Any]:
    """Ingest Proofpoint Emerging Threats Compromised IPs into canonical `indicator` + `HOSTED_ON`."""
    return _sync_ipv4_line_feed(
        db,
        http,
        source_id="emerging-threats",
        url=url,
        infra_name="Emerging Threats Compromised Hosts",
        infra_sub_type="compromised-infrastructure",
        infra_description="Public IPv4 hosts actively flagged on Proofpoint Emerging Threats Compromised IPs.",
        indicator_desc_fmt="Active compromised/attacking IPv4 ({ip}) from Emerging Threats.",
        snippet_fmt="Proofpoint Emerging Threats lists {ip} as an actively compromised host.",
        tags=["domain:network", "emerging-threats", "compromised-host"],
        base_attrs={
            "emerging_threats_listed": True,
            "intel_domains": ["network"],
        },
        evidence_grade=4,
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        max_ips=max_ips,
    )


def sync_firehol_ip_feed(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    url: str = FIREHOL_LEVEL1_URL,
    ttl_seconds: int = 3600,
    force_refresh: bool = False,
    max_entries: int = 2500,
) -> Dict[str, Any]:
    """Ingest FireHOL Level 1 / proxy/anonymizer IPs and CIDRs."""
    status, body, from_cache = http.get_cached_or_fetch(
        url,
        headers={"Accept": "text/plain"},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id="firehol-level1",
    )
    if status != 200 or not body:
        return {"source": "firehol-level1", "status": status, "ingested": 0, "error": f"HTTP {status}"}

    sid = ensure_extended_feed_source(db, "firehol-level1")
    now_iso = _utc_now_iso()
    infra_id, _ = db.upsert_entity(
        entity_type="infrastructure",
        canonical_name="FireHOL Level 1 Blocklist",
        sub_type="anonymizer-network",
        source_id=sid,
        description="High-confidence malicious IP, scanner, and anonymizer netsets from FireHOL.",
        observed_at=now_iso,
        attributes={"feed_url": url},
    )

    ingested = 0
    skipped = 0
    for raw in body.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if ingested >= max_entries:
            break
        if "/" in line:
            if not _is_valid_public_cidr(line):
                skipped += 1
                continue
            sub_t = "ipv4-cidr"
        else:
            if not _is_valid_public_ipv4(line) or check_warninglist(line, "ipv4-addr"):
                skipped += 1
                continue
            sub_t = "ipv4-addr"
        eid, _ = db.upsert_entity(
            entity_type="indicator",
            canonical_name=line,
            sub_type=sub_t,
            source_id=sid,
            description=f"FireHOL Level 1 high-confidence malicious/anonymizer {sub_t}: {line}.",
            tags=["firehol", "anonymizer-or-scanner"],
            observed_at=now_iso,
            evidence_reference=url,
            attributes={
                "firehol_listed": True,
                "is_anonymizer": True,
                "anonymizer_sources": ["firehol-level1"],
                **bulk_ioc_tier_attributes("firehol-level1"),
            },
        )
        db.upsert_relationship(
            source_id=eid,
            relationship_type="HOSTED_ON",
            target_id=infra_id,
            evidence_source_id=sid,
            epistemic_claim="REPORTED",
            evidence_snippet=f"FireHOL Level 1 feed lists {line} as abusive/anonymizing netspace.",
            evidence_grade=4,
            observed_at=now_iso,
            source_reference=url,
        )
        ingested += 1

    return {
        "source": "firehol-level1",
        "status": status,
        "from_cache": bool(from_cache),
        "ingested": ingested,
        "skipped": skipped,
    }


def enrich_ip_asn_and_anonymizer(
    db: CTIGraphDB,
    http: CachedHttpClient,
    indicator_id: str,
    canonical_name: str,
    host_ip: str,
    notes: List[str],
) -> None:
    """Enrich public IPv4 with BGPView ASN classification + optional AbuseIPDB reputation."""
    if not _is_valid_public_ipv4(host_ip) or check_warninglist(host_ip, "ipv4-addr"):
        return

    # 1. BGPView IP-to-ASN (keyless)
    try:
        bgp_url = BGPVIEW_IP_URL.format(ip=host_ip)
        status, body, _ = http.get_cached_or_fetch(
            bgp_url,
            headers={"Accept": "application/json"},
            ttl_seconds=7 * 86400,
            source_id="bgpview-asn",
        )
        if status == 200 and body:
            payload = json.loads(body)
            data = payload.get("data") if isinstance(payload, dict) else None
            if isinstance(data, dict):
                prefixes = data.get("prefixes") or []
                asns = []
                primary_org = ""
                primary_asn = ""
                primary_prefix = ""
                primary_cc = ""
                for pref in prefixes[:3]:
                    if not isinstance(pref, dict):
                        continue
                    primary_prefix = primary_prefix or str(pref.get("prefix") or "")
                    for asn_obj in pref.get("asns") or []:
                        if isinstance(asn_obj, dict) and asn_obj.get("asn"):
                            asn_num = f"AS{asn_obj['asn']}"
                            org = str(asn_obj.get("description") or asn_obj.get("name") or "").strip()
                            cc = str(asn_obj.get("country_code") or "").strip()
                            asns.append({"asn": asn_num, "name": org, "country": cc})
                            if not primary_asn:
                                primary_asn = asn_num
                                primary_org = org
                                primary_cc = cc
                if primary_asn or primary_org:
                    sid = ensure_extended_feed_source(db, "bgpview-asn")
                    cls_tag = _classify_asn_anonymizer(primary_org, primary_asn)
                    is_anon = cls_tag.startswith("anonymizer-")
                    attrs: Dict[str, Any] = {
                        "bgp_asn": primary_asn,
                        "bgp_org": primary_org,
                        "bgp_prefix": primary_prefix,
                        "bgp_country": primary_cc,
                        "bgp_asns": asns[:5],
                    }
                    if cls_tag:
                        attrs["asn_hosting_classification"] = cls_tag
                    if is_anon:
                        attrs["is_anonymizer"] = True
                        attrs["anonymizer_type"] = cls_tag
                    db.upsert_entity(
                        entity_type="indicator",
                        canonical_name=canonical_name,
                        source_id=sid,
                        observed_at=_utc_now_iso(),
                        attributes=attrs,
                    )
                    infra_name = f"{primary_asn} ({primary_org})".strip() if primary_org else primary_asn
                    infra_id, _ = db.upsert_entity(
                        entity_type="infrastructure",
                        canonical_name=infra_name,
                        sub_type=cls_tag or "asn-cluster",
                        source_id=sid,
                        description=f"BGP ASN {primary_asn} prefix {primary_prefix} ({primary_org}).",
                        observed_at=_utc_now_iso(),
                    )
                    db.upsert_relationship(
                        source_id=indicator_id,
                        relationship_type="HOSTED_ON",
                        target_id=infra_id,
                        evidence_source_id=sid,
                        epistemic_claim="REPORTED",
                        evidence_snippet=f"BGPView resolved {host_ip} to {infra_name} ({primary_prefix}).",
                        evidence_grade=5,
                        observed_at=_utc_now_iso(),
                        source_reference=bgp_url,
                    )
                    notes.append(f"Enriched {host_ip} via BGPView ({infra_name}, class={cls_tag or 'standard'})")
    except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        notes.append(f"BGPView ASN lookup skipped: {exc}")

    # 2. Optional AbuseIPDB v2 lookup if ABUSEIPDB_API_KEY is present
    ab_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    if ab_key:
        try:
            ab_url = ABUSEIPDB_CHECK_URL.format(ip=host_ip)
            status, body, _ = http.get_cached_or_fetch(
                ab_url,
                headers={"Key": ab_key, "Accept": "application/json"},
                ttl_seconds=48 * 3600,
                source_id="abuseipdb",
            )
            if status == 200 and body:
                adata = (json.loads(body) or {}).get("data") or {}
                if isinstance(adata, dict) and adata:
                    conf = int(adata.get("abuseConfidenceScore") or 0)
                    is_tor = bool(adata.get("isTor", False))
                    usage = str(adata.get("usageType") or "")
                    isp = str(adata.get("isp") or "")
                    total_rep = int(adata.get("totalReports") or 0)
                    sid = ensure_extended_feed_source(db, "abuseipdb")
                    is_anon_usage = is_tor or any(
                        tok in usage.lower() for tok in ("proxy", "vpn", "anonym", "data center", "hosting", "transit")
                    )
                    db.upsert_entity(
                        entity_type="indicator",
                        canonical_name=canonical_name,
                        source_id=sid,
                        observed_at=_parse_ts_iso(adata.get("lastReportedAt"), _utc_now_iso()),
                        attributes={
                            "abuseipdb_confidence": conf,
                            "abuseipdb_total_reports": total_rep,
                            "abuseipdb_usage_type": usage,
                            "abuseipdb_isp": isp,
                            "abuseipdb_is_tor": is_tor,
                            **({"is_anonymizer": True} if is_anon_usage else {}),
                        },
                        is_benign_claim=bool(adata.get("isWhitelisted")),
                    )
                    notes.append(
                        f"Enriched {host_ip} via AbuseIPDB (score={conf}%, reports={total_rep}, tor={is_tor})"
                    )
        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            notes.append(f"AbuseIPDB lookup skipped: {exc}")


def sync_urlhaus_recent(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    url: str = URLHAUS_RECENT_JSON_URL,
    ttl_seconds: int = 1800,
    force_refresh: bool = False,
    max_items: int = 500,
    auth_key: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Ingest active abuse.ch URLhaus recent malicious URLs & payload families.
    When `ABUSECH_AUTH_KEY` / `URLHAUS_AUTH_KEY` is configured, queries the
    authenticated v1 REST API (`Auth-Key` header) and falls back to the
    authenticated v2 CSV export; otherwise attempts legacy URLs and skips
    cleanly without error if retired (`410`/`401`/`403`).
    """
    eff_key = (
        auth_key
        or os.environ.get("ABUSECH_AUTH_KEY")
        or os.environ.get("URLHAUS_AUTH_KEY")
        or ""
    ).strip()

    if eff_key and url == URLHAUS_RECENT_JSON_URL:
        status, body, from_cache = http.get_cached_or_fetch(
            URLHAUS_API_RECENT_URL,
            headers={"Accept": "application/json", "Auth-Key": eff_key},
            ttl_seconds=ttl_seconds,
            force_refresh=force_refresh,
            source_id="abusech-urlhaus",
        )
        if status != 200 or not body:
            auth_csv_url = (
                f"https://urlhaus-api.abuse.ch/v2/files/exports/{quote_plus(eff_key)}/recent.csv"
            )
            status, body, from_cache = http.get_cached_or_fetch(
                auth_csv_url,
                headers={"Accept": "text/csv, text/plain"},
                ttl_seconds=ttl_seconds,
                force_refresh=force_refresh,
                source_id="abusech-urlhaus",
            )
    else:
        headers = {"Accept": "application/json, text/csv, text/plain"}
        if eff_key:
            headers["Auth-Key"] = eff_key
        status, body, from_cache = http.get_cached_or_fetch(
            url,
            headers=headers,
            ttl_seconds=ttl_seconds,
            force_refresh=force_refresh,
            source_id="abusech-urlhaus",
        )
        if (status != 200 or not body) and url == URLHAUS_RECENT_JSON_URL:
            status, body, from_cache = http.get_cached_or_fetch(
                URLHAUS_RECENT_CSV_URL,
                headers={"Accept": "text/csv, text/plain"},
                ttl_seconds=ttl_seconds,
                force_refresh=force_refresh,
                source_id="abusech-urlhaus",
            )

    if status != 200 or not body:
        if not eff_key and status in (401, 403, 410):
            return {
                "source": "abusech-urlhaus",
                "status": "SKIPPED",
                "requires_auth_key": True,
                "ingested": 0,
                "error": None,
                "note": "Set ABUSECH_AUTH_KEY (free at https://auth.abuse.ch/) to enable",
            }
        return {"source": "abusech-urlhaus", "status": status, "ingested": 0, "error": f"HTTP {status}"}

    default_ref = "https://urlhaus.abuse.ch/" if eff_key else url
    sid = ensure_extended_feed_source(db, "abusech-urlhaus")
    entries: List[Dict[str, Any]] = []
    stripped = body.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        parsed = json.loads(body)
        if isinstance(parsed, dict):
            # Support both {"urls": [...]} and {"<id>": [{...}]} dict shapes
            if isinstance(parsed.get("urls"), list):
                entries = [u for u in parsed["urls"] if isinstance(u, dict)]
            else:
                for val in parsed.values():
                    if isinstance(val, list):
                        for item in val:
                            if isinstance(item, dict) and item.get("url"):
                                entries.append(item)
        elif isinstance(parsed, list):
            entries = [u for u in parsed if isinstance(u, dict)]
    else:
        lines = [ln for ln in body.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        reader = csv.reader(io.StringIO("\n".join(lines)))
        for row in reader:
            if len(row) >= 3 and row[2].startswith(("http://", "https://")):
                entries.append(
                    {
                        "id": row[0],
                        "dateadded": row[1],
                        "url": row[2],
                        "url_status": row[3] if len(row) > 3 else "",
                        "last_online": row[4] if len(row) > 4 else "",
                        "threat": row[5] if len(row) > 5 else "",
                        "tags": [t.strip() for t in row[6].split(",") if t.strip()] if len(row) > 6 and row[6] != "None" else [],
                        "urlhaus_reference": row[7] if len(row) > 7 and row[7].strip() else default_ref,
                    }
                )

    ingested = 0
    linked_malware = 0
    for item in entries:
        if ingested >= max_items:
            break
        bad_url = str(item.get("url") or "").strip()
        if not bad_url or check_warninglist(bad_url, "url"):
            continue
        obs_ts = _parse_ts_iso(
            item.get("last_online") or item.get("date_added") or item.get("dateadded"),
            _utc_now_iso(),
        )
        raw_tags = item.get("tags") or []
        if isinstance(raw_tags, str):
            tags = [t.strip() for t in raw_tags.split(",") if t.strip()]
        else:
            tags = [str(t).strip() for t in raw_tags if str(t).strip()]
        threat = str(item.get("threat") or "malware_download").strip()
        ref = str(item.get("urlhaus_reference") or default_ref)

        url_id, _ = db.upsert_entity(
            entity_type="indicator",
            canonical_name=bad_url,
            sub_type="url",
            source_id=sid,
            description=f"URLhaus active payload URL ({threat}; status={item.get('url_status') or 'unknown'}).",
            tags=list(dict.fromkeys(["urlhaus", threat] + tags))[:12],
            observed_at=obs_ts,
            evidence_reference=ref,
            attributes={
                "urlhaus_status": item.get("url_status") or "",
                "urlhaus_threat": threat,
                "urlhaus_tags": tags[:10],
            },
        )
        ingested += 1

        h_ip, h_dom = _extract_host(bad_url)
        host_val = h_ip or h_dom
        host_sub = "ipv4-addr" if h_ip else ("domain-name" if h_dom else "")
        wl_kind = "ipv4-addr" if h_ip else "domain-name"
        if host_val and not check_warninglist(host_val, wl_kind):
            hid, _ = db.upsert_entity(
                entity_type="indicator",
                canonical_name=host_val,
                sub_type=host_sub,
                source_id=sid,
                description=f"Host serving malicious URLhaus payload ({threat}).",
                tags=["urlhaus"],
                observed_at=obs_ts,
                evidence_reference=ref,
            )
            db.upsert_relationship(
                source_id=url_id,
                relationship_type="COMMUNICATES_WITH",
                target_id=hid,
                evidence_source_id=sid,
                epistemic_claim="REPORTED",
                evidence_snippet=f"URLhaus URL {bad_url} resolves to host {host_val}.",
                evidence_grade=5,
                observed_at=obs_ts,
                source_reference=ref,
            )

        for tag in tags[:2]:
            if len(tag) >= 3 and tag.lower() not in ("elf", "exe", "dll", "sh", "zip", "rar", "32", "64", "x86", "arm"):
                mid, _ = db.upsert_entity(
                    entity_type="malware",
                    canonical_name=tag,
                    sub_type="payload",
                    source_id=sid,
                    description=f"Malware family tagged by URLhaus ({tag}).",
                    observed_at=obs_ts,
                )
                db.upsert_relationship(
                    source_id=url_id,
                    relationship_type="INDICATES",
                    target_id=mid,
                    evidence_source_id=sid,
                    epistemic_claim="REPORTED",
                    evidence_snippet=f"URLhaus attributed {bad_url} to malware tag '{tag}'.",
                    evidence_grade=4,
                    observed_at=obs_ts,
                    source_reference=ref,
                )
                linked_malware += 1

    return {
        "source": "abusech-urlhaus",
        "status": status,
        "from_cache": bool(from_cache),
        "ingested": ingested,
        "linked_malware": linked_malware,
    }


def _ingest_phishing_url_records(
    db: CTIGraphDB,
    *,
    source_id: str,
    records: Sequence[Dict[str, Any]],
    ref_url: str,
) -> int:
    sid = ensure_extended_feed_source(db, source_id)
    ingested = 0
    for rec in records:
        purl = str(rec.get("url") or "").strip()
        if not purl or check_warninglist(purl, "url"):
            continue
        obs_ts = _parse_ts_iso(rec.get("date"), _utc_now_iso())
        is_aitm_hint = any(
            tok in purl.lower()
            for tok in ("login.micro", "office365", "microsoftonline", "auth-", "sso-", "evilginx", "oauth")
        )
        tags = ["phishing", source_id] + (["aitm-candidate"] if is_aitm_hint else [])
        tier_attrs = bulk_ioc_tier_attributes(source_id)
        url_id, _ = db.upsert_entity(
            entity_type="indicator",
            canonical_name=purl,
            sub_type="url",
            source_id=sid,
            description=f"Active phishing URL from {source_id}" + (f" (score={rec.get('score')})" if rec.get("score") else ""),
            tags=tags,
            observed_at=obs_ts,
            evidence_reference=ref_url,
            attributes={
                "phishing_source": source_id,
                "aitm_phishing_candidate": is_aitm_hint,
                **tier_attrs,
                **({"phishstats_score": rec["score"]} if rec.get("score") is not None else {}),
            },
        )
        h_ip, h_dom = _extract_host(purl)
        host_val = h_ip or h_dom
        host_sub = "ipv4-addr" if h_ip else ("domain-name" if h_dom else "")
        if host_val and not check_warninglist(host_val, "ipv4-addr" if h_ip else "domain-name"):
            hid, _ = db.upsert_entity(
                entity_type="indicator",
                canonical_name=host_val,
                sub_type=host_sub,
                source_id=sid,
                description=f"Phishing host from {source_id}.",
                tags=tags,
                observed_at=obs_ts,
                evidence_reference=ref_url,
                attributes=dict(tier_attrs) if tier_attrs else None,
            )
            db.upsert_relationship(
                source_id=url_id,
                relationship_type="COMMUNICATES_WITH",
                target_id=hid,
                evidence_source_id=sid,
                epistemic_claim="REPORTED",
                evidence_snippet=f"{source_id} phishing URL {purl} is hosted on {host_val}.",
                evidence_grade=4,
                observed_at=obs_ts,
                source_reference=ref_url,
            )
        ingested += 1
    return ingested


def sync_openphish_feed(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    url: str = OPENPHISH_FEED_URL,
    ttl_seconds: int = 1800,
    force_refresh: bool = False,
    max_items: int = 500,
) -> Dict[str, Any]:
    """Ingest OpenPhish verified active phishing URLs."""
    status, body, from_cache = http.get_cached_or_fetch(
        url,
        headers={"Accept": "text/plain"},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id="openphish",
    )
    if status != 200 or not body:
        return {"source": "openphish", "status": status, "ingested": 0, "error": f"HTTP {status}"}
    records = [
        {"url": line.strip()}
        for line in body.splitlines()
        if line.strip().startswith(("http://", "https://"))
    ][:max_items]
    ingested = _ingest_phishing_url_records(db, source_id="openphish", records=records, ref_url=url)
    return {"source": "openphish", "status": status, "from_cache": bool(from_cache), "ingested": ingested}


def sync_phishstats_feed(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    url: str = PHISHSTATS_API_URL,
    ttl_seconds: int = 1800,
    force_refresh: bool = False,
    max_items: int = 200,
) -> Dict[str, Any]:
    """Ingest scored PhishStats active phishing URLs."""
    status, body, from_cache = http.get_cached_or_fetch(
        url,
        headers={"Accept": "application/json"},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id="phishstats",
    )
    if status != 200 or not body:
        return {"source": "phishstats", "status": status, "ingested": 0, "error": f"HTTP {status}"}
    raw_items = json.loads(body)
    records = []
    if isinstance(raw_items, list):
        for item in raw_items[:max_items]:
            if isinstance(item, dict) and item.get("url"):
                records.append({"url": item["url"], "date": item.get("date"), "score": item.get("score")})
    ingested = _ingest_phishing_url_records(db, source_id="phishstats", records=records, ref_url=url)
    return {"source": "phishstats", "status": status, "from_cache": bool(from_cache), "ingested": ingested}


def sync_cert_pl_phishing_feed(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    url: str = CERT_PL_PHISHING_URL,
    ttl_seconds: int = 3600,
    force_refresh: bool = False,
    max_items: int = 500,
) -> Dict[str, Any]:
    """Ingest CERT Polska (NASK) vetted active phishing & smishing domains into `phishing`."""
    status, body, from_cache = http.get_cached_or_fetch(
        url,
        headers={"Accept": "text/plain"},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id="cert-pl",
    )
    early = _non_200_feed_result("cert-pl", status, body)
    if early is not None:
        return early

    sid = ensure_extended_feed_source(db, "cert-pl")
    now_iso = _utc_now_iso()
    ingested = 0
    seen: Set[str] = set()
    for line in body.splitlines():
        if ingested >= max_items:
            break
        dom = line.strip().lower().rstrip(".")
        if not dom or dom.startswith("#") or "." not in dom or any(c.isspace() for c in dom) or "/" in dom:
            continue
        if dom in seen or _is_valid_public_ipv4(dom) or check_warninglist(dom, "domain-name"):
            continue
        seen.add(dom)
        db.upsert_entity(
            entity_type="indicator",
            canonical_name=dom,
            sub_type="domain-name",
            source_id=sid,
            description=f"CERT Polska vetted active phishing domain '{dom}'.",
            tags=["phishing", "cert-pl", "domain:phishing"],
            observed_at=now_iso,
            evidence_reference=url,
            attributes={
                "phishing_source": "cert-pl",
                "ioc_tier": "bulk_ephemeral",
                "ttl_days": 14,
                "lifecycle_state": "active",
                "intel_domains": ["phishing"],
                "primary_domain": "phishing",
            },
        )
        ingested += 1
    return {"source": "cert-pl", "status": status, "from_cache": bool(from_cache), "ingested": ingested}


def enrich_indicator_urlscan(
    db: CTIGraphDB,
    http: CachedHttpClient,
    canonical_name: str,
    host_ip: str,
    host_domain: str,
    notes: List[str],
) -> None:
    """Enrich indicator via URLScan.io search API when `URLSCAN_API_KEY` or domain/IP query is enabled."""
    us_key = os.environ.get("URLSCAN_API_KEY", "").strip()
    query_target = f"domain:{host_domain}" if host_domain else (f"ip:{host_ip}" if host_ip else "")
    if not query_target or not us_key:
        return
    try:
        us_url = URLSCAN_SEARCH_URL.format(query=quote_plus(query_target))
        status, body, _ = http.get_cached_or_fetch(
            us_url,
            headers={"API-Key": us_key, "Accept": "application/json"},
            ttl_seconds=24 * 3600,
            source_id="urlscan-io",
        )
        if status == 200 and body:
            results = (json.loads(body) or {}).get("results") or []
            malicious = 0
            brands: Set[str] = set()
            latest_report = ""
            for r in results[:10]:
                if not isinstance(r, dict):
                    continue
                verdicts = (r.get("verdicts") or {}).get("overall") or {}
                if verdicts.get("malicious"):
                    malicious += 1
                for br in verdicts.get("brands") or []:
                    if br:
                        brands.add(str(br))
                if not latest_report and r.get("result"):
                    latest_report = str(r["result"])
            if results:
                sid = ensure_extended_feed_source(db, "urlscan-io")
                db.upsert_entity(
                    entity_type="indicator",
                    canonical_name=canonical_name,
                    source_id=sid,
                    observed_at=_utc_now_iso(),
                    attributes={
                        "urlscan_total_hits": len(results),
                        "urlscan_malicious_verdicts": malicious,
                        "urlscan_brands": sorted(brands)[:10],
                        "urlscan_latest_report": latest_report,
                    },
                )
                notes.append(
                    f"Enriched {host_domain or host_ip} via URLScan.io ({len(results)} scan(s), malicious={malicious})"
                )
    except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        notes.append(f"URLScan.io lookup skipped: {exc}")


# ---------------------------------------------------------------------------
# Pillar 2: OSV.dev & GitHub Advisory Database (GHSA) Supply-Chain Intel
# ---------------------------------------------------------------------------


def _parse_osv_vuln(vuln: Dict[str, Any]) -> Dict[str, Any]:
    """Extract normalized package ranges, fixed versions, and aliases from an OSV record."""
    vid = str(vuln.get("id") or "").strip()
    aliases = [str(a).strip() for a in (vuln.get("aliases") or []) if str(a).strip()]
    affected_pkgs: List[Dict[str, Any]] = []
    fixed_versions: Set[str] = set()
    ecosystems: Set[str] = set()
    for aff in vuln.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") or {}
        eco = str(pkg.get("ecosystem") or "").strip()
        pname = str(pkg.get("name") or "").strip()
        if eco:
            ecosystems.add(eco)
        pkg_fixes: List[str] = []
        for rng in aff.get("ranges") or []:
            for ev in (rng.get("events") or []) if isinstance(rng, dict) else []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    fv = str(ev["fixed"]).strip()
                    pkg_fixes.append(fv)
                    fixed_versions.add(fv)
        if pname:
            affected_pkgs.append(
                {
                    "ecosystem": eco,
                    "package": pname,
                    "fixed_versions": sorted(set(pkg_fixes)),
                }
            )
    return {
        "id": vid,
        "aliases": aliases,
        "summary": str(vuln.get("summary") or vuln.get("details") or "").strip()[:500],
        "published_at": _parse_ts_iso(vuln.get("published")),
        "modified_at": _parse_ts_iso(vuln.get("modified")),
        "ecosystems": sorted(ecosystems),
        "affected_packages": affected_pkgs[:25],
        "fixed_versions": sorted(fixed_versions)[:25],
    }


def query_osv_vulnerabilities(
    http: CachedHttpClient,
    *,
    vuln_id: Optional[str] = None,
    ecosystem: Optional[str] = None,
    package_name: Optional[str] = None,
    version: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Query OSV.dev by vulnerability ID (CVE/GHSA/OSV) or package ecosystem/name/version."""
    if vuln_id:
        raw_v = vuln_id.strip()
        if raw_v.upper().startswith("GHSA-"):
            clean_id = "GHSA-" + raw_v[5:].lower()
        elif raw_v.upper().startswith("CVE-"):
            clean_id = raw_v.upper()
        else:
            clean_id = raw_v
        status, body, _ = http.get_cached_or_fetch(
            OSV_VULN_URL.format(vuln_id=quote_plus(clean_id)),
            headers={"Accept": "application/json"},
            ttl_seconds=24 * 3600,
            source_id="osv-dev",
        )
        if status == 200 and body:
            data = json.loads(body)
            if isinstance(data, dict) and data.get("id"):
                return [_parse_osv_vuln(data)]
        return []

    if package_name:
        payload: Dict[str, Any] = {"package": {"name": package_name.strip()}}
        if ecosystem:
            payload["package"]["ecosystem"] = ecosystem.strip()
        if version:
            payload["version"] = version.strip()
        status, body, _ = http.get_cached_or_fetch(
            OSV_QUERY_URL,
            method="POST",
            headers={"Accept": "application/json", "Content-Type": "application/json"},
            json_payload=payload,
            ttl_seconds=12 * 3600,
            source_id="osv-dev",
        )
        if status == 200 and body:
            vulns = (json.loads(body) or {}).get("vulns") or []
            return [_parse_osv_vuln(v) for v in vulns if isinstance(v, dict)]
    return []


def query_github_advisories(
    http: CachedHttpClient,
    *,
    cve_id: Optional[str] = None,
    ghsa_id: Optional[str] = None,
    ecosystem: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Query GitHub Advisory Database REST API (`/advisories`) for supply-chain context."""
    headers = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"

    params: List[str] = []
    if cve_id:
        params.append(f"cve_id={quote_plus(cve_id.upper())}")
    if ghsa_id:
        params.append(f"ghsa_id={quote_plus(ghsa_id.upper())}")
    if ecosystem:
        params.append(f"ecosystem={quote_plus(ecosystem.lower())}")
    params.append("per_page=15")
    url = f"{GITHUB_ADVISORIES_URL}?{'&'.join(params)}"

    status, body, _ = http.get_cached_or_fetch(
        url,
        headers=headers,
        ttl_seconds=24 * 3600,
        source_id="github-advisory",
    )
    if status != 200 or not body:
        return []
    raw = json.loads(body)
    items = raw if isinstance(raw, list) else ([raw] if isinstance(raw, dict) and raw.get("ghsa_id") else [])
    parsed: List[Dict[str, Any]] = []
    for adv in items:
        if not isinstance(adv, dict):
            continue
        pkgs: List[Dict[str, Any]] = []
        fixes: List[str] = []
        for v in adv.get("vulnerabilities") or []:
            if not isinstance(v, dict):
                continue
            pkg = v.get("package") or {}
            fpv = str(v.get("first_patched_version") or "").strip()
            if fpv:
                fixes.append(fpv)
            if pkg.get("name"):
                pkgs.append(
                    {
                        "ecosystem": str(pkg.get("ecosystem") or ""),
                        "package": str(pkg.get("name") or ""),
                        "vulnerable_range": str(v.get("vulnerable_version_range") or ""),
                        "fixed_versions": [fpv] if fpv else [],
                    }
                )
        parsed.append(
            {
                "ghsa_id": ("GHSA-" + str(adv["ghsa_id"])[5:].lower()) if str(adv.get("ghsa_id") or "").upper().startswith("GHSA-") else str(adv.get("ghsa_id") or ""),
                "cve_id": str(adv.get("cve_id") or "").upper(),
                "severity": str(adv.get("severity") or "").upper(),
                "cvss_score": (adv.get("cvss") or {}).get("score"),
                "cwes": [c.get("cwe_id") for c in (adv.get("cwes") or []) if isinstance(c, dict) and c.get("cwe_id")],
                "published_at": _parse_ts_iso(adv.get("published_at")),
                "affected_packages": pkgs[:25],
                "fixed_versions": sorted(set(fixes)),
                "summary": str(adv.get("summary") or "")[:300],
            }
        )
    return parsed


def enrich_cve_or_ghsa_on_demand(
    db: CTIGraphDB,
    http: CachedHttpClient,
    canonical_name: str,
    notes: List[str],
) -> None:
    """Enrich CVE or GHSA vulnerability entity via OSV.dev and GitHub Advisory Database."""
    raw_name = canonical_name.strip()
    is_cve = bool(CVE_RE.fullmatch(raw_name))
    is_ghsa = bool(GHSA_RE.fullmatch(raw_name))
    if not (is_cve or is_ghsa):
        return
    upper_name = raw_name.upper() if is_cve else ("GHSA-" + raw_name[5:].lower())

    # 1. GitHub Advisory Database
    try:
        advs = query_github_advisories(
            http,
            cve_id=upper_name if is_cve else None,
            ghsa_id=upper_name if is_ghsa else None,
        )
        if advs:
            sid = ensure_extended_feed_source(db, "github-advisory")
            first = advs[0]
            all_pkgs = []
            all_fixes: Set[str] = set()
            ghsa_ids: Set[str] = set()
            cve_aliases: Set[str] = set()
            for a in advs:
                if a.get("ghsa_id"):
                    ghsa_ids.add(a["ghsa_id"])
                if a.get("cve_id"):
                    cve_aliases.add(a["cve_id"])
                all_pkgs.extend(a.get("affected_packages") or [])
                all_fixes.update(a.get("fixed_versions") or [])
            attrs: Dict[str, Any] = {
                "ghsa_ids": sorted(ghsa_ids),
                "ghsa_aliases": sorted(cve_aliases),
                "ghsa_affected_packages": all_pkgs[:25],
                "fixed_versions": sorted(all_fixes)[:25],
            }
            if first.get("cvss_score") is not None:
                attrs["cvss_v3_score"] = first["cvss_score"]
            if first.get("cwes"):
                attrs["cwe_ids"] = first["cwes"]
            db.upsert_entity(
                entity_type="vulnerability",
                canonical_name=upper_name,
                source_id=sid,
                published_at=first.get("published_at"),
                attributes=attrs,
            )
            notes.append(
                f"Enriched {upper_name} via GitHub Advisory ({', '.join(sorted(ghsa_ids)) or 'N/A'}, {len(all_pkgs)} package(s))"
            )
    except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        notes.append(f"GHSA lookup skipped: {exc}")

    # 2. OSV.dev lookup (works natively for GHSA-*, PYSEC-*, and some CVEs)
    try:
        osv_items = query_osv_vulnerabilities(http, vuln_id=upper_name)
        if osv_items:
            sid = ensure_extended_feed_source(db, "osv-dev")
            parsed = osv_items[0]
            db.upsert_entity(
                entity_type="vulnerability",
                canonical_name=upper_name,
                source_id=sid,
                published_at=parsed.get("published_at"),
                attributes={
                    "osv_id": parsed.get("id"),
                    "osv_aliases": parsed.get("aliases") or [],
                    "supply_chain_ecosystems": parsed.get("ecosystems") or [],
                    "osv_affected_packages": parsed.get("affected_packages") or [],
                    "osv_fixed_versions": parsed.get("fixed_versions") or [],
                },
            )
            notes.append(
                f"Enriched {upper_name} via OSV.dev ({', '.join(parsed.get('ecosystems') or ['unknown'])}, {len(parsed.get('fixed_versions') or [])} fix(es))"
            )
    except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        notes.append(f"OSV.dev lookup skipped: {exc}")


def scan_package_dependencies(
    db: CTIGraphDB,
    http: CachedHttpClient,
    packages: Sequence[Dict[str, str]],
    *,
    resource_canonical_name: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Query OSV.dev for container / serverless dependency packages (`ecosystem`, `name`, `version`),
    persist matched CVE/GHSA vulnerability entities, and optionally annotate a `cloud-resource`
    (such as a Kubernetes Pod).
    """
    sid = ensure_extended_feed_source(db, "osv-dev")
    matched: List[Dict[str, Any]] = []
    vuln_names: Set[str] = set()

    for pkg in packages:
        eco = str(pkg.get("ecosystem") or "").strip()
        name = str(pkg.get("name") or "").strip()
        ver = str(pkg.get("version") or "").strip()
        if not name:
            continue
        vulns = query_osv_vulnerabilities(
            http,
            ecosystem=eco or None,
            package_name=name,
            version=ver or None,
        )
        for v in vulns:
            cve_alias = next((a.upper() for a in (v.get("aliases") or []) if CVE_RE.fullmatch(a)), "")
            canon_v = cve_alias or (normalize_cve_id(v["id"]) if CVE_RE.fullmatch(v["id"]) else v["id"])
            if not canon_v:
                continue
            vuln_names.add(canon_v)
            db.upsert_entity(
                entity_type="vulnerability",
                canonical_name=canon_v,
                sub_type="cve" if CVE_RE.fullmatch(canon_v) else "osv-advisory",
                source_id=sid,
                description=v.get("summary") or f"Supply-chain advisory {canon_v} affecting {eco}:{name}.",
                published_at=v.get("published_at"),
                observed_at=v.get("modified_at") or _utc_now_iso(),
                attributes={
                    "osv_id": v.get("id"),
                    "osv_aliases": v.get("aliases") or [],
                    "supply_chain_ecosystems": v.get("ecosystems") or ([eco] if eco else []),
                    "osv_affected_packages": v.get("affected_packages") or [
                        {"ecosystem": eco, "package": name, "fixed_versions": v.get("fixed_versions") or []}
                    ],
                    "osv_fixed_versions": v.get("fixed_versions") or [],
                    "scanned_package": {"ecosystem": eco, "name": name, "version": ver},
                },
            )
            matched.append(
                {
                    "package": name,
                    "ecosystem": eco,
                    "version": ver,
                    "vulnerability": canon_v,
                    "osv_id": v.get("id"),
                    "fixed_versions": v.get("fixed_versions") or [],
                }
            )

    if resource_canonical_name and matched:
        has_cloud_meta = (
            db.conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='cloud_metadata'"
            ).fetchone()
            is not None
        )
        if has_cloud_meta:
            res_row = db.conn.execute(
                """
                SELECT e.id, e.canonical_name, e.sub_type,
                       c.provider, c.tenant_id, c.account_scope_id, c.entity_subtype, c.native_id
                FROM entities e
                LEFT JOIN cloud_metadata c ON c.entity_id = e.id
                WHERE e.entity_type = 'cloud-resource' AND e.canonical_name = ?
                """,
                (resource_canonical_name,),
            ).fetchone()
        else:
            res_row = db.conn.execute(
                "SELECT id, canonical_name, sub_type FROM entities WHERE entity_type = 'cloud-resource' AND canonical_name = ?",
                (resource_canonical_name,),
            ).fetchone()
        if res_row:
            row_d = dict(res_row)
            default_prov = "kubernetes" if str(row_d["canonical_name"]).startswith("k8s://") else "generic-cloud"
            db.upsert_entity(
                entity_type="cloud-resource",
                canonical_name=row_d["canonical_name"],
                sub_type=row_d.get("sub_type") or "k8s-pod",
                source_id=sid,
                observed_at=_utc_now_iso(),
                provider=row_d.get("provider") or default_prov,
                tenant_id=row_d.get("tenant_id"),
                account_scope_id=row_d.get("account_scope_id"),
                entity_subtype=row_d.get("entity_subtype") or row_d.get("sub_type") or "k8s-pod",
                native_id=row_d.get("native_id"),
                attributes={
                    "osv_matched_vulnerabilities": sorted(vuln_names),
                    "osv_package_findings": matched[:25],
                },
            )

    return {
        "packages_scanned": len(packages),
        "vulnerabilities_matched": len(vuln_names),
        "findings": matched,
    }


# ---------------------------------------------------------------------------
# Pillar 3: SSLBL, Multi-Framework C2, Ransomware Victims & PoC Signals
# ---------------------------------------------------------------------------


def sync_sslbl_feeds(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    ip_url: str = SSLBL_IP_CSV_URL,
    ja3_url: str = SSLBL_JA3_CSV_URL,
    ttl_seconds: int = 3600,
    force_refresh: bool = False,
    max_items: int = 500,
) -> Dict[str, Any]:
    """Ingest abuse.ch SSLBL malicious C2 IP:port and JA3 TLS fingerprints."""
    sid = ensure_extended_feed_source(db, "abusech-sslbl")
    ip_ingested = 0
    ja3_ingested = 0

    status, ip_body, _ = http.get_cached_or_fetch(
        ip_url,
        headers={"Accept": "text/csv, text/plain"},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id="abusech-sslbl",
    )
    if status == 200 and ip_body:
        lines = [ln for ln in ip_body.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        for row in csv.reader(io.StringIO("\n".join(lines))):
            if len(row) < 3 or ip_ingested >= max_items:
                continue
            first_seen = _parse_ts_iso(row[0], _utc_now_iso())
            dst_ip = row[1].strip()
            dst_port = row[2].strip()
            if not _is_valid_public_ipv4(dst_ip) or check_warninglist(dst_ip, "ipv4-addr"):
                continue
            eid, _ = db.upsert_entity(
                entity_type="indicator",
                canonical_name=dst_ip,
                sub_type="ipv4-addr",
                source_id=sid,
                description=f"abuse.ch SSLBL malicious TLS server {dst_ip}:{dst_port}.",
                tags=["sslbl", "malicious-tls"],
                observed_at=first_seen,
                evidence_reference=ip_url,
                attributes={"sslbl_port": dst_port, "sslbl_firstseen": first_seen},
            )
            ip_ingested += 1

    j_status, ja3_body, _ = http.get_cached_or_fetch(
        ja3_url,
        headers={"Accept": "text/csv, text/plain"},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id="abusech-sslbl",
    )
    if j_status == 200 and ja3_body:
        lines = [ln for ln in ja3_body.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        for row in csv.reader(io.StringIO("\n".join(lines))):
            if len(row) < 4 or ja3_ingested >= max_items:
                continue
            ja3_hash = row[0].strip().lower()
            first_seen = _parse_ts_iso(row[1])
            last_seen = _parse_ts_iso(row[2], first_seen or _utc_now_iso())
            reason = row[3].strip()
            if not JA3_RE.fullmatch(ja3_hash):
                continue
            jid, _ = db.upsert_entity(
                entity_type="indicator",
                canonical_name=f"ja3:{ja3_hash}",
                sub_type="observable",
                source_id=sid,
                description=f"abuse.ch SSLBL malicious JA3 fingerprint ({reason}).",
                tags=["sslbl", "ja3", reason.lower().replace(" ", "-")] if reason else ["sslbl", "ja3"],
                observed_at=last_seen,
                evidence_reference=ja3_url,
                attributes={"ja3_md5": ja3_hash, "sslbl_listing_reason": reason},
            )
            if reason:
                mid, _ = db.upsert_entity(
                    entity_type="malware",
                    canonical_name=reason,
                    sub_type="malware",
                    source_id=sid,
                    description=f"Malware family associated with SSLBL JA3 fingerprint {ja3_hash}.",
                    observed_at=last_seen,
                )
                db.upsert_relationship(
                    source_id=jid,
                    relationship_type="INDICATES",
                    target_id=mid,
                    evidence_source_id=sid,
                    epistemic_claim="REPORTED",
                    evidence_snippet=f"abuse.ch SSLBL associates JA3 {ja3_hash} with {reason}.",
                    evidence_grade=5,
                    observed_at=last_seen,
                    source_reference=ja3_url,
                )
            ja3_ingested += 1

    return {
        "source": "abusech-sslbl",
        "ip_ingested": ip_ingested,
        "ja3_ingested": ja3_ingested,
    }


def sync_c2_framework_trackers(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    url: str = C2_TRACKER_ALL_CSV_URL,
    ttl_seconds: int = 3600,
    force_refresh: bool = False,
    max_items: int = 1000,
) -> Dict[str, Any]:
    """
    Ingest multi-framework open C2 trackers (Cobalt Strike, Sliver, Havoc, Mythic, Brute Ratel)
    supporting flexible CSV/JSON columns (`ip,port,framework` or `c2,ip,port,...`).
    """
    status, body, from_cache = http.get_cached_or_fetch(
        url,
        headers={"Accept": "text/csv, application/json, text/plain"},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id="c2-trackers",
    )
    records: List[Tuple[str, str, str, str]] = []
    if status == 404 and url == C2_TRACKER_ALL_CSV_URL:
        per_fw_cap = max(50, max_items // max(1, len(C2_TRACKER_FRAMEWORK_TXT_URLS)))
        for fw_name, fw_url in C2_TRACKER_FRAMEWORK_TXT_URLS:
            try:
                f_status, f_body, _ = http.get_cached_or_fetch(
                    fw_url,
                    headers={"Accept": "text/plain"},
                    ttl_seconds=ttl_seconds,
                    force_refresh=force_refresh,
                    source_id="c2-trackers",
                )
                if f_status == 200 and f_body:
                    fw_added = 0
                    for ln in f_body.splitlines():
                        ip_cand = ln.strip()
                        if not ip_cand or ip_cand.startswith("#"):
                            continue
                        if _is_valid_public_ipv4(ip_cand):
                            records.append((ip_cand, "", fw_name, ""))
                            fw_added += 1
                            if fw_added >= per_fw_cap or len(records) >= max_items:
                                break
            except (requests.RequestException, OSError, ValueError, TypeError):
                continue
        if not records:
            return {"source": "c2-trackers", "status": 404, "ingested": 0, "upstream_retired": True}
    else:
        early = _non_200_feed_result("c2-trackers", status, body)
        if early is not None:
            return early

        stripped = body.lstrip()
        if stripped.startswith("[") or stripped.startswith("{"):
            parsed = json.loads(body)
            raw_list = parsed if isinstance(parsed, list) else (parsed.get("servers") or parsed.get("data") or [])
            for obj in raw_list:
                if not isinstance(obj, dict):
                    continue
                ip_val = str(obj.get("ip") or obj.get("host") or "").strip()
                port_val = str(obj.get("port") or "").strip()
                fw_val = str(obj.get("framework") or obj.get("tool") or obj.get("c2") or "").strip()
                ts_val = str(obj.get("last_seen") or obj.get("seen_at") or "").strip()
                if ip_val:
                    records.append((ip_val, port_val, fw_val, ts_val))
        else:
            lines = [ln for ln in body.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            for idx, row in enumerate(csv.reader(io.StringIO("\n".join(lines)))):
                if not row:
                    continue
                if idx == 0 and any(h.lower() in ("ip", "host", "framework", "product") for h in row):
                    continue
                ip_val = ""
                port_val = ""
                fw_val = ""
                for cell in row:
                    c = cell.strip()
                    if not c:
                        continue
                    if _is_valid_public_ipv4(c) and not ip_val:
                        ip_val = c
                    elif c.isdigit() and 1 <= int(c) <= 65535 and not port_val:
                        port_val = c
                    elif not fw_val and not c.startswith(("http", "20")):
                        fw_val = c
                if ip_val:
                    records.append((ip_val, port_val, fw_val, ""))

    sid = ensure_extended_feed_source(db, "c2-trackers")

    tool_ids: Dict[str, str] = {}
    framework_counts: Dict[str, int] = {}
    ingested = 0
    for ip_val, port_val, raw_fw, ts_raw in records[:max_items]:
        if not _is_valid_public_ipv4(ip_val) or check_warninglist(ip_val, "ipv4-addr"):
            continue
        fw_name = _normalize_c2_framework_name(raw_fw)
        obs_ts = _parse_ts_iso(ts_raw, _utc_now_iso())
        if fw_name not in tool_ids:
            tid, _ = db.upsert_entity(
                entity_type="tool",
                canonical_name=fw_name,
                sub_type="c2-framework",
                source_id=sid,
                description=f"Tracked offensive C2 framework ({fw_name}) from multi-framework C2 feeds.",
                tags=["c2-framework", fw_name.lower().replace(" ", "-")],
                observed_at=obs_ts,
            )
            tool_ids[fw_name] = tid
        tid = tool_ids[fw_name]

        eid, _ = db.upsert_entity(
            entity_type="indicator",
            canonical_name=ip_val,
            sub_type="ipv4-addr",
            source_id=sid,
            description=f"{fw_name} C2 server IPv4 {ip_val}" + (f":{port_val}" if port_val else ""),
            tags=["c2-server", fw_name.lower().replace(" ", "-")],
            observed_at=obs_ts,
            evidence_reference=url,
            attributes={
                "c2_framework": fw_name,
                **({"c2_port": int(port_val)} if port_val.isdigit() else {}),
            },
        )
        db.upsert_relationship(
            source_id=eid,
            relationship_type="INDICATES",
            target_id=tid,
            evidence_source_id=sid,
            epistemic_claim="REPORTED",
            evidence_snippet=f"Open C2 tracker observed {fw_name} listener on {ip_val}" + (f":{port_val}." if port_val else "."),
            evidence_grade=4,
            observed_at=obs_ts,
            source_reference=url,
        )
        framework_counts[fw_name] = framework_counts.get(fw_name, 0) + 1
        ingested += 1

    return {
        "source": "c2-trackers",
        "status": status,
        "from_cache": bool(from_cache),
        "ingested": ingested,
        "frameworks": framework_counts,
    }


def sync_ransomware_victims(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    url: str = RANSOMWARE_LIVE_RECENT_URL,
    ttl_seconds: int = 3600,
    force_refresh: bool = False,
    max_items: int = 150,
) -> Dict[str, Any]:
    """Ingest recent ransomware extortion victims (`threat-actor --[TARGETS]--> identity`)."""
    status, body, from_cache = http.get_cached_or_fetch(
        url,
        headers={"Accept": "application/json"},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id="ransomware-live",
    )
    if status != 200 or not body:
        return {"source": "ransomware-live", "status": status, "ingested": 0, "error": f"HTTP {status}"}

    raw = json.loads(body)
    items = raw if isinstance(raw, list) else (raw.get("victims") or raw.get("data") or [])
    sid = ensure_extended_feed_source(db, "ransomware-live")

    ingested = 0
    for item in items[:max_items]:
        if not isinstance(item, dict):
            continue
        group = str(item.get("group_name") or item.get("group") or "").strip()
        victim = str(item.get("victim") or item.get("post_title") or "").strip()
        if not group or not victim:
            continue
        obs_ts = _parse_ts_iso(item.get("discovered") or item.get("published"), _utc_now_iso())
        sector = str(item.get("activity") or item.get("sector") or "").strip()
        country = str(item.get("country") or "").strip()
        website = str(item.get("website") or "").strip()

        actor_id, _ = db.upsert_entity(
            entity_type="threat-actor",
            canonical_name=group,
            sub_type="cybercrime-syndicate",
            source_id=sid,
            description=f"Ransomware extortion group tracked by Ransomware.live ({group}).",
            tags=["ransomware", "extortion"],
            observed_at=obs_ts,
        )
        vic_id, _ = db.upsert_entity(
            entity_type="identity",
            canonical_name=victim,
            sub_type="organization",
            source_id=sid,
            description=f"Ransomware victim organization ({victim}; sector={sector or 'unknown'}; country={country or 'unknown'}).",
            observed_at=obs_ts,
            attributes={"sector": sector, "country": country, "website": website},
        )
        db.upsert_relationship(
            source_id=actor_id,
            relationship_type="TARGETS",
            target_id=vic_id,
            evidence_source_id=sid,
            epistemic_claim="REPORTED",
            evidence_snippet=f"Ransomware.live reports {group} listed victim {victim} on {obs_ts}.",
            evidence_grade=4,
            observed_at=obs_ts,
            source_reference=str(item.get("post_url") or url),
        )
        ingested += 1

    return {
        "source": "ransomware-live",
        "status": status,
        "from_cache": bool(from_cache),
        "ingested": ingested,
    }


def enrich_cve_weaponization_signals(
    db: CTIGraphDB,
    http: CachedHttpClient,
    cve_id: str,
    notes: List[str],
) -> None:
    """
    Flag CVEs with early weaponization signals from Nuclei Templates CVE index
    (keyless) and optional VulnCheck KEV (`VULNCHECK_API_KEY`).
    """
    norm_cve = normalize_cve_id(cve_id) or cve_id.strip().upper()
    if not CVE_RE.fullmatch(norm_cve):
        return

    # 1. Nuclei Templates CVE index (searchable index of CVEs with public Nuclei scanners/PoCs)
    try:
        status, body, _ = http.get_cached_or_fetch(
            NUCLEI_CVE_INDEX_URL,
            headers={"Accept": "application/json, text/plain"},
            ttl_seconds=12 * 3600,
            source_id="nuclei-poc-tracker",
        )
        if status == 200 and body and norm_cve in body.upper():
            sid = ensure_extended_feed_source(db, "nuclei-poc-tracker")
            db.upsert_entity(
                entity_type="vulnerability",
                canonical_name=norm_cve,
                sub_type="cve",
                source_id=sid,
                observed_at=_utc_now_iso(),
                attributes={
                    "poc_available": True,
                    "nuclei_template_present": True,
                    "weaponization_signals": ["nuclei-template"],
                },
            )
            ap_id, _ = db.upsert_entity(
                entity_type="attack-pattern",
                canonical_name="T1190 - Exploit Public-Facing Application",
                sub_type="Initial Access",
                source_id=sid,
            )
            vuln_row = db.conn.execute(
                "SELECT id FROM entities WHERE entity_type='vulnerability' AND canonical_name=?",
                (norm_cve,),
            ).fetchone()
            if vuln_row:
                db.upsert_relationship(
                    source_id=vuln_row["id"],
                    relationship_type="USES_TECHNIQUE",
                    target_id=ap_id,
                    evidence_source_id=sid,
                    epistemic_claim="REPORTED",
                    evidence_snippet=f"ProjectDiscovery Nuclei Templates includes an automated detection/PoC template for {norm_cve}.",
                    evidence_grade=4,
                    observed_at=_utc_now_iso(),
                    source_reference=NUCLEI_CVE_INDEX_URL,
                )
            notes.append(f"Enriched {norm_cve} via Nuclei PoC Index (nuclei_template_present=True)")
    except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        notes.append(f"Nuclei PoC lookup skipped: {exc}")

    # 3. Keyless PoC-in-GitHub check (nomi-sec/PoC-in-GitHub)
    try:
        year = norm_cve.split("-")[1]
        poc_url = POC_IN_GITHUB_CVE_URL.format(year=year, cve_id=norm_cve)
        status, body, _ = http.get_cached_or_fetch(
            poc_url,
            headers={"Accept": "application/json"},
            ttl_seconds=12 * 3600,
            source_id="poc-in-github",
        )
        if status == 200 and body:
            repos = json.loads(body)
            if isinstance(repos, list) and repos:
                sid = ensure_extended_feed_source(db, "poc-in-github")
                repo_urls = [
                    str(r.get("html_url") or "").strip()
                    for r in repos[:5]
                    if isinstance(r, dict) and r.get("html_url")
                ]
                db.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name=norm_cve,
                    sub_type="cve",
                    source_id=sid,
                    observed_at=_utc_now_iso(),
                    evidence_reference=repo_urls[0] if repo_urls else poc_url,
                    attributes={
                        "poc_available": True,
                        "poc_github_count": len(repos),
                        "poc_github_urls": repo_urls,
                        "weaponization_signals": ["poc-in-github"],
                        "intel_domains": ["cve"],
                        "primary_domain": "cve",
                    },
                )
                notes.append(f"Enriched {norm_cve} via PoC-in-GitHub ({len(repos)} public PoC repo(s))")
    except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        notes.append(f"PoC-in-GitHub lookup skipped: {exc}")


def sync_threatfox_feed(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    ttl_seconds: int = 1800,
    force_refresh: bool = False,
    max_items: int = 150,
    auth_key: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Sync abuse.ch ThreatFox IOCs linked to malware families.
    Requires a free `ABUSECH_AUTH_KEY` / `THREATFOX_API_KEY` (https://auth.abuse.ch/);
    skips cleanly without errors when unconfigured.
    """
    eff_key = (
        auth_key
        or os.environ.get("ABUSECH_AUTH_KEY")
        or os.environ.get("THREATFOX_API_KEY")
        or os.environ.get("URLHAUS_AUTH_KEY")
        or ""
    ).strip()
    if not eff_key:
        return {
            "source": "abusech-threatfox",
            "status": "SKIPPED",
            "requires_auth_key": True,
            "ingested": 0,
            "error": None,
            "note": "Set ABUSECH_AUTH_KEY (free at https://auth.abuse.ch/) to enable",
        }

    status, body, from_cache = http.get_cached_or_fetch(
        "https://threatfox-api.abuse.ch/api/v1/",
        method="POST",
        headers={"Accept": "application/json", "Auth-Key": eff_key},
        json_payload={"query": "get_iocs", "days": 3},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id="abusech-threatfox",
    )
    if status != 200 or not body:
        return {"source": "abusech-threatfox", "status": status, "ingested": 0, "error": f"HTTP {status}"}

    parsed = json.loads(body)
    entries: List[Dict[str, Any]] = []
    if isinstance(parsed, dict):
        if parsed.get("query_status") == "ok" and isinstance(parsed.get("data"), list):
            entries = [u for u in parsed["data"] if isinstance(u, dict)]
        elif parsed.get("query_status") not in (None, "ok"):
            return {
                "source": "abusech-threatfox",
                "status": status,
                "ingested": 0,
                "error": f"ThreatFox API: {parsed.get('query_status')}",
            }
        else:
            for val in parsed.values():
                if isinstance(val, list):
                    for item in val:
                        if isinstance(item, dict) and (item.get("ioc") or item.get("ioc_value")):
                            entries.append(item)
    elif isinstance(parsed, list):
        entries = [u for u in parsed if isinstance(u, dict)]

    ingested = 0
    linked_malware = 0
    for item in entries[:max_items]:
        ioc_val = str(item.get("ioc") or item.get("ioc_value") or "").strip()
        raw_ioc_type = str(item.get("ioc_type") or "url").strip()
        ioc_type = canonicalize_indicator_subtype(raw_ioc_type, ioc_val) or "url"
        malware_printable = str(item.get("malware_printable") or "").strip()
        threat_type = str(item.get("threat_type") or "botnet_cc").strip()
        raw_tags = item.get("tags") or []
        if isinstance(raw_tags, str):
            tags = [t.strip() for t in raw_tags.split(",") if t.strip()]
        else:
            tags = [str(t).strip() for t in raw_tags if str(t).strip()]
        if not ioc_val:
            continue
        obs_ts = _parse_ts_iso(item.get("first_seen") or item.get("first_seen_utc"), _utc_now_iso())

        iid, is_new = db.upsert_entity(
            entity_type="indicator",
            canonical_name=ioc_val,
            source_id="abusech-threatfox",
            sub_type=ioc_type,
            description=f"ThreatFox {threat_type} indicator for {malware_printable or 'unknown malware'}",
            observed_at=obs_ts,
            attributes={
                "malware_family": malware_printable,
                "threat_type": threat_type,
                "confidence_level": item.get("confidence_level"),
                "intel_domains": ["network"],
            },
            tags=list(dict.fromkeys(["threatfox", threat_type] + tags))[:12],
        )
        if is_new:
            ingested += 1

        if malware_printable and malware_printable.lower() not in ("unknown", "unknown malware"):
            mw_id, _ = db.upsert_entity(
                entity_type="malware",
                canonical_name=malware_printable,
                source_id="abusech-threatfox",
                sub_type="malware",
                description=f"Malware family tracked by abuse.ch ThreatFox: {malware_printable}",
                observed_at=obs_ts,
                attributes={"intel_domains": ["network"]},
            )
            db.upsert_relationship(
                source_id=iid,
                relationship_type="INDICATES",
                target_id=mw_id,
                evidence_source_id="abusech-threatfox",
                epistemic_claim="CONFIRMED",
                evidence_snippet=f"ThreatFox IOC record explicitly attributes '{ioc_val}' ({threat_type}) to {malware_printable}.",
                evidence_grade=5,
                observed_at=obs_ts,
            )
            linked_malware += 1

    return {
        "source": "abusech-threatfox",
        "status": status,
        "from_cache": bool(from_cache),
        "ingested": ingested,
        "linked_malware": linked_malware,
    }


def sync_malwarebazaar_recent(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    ttl_seconds: int = 1800,
    force_refresh: bool = False,
    max_items: int = 150,
    auth_key: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Sync abuse.ch MalwareBazaar recent malware sample hashes (SHA-256) and link
    samples explicitly to malware families (`INDICATES`). Requires a free
    `ABUSECH_AUTH_KEY` / `MALWAREBAZAAR_API_KEY` (https://auth.abuse.ch/);
    skips cleanly without errors when unconfigured.
    """
    eff_key = (
        auth_key
        or os.environ.get("ABUSECH_AUTH_KEY")
        or os.environ.get("MALWAREBAZAAR_API_KEY")
        or ""
    ).strip()
    if not eff_key:
        return {
            "source": "abusech-bazaar",
            "status": "SKIPPED",
            "requires_auth_key": True,
            "ingested": 0,
            "error": None,
            "note": "Set ABUSECH_AUTH_KEY (free at https://auth.abuse.ch/) to enable",
        }

    entries: List[Dict[str, Any]] = []
    status, body, from_cache = http.get_cached_or_fetch(
        MALWAREBAZAAR_API_URL,
        method="POST",
        headers={"Accept": "application/json", "Auth-Key": eff_key},
        data_payload={"query": "get_recent", "selector": "100"},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id="abusech-bazaar",
    )
    if status == 200 and body:
        parsed = json.loads(body)
        if isinstance(parsed, dict) and parsed.get("query_status") == "ok":
            entries = [u for u in (parsed.get("data") or []) if isinstance(u, dict)]

    if not entries:
        auth_csv_url = f"https://mb-api.abuse.ch/v2/files/exports/{quote_plus(eff_key)}/recent.csv"
        status, body, from_cache = http.get_cached_or_fetch(
            auth_csv_url,
            headers={"Accept": "text/csv, text/plain"},
            ttl_seconds=ttl_seconds,
            force_refresh=force_refresh,
            source_id="abusech-bazaar",
        )
        if status != 200 or not body:
            return {"source": "abusech-bazaar", "status": status, "ingested": 0, "error": f"HTTP {status}"}
        stripped = body.lstrip()
        if stripped.startswith("{") or stripped.startswith("["):
            parsed = json.loads(body)
            raw_list = parsed.get("data") if isinstance(parsed, dict) else parsed
            if isinstance(raw_list, list):
                entries = [u for u in raw_list if isinstance(u, dict)]
        else:
            lines = [ln for ln in body.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            for row in csv.reader(io.StringIO("\n".join(lines)), skipinitialspace=True):
                # MalwareBazaar CSV recent columns: first_seen_utc, sha256_hash, md5_hash, sha1_hash, reporter, file_name, file_type_guess, mime_type, signature, ...
                if len(row) >= 2 and re.fullmatch(r"[A-Fa-f0-9]{64}", row[1].strip()):
                    entries.append(
                        {
                            "first_seen": row[0].strip(),
                            "sha256_hash": row[1].strip().lower(),
                            "md5_hash": row[2].strip().lower() if len(row) > 2 else "",
                            "sha1_hash": row[3].strip().lower() if len(row) > 3 else "",
                            "file_name": row[5].strip() if len(row) > 5 else "",
                            "file_type": row[6].strip() if len(row) > 6 else "",
                            "signature": row[8].strip() if len(row) > 8 else "",
                        }
                    )

    ingested = 0
    linked_malware = 0
    for item in entries[:max_items]:
        sha256 = str(item.get("sha256_hash") or "").strip().lower()
        if not re.fullmatch(r"[a-f0-9]{64}", sha256):
            continue
        signature = str(item.get("signature") or "").strip()
        if signature.lower() in ("n/a", "none", "unknown"):
            signature = ""
        obs_ts = _parse_ts_iso(item.get("first_seen") or item.get("first_seen_utc"), _utc_now_iso())
        ftype = str(item.get("file_type") or item.get("file_type_guess") or "").strip()

        hid, is_new = db.upsert_entity(
            entity_type="indicator",
            canonical_name=sha256,
            sub_type="file:sha256",
            source_id="abusech-bazaar",
            description=f"MalwareBazaar sample ({ftype or 'binary'}) attributed to {signature or 'unclassified family'}.",
            observed_at=obs_ts,
            evidence_reference=f"https://bazaar.abuse.ch/sample/{sha256}/",
            tags=["malwarebazaar", signature] if signature else ["malwarebazaar"],
            attributes={
                "md5": str(item.get("md5_hash") or "").lower(),
                "sha1": str(item.get("sha1_hash") or "").lower(),
                "file_type": ftype,
                "file_name": str(item.get("file_name") or "").strip(),
                "malware_family": signature,
                "intel_domains": ["network"],
            },
        )
        if is_new:
            ingested += 1

        if signature:
            mw_id, _ = db.upsert_entity(
                entity_type="malware",
                canonical_name=signature,
                sub_type="malware",
                source_id="abusech-bazaar",
                description=f"Malware family confirmed on abuse.ch MalwareBazaar: {signature}.",
                observed_at=obs_ts,
                attributes={"intel_domains": ["network"]},
            )
            db.upsert_relationship(
                source_id=hid,
                relationship_type="INDICATES",
                target_id=mw_id,
                evidence_source_id="abusech-bazaar",
                epistemic_claim="CONFIRMED",
                evidence_snippet=f"MalwareBazaar classifies SHA-256 {sha256[:16]}... as {signature}.",
                evidence_grade=5,
                observed_at=obs_ts,
                source_reference=f"https://bazaar.abuse.ch/sample/{sha256}/",
            )
            linked_malware += 1

    return {
        "source": "abusech-bazaar",
        "status": status,
        "from_cache": bool(from_cache),
        "ingested": ingested,
        "linked_malware": linked_malware,
    }


def sync_enisa_euvd_feed(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    ttl_seconds: int = 3600,
    force_refresh: bool = False,
    max_items: int = 100,
) -> Dict[str, Any]:
    """Ingest actively exploited and critical vulnerabilities from the official ENISA EUVD API."""
    status, body, from_cache = http.get_cached_or_fetch(
        ENISA_EUVD_EXPLOITED_URL,
        headers={"Accept": "application/json"},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id="enisa-euvd",
    )
    if status != 200 or not body:
        return {"source": "enisa-euvd", "status": status, "ingested": 0, "error": f"HTTP {status}"}

    sid = ensure_extended_feed_source(db, "enisa-euvd")
    parsed = json.loads(body)
    items = parsed.get("items") if isinstance(parsed, dict) else parsed
    if not isinstance(items, list):
        return {"source": "enisa-euvd", "status": status, "ingested": 0, "error": "Unexpected EUVD JSON structure"}

    def _ingest_enisa_stream(stream_items: List[Any], *, is_exploited: bool, skip_cves: Set[str]) -> Tuple[int, Set[str]]:
        stream_ingested = 0
        seen_cves: Set[str] = set()
        for item in stream_items[:max_items]:
            if not isinstance(item, dict):
                continue
            aliases_raw = item.get("aliases") or ""
            if isinstance(aliases_raw, list):
                alias_tokens = [str(x).strip() for x in aliases_raw]
            else:
                alias_tokens = re.split(r"[\s,;]+", str(aliases_raw))
            cve_id = ""
            for tok in alias_tokens:
                cand = normalize_cve_id(tok)
                if cand:
                    cve_id = cand
                    break
            if not cve_id or cve_id in skip_cves:
                continue
            seen_cves.add(cve_id)

            euvd_id = str(item.get("id") or "").strip()
            desc = str(item.get("description") or "").strip()[:800]
            base_score = item.get("baseScore")
            try:
                cvss_val: Optional[float] = float(base_score) if base_score is not None else None
            except (TypeError, ValueError):
                cvss_val = None
            pub_ts = _parse_ts_iso(item.get("dateUpdated") or item.get("datePublished"), _utc_now_iso())

            euvd_attrs: Dict[str, Any] = {
                "enisa_euvd_id": euvd_id,
                "cvss_v3_score": cvss_val,
                "cvss_vector": str(item.get("baseScoreVector") or ""),
                "published_at": pub_ts,
                "intel_domains": ["cve"],
                "primary_domain": "cve",
            }
            if is_exploited:
                euvd_attrs["enisa_exploited"] = True
                default_desc = f"ENISA EUVD actively exploited vulnerability {cve_id} ({euvd_id})."
                euvd_tags = ["enisa-euvd", "exploited"]
            else:
                euvd_attrs["enisa_critical"] = True
                default_desc = f"ENISA EUVD critical vulnerability {cve_id} ({euvd_id})."
                euvd_tags = ["enisa-euvd", "enisa-critical", "domain:cve"]

            _, is_new = db.upsert_entity(
                entity_type="vulnerability",
                canonical_name=cve_id,
                sub_type="cve",
                source_id=sid,
                description=desc or default_desc,
                observed_at=pub_ts,
                evidence_reference=f"https://euvd.enisa.europa.eu/vulnerability/{euvd_id}" if euvd_id else (ENISA_EUVD_EXPLOITED_URL if is_exploited else ENISA_EUVD_CRITICAL_URL),
                tags=euvd_tags,
                attributes=euvd_attrs,
            )
            if is_new:
                stream_ingested += 1
        return stream_ingested, seen_cves

    exploited_ingested, seen_exploited = _ingest_enisa_stream(items, is_exploited=True, skip_cves=set())

    critical_ingested = 0
    try:
        c_status, c_body, _ = http.get_cached_or_fetch(
            ENISA_EUVD_CRITICAL_URL,
            headers={"Accept": "application/json"},
            ttl_seconds=ttl_seconds,
            force_refresh=force_refresh,
            source_id="enisa-euvd",
        )
        if c_status == 200 and c_body:
            c_parsed = json.loads(c_body)
            c_items = c_parsed.get("items") if isinstance(c_parsed, dict) else c_parsed
            if isinstance(c_items, list):
                critical_ingested, _ = _ingest_enisa_stream(
                    c_items, is_exploited=False, skip_cves=seen_exploited
                )
    except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError):
        pass

    return {
        "source": "enisa-euvd",
        "status": status,
        "from_cache": bool(from_cache),
        "exploited_ingested": exploited_ingested,
        "critical_ingested": critical_ingested,
        "ingested": exploited_ingested + critical_ingested,
    }


def sync_nuclei_poc_index_feed(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    ttl_seconds: int = 12 * 3600,
    force_refresh: bool = False,
    max_items: int = 60,
) -> Dict[str, Any]:
    """
    Sync ProjectDiscovery Nuclei Templates CVE index so tracked CVEs receive
    `nuclei_template_present=True` / `poc_available=True` and fresh critical PoC CVEs enter the graph.
    """
    status, body, from_cache = http.get_cached_or_fetch(
        NUCLEI_CVE_INDEX_URL,
        headers={"Accept": "application/json, text/plain"},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id="nuclei-poc-tracker",
    )
    if status != 200 or not body:
        return {"source": "nuclei-poc-tracker", "status": status, "ingested": 0, "error": f"HTTP {status}"}

    sid = ensure_extended_feed_source(db, "nuclei-poc-tracker")
    records: List[Dict[str, Any]] = []
    stripped = body.lstrip()
    if stripped.startswith("["):
        parsed = json.loads(body)
        records = [r for r in parsed if isinstance(r, dict)]
    else:
        for line in body.splitlines():
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    records.append(obj)
            except json.JSONDecodeError:
                continue

    existing_cves = {
        str(r["canonical_name"]).upper()
        for r in db.conn.execute(
            "SELECT canonical_name FROM entities WHERE entity_type = 'vulnerability' AND sub_type = 'cve'"
        ).fetchall()
    }

    enriched = 0
    ingested = 0
    new_added = 0
    for rec in records:
        info = rec.get("Info") if isinstance(rec.get("Info"), dict) else rec
        raw_id = rec.get("ID") or rec.get("id") or info.get("id") or ""
        cve_id = normalize_cve_id(str(raw_id))
        if not cve_id:
            continue
        severity = str((info or {}).get("Severity") or (info or {}).get("severity") or "").strip().lower()
        name = str((info or {}).get("Name") or (info or {}).get("name") or f"Nuclei template for {cve_id}").strip()
        is_existing = cve_id in existing_cves
        if not is_existing and new_added >= max_items:
            continue
        if not is_existing and severity not in ("critical", "high", ""):
            continue

        _, is_new = db.upsert_entity(
            entity_type="vulnerability",
            canonical_name=cve_id,
            sub_type="cve",
            source_id=sid,
            description=name[:600],
            observed_at=_utc_now_iso(),
            evidence_reference=NUCLEI_CVE_INDEX_URL,
            tags=["nuclei-poc", f"severity:{severity}"] if severity else ["nuclei-poc"],
            attributes={
                "poc_available": True,
                "nuclei_template_present": True,
                "weaponization_signals": ["nuclei-template"],
                "severity": severity.upper() if severity else "",
                "intel_domains": ["cve"],
                "primary_domain": "cve",
            },
        )
        enriched += 1
        if is_new:
            ingested += 1
            new_added += 1

    return {
        "source": "nuclei-poc-tracker",
        "status": status,
        "from_cache": bool(from_cache),
        "enriched": enriched,
        "ingested": ingested,
    }


def sync_ai_ecosystem_osv_feed(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    ttl_seconds: int = 3600,
    force_refresh: bool = False,
    max_per_pkg: int = 8,
) -> Dict[str, Any]:
    """
    Query OSV.dev `/v1/querybatch` for critical AI/LLM/MCP open-source dependencies
    (langchain, llama-index, vllm, transformers, torch, mlflow, gradio, mcp) and
    link `vulnerability -[AFFECTS]-> software` across `ai`, `cve`, and `supply-chain`.
    """
    queries = [
        {"package": {"ecosystem": eco, "name": pkg}}
        for eco, pkg in OSV_AI_ECOSYSTEM_PACKAGES
    ]
    status, body, from_cache = http.get_cached_or_fetch(
        "https://api.osv.dev/v1/querybatch",
        method="POST",
        headers={"Accept": "application/json"},
        json_payload={"queries": queries},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id="osv-ai-ecosystem",
    )
    if status != 200 or not body:
        return {"source": "osv-ai-ecosystem", "status": status, "ingested": 0, "error": f"HTTP {status}"}

    sid = ensure_extended_feed_source(db, "osv-ai-ecosystem")
    parsed = json.loads(body)
    if not isinstance(parsed, dict):
        return {"source": "osv-ai-ecosystem", "status": status, "ingested": 0}
    results = parsed.get("results") or []

    ingested = 0
    linked = 0
    detail_lookups = 0
    for idx, res in enumerate(results):
        if idx >= len(OSV_AI_ECOSYSTEM_PACKAGES) or not isinstance(res, dict):
            continue
        eco, pkg = OSV_AI_ECOSYSTEM_PACKAGES[idx]
        vulns = [v for v in (res.get("vulns") or []) if isinstance(v, dict)]
        if not vulns:
            continue

        sw_id, _ = db.upsert_entity(
            entity_type="tool",
            canonical_name=f"{eco.lower()}:{pkg}",
            sub_type=f"{eco.lower()}-package",
            source_id=sid,
            description=f"Tracked AI/ML ecosystem dependency: {pkg} ({eco}).",
            tags=["ai-ecosystem", f"ecosystem:{eco.lower()}", "domain:ai", "domain:supply-chain"],
            attributes={
                "ecosystem": eco,
                "package_name": pkg,
                "intel_domains": ["ai", "supply-chain"],
                "primary_domain": "ai",
            },
        )

        for v in vulns[:max_per_pkg]:
            osv_id = str(v.get("id") or "").strip()
            if not osv_id:
                continue
            aliases = [str(a).strip() for a in (v.get("aliases") or []) if str(a).strip()]
            summary = str(v.get("summary") or "").strip()
            if not aliases and not summary and detail_lookups < 40:
                detail_lookups += 1
                try:
                    d_status, d_body, _ = http.get_cached_or_fetch(
                        OSV_VULN_URL.format(vuln_id=quote_plus(osv_id)),
                        headers={"Accept": "application/json"},
                        ttl_seconds=ttl_seconds,
                        source_id="osv-ai-ecosystem",
                    )
                    if d_status == 200 and d_body:
                        det = json.loads(d_body)
                        aliases = [str(a).strip() for a in (det.get("aliases") or []) if str(a).strip()]
                        summary = str(det.get("summary") or det.get("details") or "").strip()[:600]
                except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError):
                    pass

            cve_alias = ""
            for a in aliases:
                cand = normalize_cve_id(a)
                if cand:
                    cve_alias = cand
                    break
            pub_ts = _parse_ts_iso(v.get("modified"), _utc_now_iso())
            osv_url = f"https://osv.dev/vulnerability/{osv_id}"
            adv_desc = summary or f"OSV vulnerability {osv_id} affecting AI package {pkg} ({eco})."

            rep_id, rep_new = db.upsert_entity(
                entity_type="report",
                canonical_name=f"{osv_id}: {pkg} ({eco})",
                sub_type="osv-advisory",
                source_id=sid,
                description=adv_desc,
                published_at=pub_ts,
                observed_at=pub_ts,
                evidence_reference=osv_url,
                tags=["ai-ecosystem", f"ecosystem:{eco.lower()}", pkg, "domain:ai"],
                attributes={
                    "osv_id": osv_id,
                    "cve_id": cve_alias or None,
                    "ai_package": pkg,
                    "ecosystem": eco,
                    "url": osv_url,
                    "intel_domains": ["ai", "cve", "supply-chain"] if cve_alias else ["ai", "supply-chain"],
                    "primary_domain": "ai",
                },
            )
            _, rel_pkg = db.upsert_relationship(
                source_id=sw_id,
                relationship_type="REPORTED_IN",
                target_id=rep_id,
                evidence_source_id=sid,
                report_entity_id=rep_id,
                epistemic_claim="CONFIRMED",
                evidence_snippet=f"AI dependency {pkg} ({eco}) referenced in OSV advisory {osv_id}.",
                evidence_grade=5,
                observed_at=pub_ts,
                source_reference=osv_url,
            )

            vuln_new = False
            rel_v = False
            if cve_alias:
                vid, vuln_new = db.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name=cve_alias,
                    sub_type="cve",
                    source_id=sid,
                    description=adv_desc,
                    observed_at=pub_ts,
                    evidence_reference=osv_url,
                    tags=["ai-ecosystem", f"ecosystem:{eco.lower()}", pkg, "domain:ai", "domain:cve", "domain:supply-chain"],
                    attributes={
                        "osv_id": osv_id,
                        "cve_id": cve_alias,
                        "ai_package": pkg,
                        "ecosystem": eco,
                        "intel_domains": ["ai", "cve", "supply-chain"],
                        "primary_domain": "ai",
                    },
                )
                _, rel_v = db.upsert_relationship(
                    source_id=vid,
                    relationship_type="REPORTED_IN",
                    target_id=rep_id,
                    evidence_source_id=sid,
                    report_entity_id=rep_id,
                    epistemic_claim="CONFIRMED",
                    evidence_snippet=f"OSV.dev advisory {osv_id} ({cve_alias}) affects AI dependency {pkg} ({eco}).",
                    evidence_grade=5,
                    observed_at=pub_ts,
                    source_reference=osv_url,
                )

            if vuln_new or rep_new:
                ingested += 1
            if rel_v or rel_pkg:
                linked += 1

    return {
        "source": "osv-ai-ecosystem",
        "status": status,
        "from_cache": bool(from_cache),
        "ingested": ingested,
        "linked": linked,
    }


def _persist_benign_cidr_batch(
    db: CTIGraphDB,
    entries: Sequence[Tuple[str, Dict[str, Any]]],
    *,
    source_id: str,
    max_cidrs: int,
) -> int:
    """Persist validated IPv4/IPv6 provider CIDRs as benign `infrastructure` entities."""
    added = 0
    seen: Set[str] = set()
    for raw_cidr, meta in entries:
        if added >= max_cidrs:
            break
        try:
            net = ipaddress.ip_network(str(raw_cidr or "").strip(), strict=False)
        except ValueError:
            continue
        if net.prefixlen == 0:
            continue
        canon = str(net)
        if canon in seen:
            continue
        seen.add(canon)
        provider = str(meta.get("provider") or source_id).strip()
        service = str(meta.get("service") or "").strip()
        region = str(meta.get("region") or "").strip()
        wl_name = str(meta.get("warninglist") or "").strip()
        desc = f"Official benign provider CIDR {canon} ({provider}" + (f" / {service}" if service else "") + ")."
        _, is_new = db.upsert_entity(
            entity_type="infrastructure",
            canonical_name=canon,
            sub_type="benign-provider-cidr",
            source_id=source_id,
            description=desc,
            observed_at=_utc_now_iso(),
            tags=["benign-provider", provider.lower()],
            attributes={
                "is_benign_provider": True,
                "provider": provider,
                "service": service,
                "region": region,
                "warninglist": wl_name,
                "intel_domains": ["cloud", "network"],
                "primary_domain": "cloud",
            },
        )
        db.conn.execute(
            "UPDATE entities SET confidence_score = MAX(confidence_score, 95.0) WHERE entity_type='infrastructure' AND sub_type='benign-provider-cidr' AND canonical_name=?",
            (canon,),
        )
        if is_new:
            added += 1
    db.conn.commit()
    return added


def sync_misp_warninglists_and_cloud_ranges(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    ttl_seconds: int = 7 * 86400,
    force_refresh: bool = False,
    max_cidrs_per_provider: int = 250,
) -> Dict[str, Any]:
    """
    Sync MISP Warninglists (Cloudflare, Google, Public DNS, Googlebot) and official
    AWS + GCP IP range manifests so `triage` and analysts can distinguish shared
    cloud/CDN infrastructure from dedicated threat infrastructure.
    """
    wl_ingested = 0
    cloud_ingested = 0
    not_modified_count = 0
    errors: List[str] = []

    # 1. Core MISP Warninglists
    wl_entries: List[Tuple[str, Dict[str, Any]]] = []
    for wl_name in MISP_WARNINGLIST_CORE_NAMES:
        url = MISP_WARNINGLIST_RAW_URL.format(list_name=wl_name)
        try:
            st, body, _ = http.get_cached_or_fetch(
                url,
                headers={"Accept": "application/json"},
                ttl_seconds=ttl_seconds,
                force_refresh=force_refresh,
                source_id="misp-warninglists",
            )
            if st == 304:
                not_modified_count += 1
                continue
            if st != 200 or not body:
                errors.append(f"misp-warninglists/{wl_name}: HTTP {st}")
                continue
            data = json.loads(body)
            if not isinstance(data, dict):
                continue
            list_title = str(data.get("name") or wl_name).strip()
            for item in data.get("list") or []:
                s = str(item or "").strip()
                if not s:
                    continue
                if "/" not in s:
                    try:
                        ip_obj = ipaddress.ip_address(s)
                        s = f"{ip_obj}/{'32' if ip_obj.version == 4 else '128'}"
                    except ValueError:
                        continue
                wl_entries.append((s, {"provider": wl_name, "warninglist": list_title}))
        except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
            errors.append(f"misp-warninglists/{wl_name}: {exc}")

    if wl_entries:
        wl_ingested = _persist_benign_cidr_batch(
            db,
            wl_entries,
            source_id="misp-warninglists",
            max_cidrs=max_cidrs_per_provider,
        )

    # 2. AWS + GCP Official Provider IP Ranges
    cloud_entries: List[Tuple[str, Dict[str, Any]]] = []
    try:
        st, body, _ = http.get_cached_or_fetch(
            AWS_IP_RANGES_URL,
            headers={"Accept": "application/json"},
            ttl_seconds=ttl_seconds,
            force_refresh=force_refresh,
            source_id="cloud-provider-ip-ranges",
        )
        if st == 200 and body:
            aws_data = json.loads(body)
            if isinstance(aws_data, dict):
                for p in (aws_data.get("prefixes") or [])[:max_cidrs_per_provider]:
                    if isinstance(p, dict) and p.get("ip_prefix"):
                        cloud_entries.append(
                            (
                                str(p["ip_prefix"]),
                                {
                                    "provider": "AWS",
                                    "service": p.get("service") or "AMAZON",
                                    "region": p.get("region") or "",
                                },
                            )
                        )
                for p in (aws_data.get("ipv6_prefixes") or [])[: max(25, max_cidrs_per_provider // 4)]:
                    if isinstance(p, dict) and p.get("ipv6_prefix"):
                        cloud_entries.append(
                            (
                                str(p["ipv6_prefix"]),
                                {
                                    "provider": "AWS",
                                    "service": p.get("service") or "AMAZON",
                                    "region": p.get("region") or "",
                                },
                            )
                        )
    except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
        errors.append(f"aws-ip-ranges: {exc}")

    try:
        st, body, _ = http.get_cached_or_fetch(
            GCP_IP_RANGES_URL,
            headers={"Accept": "application/json"},
            ttl_seconds=ttl_seconds,
            force_refresh=force_refresh,
            source_id="cloud-provider-ip-ranges",
        )
        if st == 200 and body:
            gcp_data = json.loads(body)
            if isinstance(gcp_data, dict):
                for p in (gcp_data.get("prefixes") or [])[:max_cidrs_per_provider]:
                    if not isinstance(p, dict):
                        continue
                    cidr_val = p.get("ipv4Prefix") or p.get("ipv6Prefix")
                    if cidr_val:
                        cloud_entries.append(
                            (
                                str(cidr_val),
                                {
                                    "provider": "GCP",
                                    "service": p.get("service") or "Google Cloud",
                                    "region": p.get("scope") or "",
                                },
                            )
                        )
    except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
        errors.append(f"gcp-ip-ranges: {exc}")

    for cf_url in (CLOUDFLARE_IPV4_RANGES_URL, CLOUDFLARE_IPV6_RANGES_URL):
        try:
            st, body, _ = http.get_cached_or_fetch(
                cf_url,
                headers={"Accept": "text/plain"},
                ttl_seconds=ttl_seconds,
                force_refresh=force_refresh,
                source_id="cloud-provider-ip-ranges",
            )
            if st == 200 and body:
                for raw_ln in body.splitlines():
                    ln = raw_ln.strip()
                    if not ln or ln.startswith("#"):
                        continue
                    try:
                        net = ipaddress.ip_network(ln, strict=False)
                        cloud_entries.append(
                            (
                                str(net),
                                {
                                    "provider": "Cloudflare",
                                    "service": "CLOUDFLARE",
                                    "region": "global",
                                },
                            )
                        )
                    except ValueError:
                        continue
        except (requests.RequestException, OSError, ValueError, TypeError):
            continue

    if cloud_entries:
        sid = ensure_extended_feed_source(db, "cloud-provider-ip-ranges")
        cloud_ingested = _persist_benign_cidr_batch(
            db,
            cloud_entries,
            source_id=sid,
            max_cidrs=max_cidrs_per_provider * 3,
        )

    return {
        "source": "misp-warninglists+cloud-ip-ranges",
        "warninglist_cidrs": wl_ingested,
        "cloud_cidrs": cloud_ingested,
        "ingested": wl_ingested + cloud_ingested,
        **({"not_modified": True} if not_modified_count and (wl_ingested + cloud_ingested) == 0 and not errors else {}),
        "error": "; ".join(errors) if errors else None,
    }


# ---------------------------------------------------------------------------
# Pillar 4: Historical Passive DNS (Temporal `as_of` Correlation)
# ---------------------------------------------------------------------------


def _record_pdns_resolutions(
    db: CTIGraphDB,
    *,
    source_id: str,
    ref_url: str,
    records: Sequence[Dict[str, str]],
) -> List[Dict[str, str]]:
    """Persist historical IP↔Domain `COMMUNICATES_WITH` edges with `valid_from`/`valid_until`."""
    sid = ensure_extended_feed_source(db, source_id)
    saved: List[Dict[str, str]] = []
    for rec in records[:25]:
        dom = (rec.get("domain") or "").strip().lower().rstrip(".")
        ip = (rec.get("ip") or "").strip()
        rrtype = (rec.get("rrtype") or "A").upper()
        first_seen = _parse_ts_iso(rec.get("first_seen"), _utc_now_iso())
        last_seen = _parse_ts_iso(rec.get("last_seen"), first_seen or _utc_now_iso())
        if not DOMAIN_RE.fullmatch(dom) or not _is_valid_public_ipv4(ip):
            continue
        if check_warninglist(dom, "domain-name") or check_warninglist(ip, "ipv4-addr"):
            continue
        dom_id, _ = db.upsert_entity(
            entity_type="indicator",
            canonical_name=dom,
            sub_type="domain-name",
            source_id=sid,
            observed_at=last_seen,
            evidence_reference=ref_url,
        )
        ip_id, _ = db.upsert_entity(
            entity_type="indicator",
            canonical_name=ip,
            sub_type="ipv4-addr",
            source_id=sid,
            observed_at=last_seen,
            evidence_reference=ref_url,
        )
        _safe_host_tags_from_pdns(
            db,
            dom_id,
            ip_id,
            sid=sid,
            snippet=f"{source_id} historical {rrtype} resolution: {dom} -> {ip} ({first_seen} .. {last_seen}).",
            ref_url=ref_url,
            first_seen=first_seen,
            last_seen=last_seen,
            rel_attrs={
                "pdns_rrtype": rrtype,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "historical_resolution": True,
            },
        )
        saved.append({"domain": dom, "ip": ip, "rrtype": rrtype, "first_seen": first_seen or "", "last_seen": last_seen or ""})
    return saved


def enrich_indicator_historical_pdns(
    db: CTIGraphDB,
    http: CachedHttpClient,
    canonical_name: str,
    host_ip: str,
    host_domain: str,
    notes: List[str],
) -> None:
    """
    Query Historical Passive DNS (Mnemonic PassiveDNS keyless + optional CIRCL / SecurityTrails)
    so rotated IPs and domains retain bounded `valid_from`..`valid_until` intervals for `as_of` queries.
    """
    query_val = host_ip or host_domain
    if not query_val:
        return
    if host_ip and check_warninglist(host_ip, "ipv4-addr"):
        return
    if host_domain and check_warninglist(host_domain, "domain-name"):
        return

    all_resolutions: List[Dict[str, str]] = []

    # 1. Mnemonic PassiveDNS (keyless public v3 endpoint)
    try:
        mn_url = MNEMONIC_PDNS_URL.format(query=quote_plus(query_val))
        status, body, _ = http.get_cached_or_fetch(
            mn_url,
            headers={"Accept": "application/json"},
            ttl_seconds=24 * 3600,
            source_id="mnemonic-pdns",
        )
        if status == 200 and body:
            rows = (json.loads(body) or {}).get("data") or []
            parsed_mn: List[Dict[str, str]] = []
            for row in rows[:30]:
                if not isinstance(row, dict):
                    continue
                rr = str(row.get("rrtype") or "a").upper()
                q = str(row.get("query") or "").strip().lower().rstrip(".")
                ans = str(row.get("answer") or "").strip().lower().rstrip(".")
                if rr not in ("A", "CNAME") and not _is_valid_public_ipv4(ans):
                    continue
                dom = q if DOMAIN_RE.fullmatch(q) else (ans if DOMAIN_RE.fullmatch(ans) else "")
                ip = ans if _is_valid_public_ipv4(ans) else (q if _is_valid_public_ipv4(q) else "")
                if dom and ip:
                    parsed_mn.append(
                        {
                            "domain": dom,
                            "ip": ip,
                            "rrtype": rr,
                            "first_seen": row.get("firstSeenTimestamp") or row.get("firstSeen"),
                            "last_seen": row.get("lastSeenTimestamp") or row.get("lastSeen"),
                        }
                    )
            saved = _record_pdns_resolutions(db, source_id="mnemonic-pdns", ref_url=mn_url, records=parsed_mn)
            all_resolutions.extend(saved)
            if saved:
                notes.append(f"Enriched {query_val} via Mnemonic PassiveDNS ({len(saved)} historical IP↔domain binding(s))")
    except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        notes.append(f"Mnemonic PDNS lookup skipped: {exc}")

    # 2. Optional CIRCL Passive DNS (NDJSON lines)
    circl_user = os.environ.get("CIRCL_PDNS_USER", "").strip()
    circl_pass = os.environ.get("CIRCL_PDNS_PASS", "").strip()
    if circl_user and circl_pass:
        try:
            c_url = CIRCL_PDNS_URL.format(query=quote_plus(query_val))
            tok = base64.b64encode(f"{circl_user}:{circl_pass}".encode("utf-8")).decode("ascii")
            status, body, _ = http.get_cached_or_fetch(
                c_url,
                headers={"Authorization": f"Basic {tok}", "Accept": "application/x-ndjson, application/json"},
                ttl_seconds=24 * 3600,
                source_id="circl-pdns",
            )
            if status == 200 and body:
                parsed_circl: List[Dict[str, str]] = []
                for line in body.splitlines()[:40]:
                    line = line.strip()
                    if not line.startswith("{"):
                        continue
                    row = json.loads(line)
                    rrname = str(row.get("rrname") or "").strip().lower().rstrip(".")
                    rdata = str(row.get("rdata") or "").strip()
                    if DOMAIN_RE.fullmatch(rrname) and _is_valid_public_ipv4(rdata):
                        parsed_circl.append(
                            {
                                "domain": rrname,
                                "ip": rdata,
                                "rrtype": str(row.get("rrtype") or "A").upper(),
                                "first_seen": row.get("time_first"),
                                "last_seen": row.get("time_last"),
                            }
                        )
                saved = _record_pdns_resolutions(db, source_id="circl-pdns", ref_url=c_url, records=parsed_circl)
                all_resolutions.extend(saved)
                if saved:
                    notes.append(f"Enriched {query_val} via CIRCL Passive DNS ({len(saved)} resolution(s))")
        except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            notes.append(f"CIRCL PDNS lookup skipped: {exc}")

    # 3. Optional SecurityTrails domain history
    st_key = os.environ.get("SECURITYTRAILS_API_KEY", "").strip()
    if st_key and host_domain:
        try:
            st_url = SECURITYTRAILS_DOMAIN_PDNS_URL.format(domain=quote_plus(host_domain))
            status, body, _ = http.get_cached_or_fetch(
                st_url,
                headers={"APIKEY": st_key, "Accept": "application/json"},
                ttl_seconds=24 * 3600,
                source_id="securitytrails-pdns",
            )
            if status == 200 and body:
                recs = (json.loads(body) or {}).get("records") or []
                parsed_st: List[Dict[str, str]] = []
                for rec in recs[:25]:
                    if not isinstance(rec, dict):
                        continue
                    fs = rec.get("first_seen")
                    ls = rec.get("last_seen")
                    for val in rec.get("values") or []:
                        ip_cand = str(val.get("ip") or "").strip() if isinstance(val, dict) else ""
                        if _is_valid_public_ipv4(ip_cand):
                            parsed_st.append(
                                {
                                    "domain": host_domain,
                                    "ip": ip_cand,
                                    "rrtype": "A",
                                    "first_seen": fs,
                                    "last_seen": ls,
                                }
                            )
                saved = _record_pdns_resolutions(db, source_id="securitytrails-pdns", ref_url=st_url, records=parsed_st)
                all_resolutions.extend(saved)
                if saved:
                    notes.append(f"Enriched {host_domain} via SecurityTrails PDNS ({len(saved)} resolution(s))")
        except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            notes.append(f"SecurityTrails PDNS lookup skipped: {exc}")

    if all_resolutions:
        db.upsert_entity(
            entity_type="indicator",
            canonical_name=canonical_name,
            source_id=ensure_extended_feed_source(db, "mnemonic-pdns"),
            attributes={"pdns_historical_resolutions": all_resolutions[:20]},
        )


from cti.routing_and_ranking import (  # noqa: E402,F401
    CLOUDFLARE_RADAR_ASN_URL,
    CLOUDFLARE_RADAR_BGP_HIJACKS_URL,
    CLOUDFLARE_RADAR_BGP_LEAKS_URL,
    CLOUDFLARE_RADAR_DOMAIN_RANK_URL,
    CLOUDFLARE_URLSCANNER_SEARCH_URL,
    RIPESTAT_NETWORK_INFO_URL,
    RIPESTAT_RPKI_VALIDATION_URL,
    TRANCO_DOMAIN_RANK_URL,
    enrich_asn_cloudflare_radar,
    enrich_domain_tranco_ranking,
    enrich_indicator_cloudflare_radar,
    enrich_ip_ripestat_rpki,
    sync_cloudflare_radar_bgp_events,
    sync_safedep_blog_feed,
)

_AI_STACK_KEYWORDS_RE = re.compile(
    r"\b(?:langchain|pytorch|transformers|huggingface|ollama|vllm|llamaindex|mcp|modelcontextprotocol|openai|anthropic|autogpt|comfyui)\b",
    re.IGNORECASE,
)


def sync_spamhaus_drop_feed(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    url: str = SPAMHAUS_DROP_JSON_URL,
    ttl_seconds: int = 3600,
    force_refresh: bool = False,
    max_entries: int = 600,
) -> Dict[str, Any]:
    """Ingest Spamhaus DROP v4 NDJSON hijacked/botnet routing netblocks into `network`."""
    status, body, from_cache = http.get_cached_or_fetch(
        url,
        headers={"Accept": "application/json, text/plain"},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id="spamhaus-drop",
    )
    early = _non_200_feed_result("spamhaus-drop", status, body)
    if early is not None:
        return early

    sid = ensure_extended_feed_source(db, "spamhaus-drop")
    now_iso = _utc_now_iso()
    infra_id, _ = db.upsert_entity(
        entity_type="infrastructure",
        canonical_name="Spamhaus DROP Spammer/Botnet Infrastructure",
        sub_type="bulletproof-network",
        source_id=sid,
        description="High-confidence hijacked and bulletproof IPv4 netblocks tracked on Spamhaus DROP.",
        observed_at=now_iso,
        attributes={
            "feed_url": url,
            "is_spamhaus_drop": True,
            "intel_domains": ["network"],
            "primary_domain": "network",
        },
    )

    ingested = 0
    skipped = 0
    for line in body.splitlines():
        raw = line.strip()
        if not raw or not raw.startswith("{"):
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError:
            skipped += 1
            continue
        if not isinstance(rec, dict) or rec.get("type") == "metadata":
            continue
        cidr = str(rec.get("cidr") or "").strip()
        if not cidr or not _is_valid_public_cidr(cidr):
            skipped += 1
            continue
        if ingested >= max_entries:
            break
        sblid = str(rec.get("sblid") or "").strip()
        rir = str(rec.get("rir") or "").strip()
        eid, _ = db.upsert_entity(
            entity_type="indicator",
            canonical_name=cidr,
            sub_type="ipv4-cidr",
            source_id=sid,
            description=f"Spamhaus DROP hijacked/botnet netblock {cidr} ({sblid or 'DROP'}, RIR={rir or 'unknown'}).",
            tags=["domain:network", "spamhaus-drop", "bgp-hijack"],
            observed_at=now_iso,
            evidence_reference=url,
            attributes={
                "is_spamhaus_drop": True,
                "spamhaus_sblid": sblid,
                "rir": rir,
                "intel_domains": ["network"],
                "primary_domain": "network",
            },
        )
        db.upsert_relationship(
            source_id=eid,
            relationship_type="HOSTED_ON",
            target_id=infra_id,
            evidence_source_id=sid,
            epistemic_claim="REPORTED",
            evidence_snippet=f"Spamhaus DROP lists {cidr} under advisory {sblid or 'DROP'} ({rir or 'N/A'}).",
            evidence_grade=5,
            observed_at=now_iso,
            source_reference=url,
        )
        ingested += 1

    return {
        "source": "spamhaus-drop",
        "status": status,
        "from_cache": bool(from_cache),
        "ingested": ingested,
        "skipped": skipped,
    }


_ADVISORY_BENIGN_HOSTS: FrozenSet[str] = frozenset({
    "github.com",
    "www.github.com",
    "api.github.com",
    "raw.githubusercontent.com",
    "gist.github.com",
    "objects.githubusercontent.com",
    "npmjs.com",
    "www.npmjs.com",
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "crates.io",
    "pkg.go.dev",
    "proxy.golang.org",
    "repo1.maven.org",
    "central.sonatype.com",
    "mvnrepository.com",
    "rubygems.org",
    "nuget.org",
    "www.nuget.org",
    "osv.dev",
    "api.osv.dev",
    "osv-vulnerabilities.storage.googleapis.com",
    "safedep.io",
    "www.safedep.io",
    "nvd.nist.gov",
    "cve.org",
    "www.cve.org",
    "cveawg.mitre.org",
    "cwe.mitre.org",
    "attack.mitre.org",
    "owasp.org",
    "www.w3.org",
    "w3.org",
    "schema.org",
    "shields.io",
    "img.shields.io",
    "opensource.org",
    "spdx.org",
    "apache.org",
    "www.apache.org",
    "example.com",
    "example.org",
    "example.net",
    "localhost",
    "aikido.dev",
    "socket.dev",
    "stepsecurity.io",
    "snyk.io",
    "sonatype.com",
    "veracode.com",
    "mend.io",
    "checkmarx.com",
    "reversinglabs.com",
    "phylum.io",
    "endorlabs.com",
    "chainguard.dev",
    "datadoghq.com",
    "wiz.io",
    "paloaltonetworks.com",
    "bleepingcomputer.com",
    "thehackernews.com",
    "securityweek.com",
    "darkreading.com",
    "krebsonsecurity.com",
    "kam193.eu",
    "deps.dev",
    "readthedocs.io",
    "readthedocs.org",
    "gitlab.com",
    "bitbucket.org",
    "sourceforge.net",
    "docker.com",
    "anaconda.org",
    "huggingface.co",
    "groq.com",
    "api.groq.com",
    "openai.com",
    "anthropic.com",
    "rubydoc.info",
    "docs.rs",
    "javadoc.io",
    "talosintelligence.com",
    "snort.org",
    "sbx.tg",
    "sans.edu",
    "slack.com",
    "gmail.com",
    "office.com",
    "sharepoint.com",
    "gotowebinar.com",
    "zpr.io",
    "10fold.com",
    "netscaler.com",
    "siemens.com",
    "hitachienergy.com",
    "java.io",
    "proofpoint.com",
    "cofense.com",
    "sublime.security",
    "huntress.com",
    "thedfirreport.com",
    "mandiant.com",
    "cisco.com",
    "fortinet.com",
    "microsoft.com",
    "windows.net",
    "amazonaws.com",
    "googleapis.com",
    "cloudflare.com",
    "google.com",
    "apple.com",
    "adobe.com",
    "mozilla.org",
    "wikipedia.org",
    "reddit.com",
    "linkedin.com",
    "twitter.com",
    "x.com",
    "youtube.com",
    "youtu.be",
    "medium.com",
    "substack.com",
    "virustotal.com",
    "shodan.io",
    "censys.io",
    "abuse.ch",
    "cisa.gov",
    "enisa.europa.eu",
    "cert.europa.eu",
    "ncsc.gov.uk",
    "workers.dev",
    "pages.dev",
    "trycloudflare.com",
    "constantcontactpages.com",
})

_NON_DOMAIN_FILE_SUFFIXES: Tuple[str, ...] = (
    ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".py", ".pyc", ".sh", ".bash", ".zsh",
    ".ps1", ".bat", ".cmd", ".exe", ".dll", ".so", ".dylib", ".bin", ".dat", ".zip",
    ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".whl", ".jar", ".war", ".go", ".rs",
    ".rb", ".php", ".c", ".cpp", ".h", ".hpp", ".java", ".cs", ".toml", ".lock", ".ini",
    ".cfg", ".conf", ".log", ".json", ".yaml", ".yml", ".xml", ".html", ".htm", ".csv",
    ".txt", ".md", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".pdf", ".doc", ".docx",
    ".local", ".internal", ".arpa",
    ".git", ".sql", ".plist", ".service", ".popen", ".decode", ".sprint", ".print",
    ".println", ".printf", ".format", ".encode", ".loads", ".dumps", ".exec", ".eval",
    ".system", ".open", ".read", ".write", ".close", ".connect", ".socket", ".request",
    ".session", ".client", ".server", ".run", ".call", ".start", ".stop", ".init",
    ".main", ".test", ".spec", ".min", ".map", ".bak", ".old", ".tmp", ".swp", ".pem",
    ".crt", ".key", ".pub", ".db", ".sqlite", ".sqlite3", ".env", ".lockb", ".gradle",
    ".desktop", ".timer", ".mount", ".target", ".slice", ".scope",
)

_CODE_OBJECT_PREFIXES: Tuple[str, ...] = (
    "fmt.", "os.", "sys.", "subprocess.", "json.", "base64.", "urllib.", "requests.",
    "pathlib.", "shutil.", "socket.", "preview.", "console.", "window.", "document.",
    "process.", "child_process.", "crypto.", "object.", "array.", "string.", "math.",
    "reflect.", "promise.",
)

_VALID_ADVISORY_GTLDS: FrozenSet[str] = frozenset({
    "com", "net", "org", "io", "co", "ai", "dev", "app", "xyz", "top", "info", "biz",
    "me", "tv", "cc", "gg", "eu", "us", "uk", "de", "fr", "nl", "ru", "cn", "su",
    "pw", "tk", "ml", "ga", "cf", "gq", "vip", "club", "online", "site", "shop",
    "store", "tech", "cloud", "pro", "live", "work", "click", "link", "cfd", "sbs",
    "icu", "buzz", "quest", "world", "space", "fun", "life", "today", "news", "media",
    "email", "support", "services", "systems", "network", "security", "solutions",
    "digital", "agency", "studio", "page", "blog", "wiki", "docs", "tools", "host",
    "zone", "win", "bid", "loan", "men", "date", "download", "stream", "trade",
    "review", "party", "racing", "science", "wang", "xin", "kim", "red", "blue",
    "plus", "one", "moe", "lol", "wtf", "fyi", "ink", "art", "design", "games",
    "game", "edu", "gov", "mil", "int", "aero", "coop", "museum", "name", "mobi",
    "tel", "travel", "asia", "cat", "jobs", "post", "onion", "finance", "bank",
    "pay", "money", "cash", "exchange", "capital", "ventures", "fund", "partners",
    "group", "team", "company", "center", "global", "international", "academy",
    "institute", "foundation", "social", "chat", "community", "forum", "city",
    "house", "land", "earth", "eco", "bio", "health", "care", "med", "fit", "law",
    "legal", "tax", "press", "report", "guide", "tips", "help", "codes", "software",
    "engineering", "build", "works", "express", "direct", "fast", "now", "new",
    "best", "cool", "free", "sale", "deals", "promo", "market", "supply", "watch",
    "show", "video", "audio", "music", "photo", "pics", "cam", "tube", "rip",
})

_ADVISORY_REFERENCE_PATH_MARKERS: Tuple[str, ...] = (
    "/blog/",
    "/advisories/",
    "/advisory/",
    "/vulnerability/",
    "/vulnerabilities/",
    "/pypi/package/",
    "/npm/package/",
    "/talos_file_reputation",
    "/contact-us",
    "/terms-of-use",
    "/security-advisory-dashboard",
)


def _is_plausible_advisory_domain(dom: str) -> bool:
    """Reject code/file tokens and require an authoritative 2-letter ccTLD or known gTLD."""
    d = str(dom or "").strip().lower().rstrip(".")
    if not d or "." not in d:
        return False
    if d.endswith(_NON_DOMAIN_FILE_SUFFIXES) or d.startswith(_CODE_OBJECT_PREFIXES):
        return False
    labels = [lbl for lbl in d.split(".") if lbl]
    if len(labels) < 2:
        return False
    tld = labels[-1]
    if len(tld) == 2 and tld.isalpha():
        return True
    return tld in _VALID_ADVISORY_GTLDS


def _is_advisory_reference_url(url: str) -> bool:
    """Return True when a URL path points to a blog post, advisory page, or package listing."""
    try:
        path = (urlparse(str(url or "").strip()).path or "").lower()
    except ValueError:
        return True
    return any(marker in path for marker in _ADVISORY_REFERENCE_PATH_MARKERS)


def _is_benign_advisory_host(host: str, ref_host: str = "") -> bool:
    h = str(host or "").strip().lower().rstrip(".")
    if not h:
        return True
    if ref_host and (h == ref_host or h.endswith(f".{ref_host}")):
        return True
    if h in _ADVISORY_BENIGN_HOSTS:
        return True
    if h.endswith((".example.com", ".example.org", ".example.net", ".example")):
        return True
    labels = h.split(".")
    if len(labels) >= 2 and len(labels[-2]) == 1 and (len(labels) == 2 or labels[0] == "www"):
        return True
    for base in (
        "github.com",
        "githubusercontent.com",
        "npmjs.com",
        "pypi.org",
        "osv.dev",
        "safedep.io",
        "mitre.org",
        "nist.gov",
        "aikido.dev",
        "socket.dev",
        "stepsecurity.io",
        "snyk.io",
        "sonatype.com",
        "veracode.com",
        "mend.io",
        "checkmarx.com",
        "reversinglabs.com",
        "phylum.io",
        "endorlabs.com",
        "chainguard.dev",
        "datadoghq.com",
        "wiz.io",
        "paloaltonetworks.com",
        "bleepingcomputer.com",
        "thehackernews.com",
        "securityweek.com",
        "darkreading.com",
        "krebsonsecurity.com",
        "kam193.eu",
        "deps.dev",
        "readthedocs.io",
        "readthedocs.org",
        "gitlab.com",
        "bitbucket.org",
        "sourceforge.net",
        "docker.com",
        "anaconda.org",
        "huggingface.co",
        "groq.com",
        "openai.com",
        "anthropic.com",
        "rubydoc.info",
        "docs.rs",
        "javadoc.io",
        "talosintelligence.com",
        "snort.org",
        "sbx.tg",
        "sans.edu",
        "slack.com",
        "gmail.com",
        "office.com",
        "sharepoint.com",
        "gotowebinar.com",
        "zpr.io",
        "10fold.com",
        "netscaler.com",
        "siemens.com",
        "hitachienergy.com",
        "java.io",
        "proofpoint.com",
        "cofense.com",
        "sublime.security",
        "huntress.com",
        "thedfirreport.com",
        "mandiant.com",
        "cisco.com",
        "fortinet.com",
        "microsoft.com",
        "windows.net",
        "amazonaws.com",
        "googleapis.com",
        "cloudflare.com",
        "google.com",
        "apple.com",
        "adobe.com",
        "mozilla.org",
        "wikipedia.org",
        "reddit.com",
        "linkedin.com",
        "twitter.com",
        "x.com",
        "youtube.com",
        "youtu.be",
        "medium.com",
        "substack.com",
        "virustotal.com",
        "shodan.io",
        "censys.io",
        "abuse.ch",
        "cisa.gov",
        "enisa.europa.eu",
        "cert.europa.eu",
        "ncsc.gov.uk",
    ):
        if h == base or h.endswith(f".{base}"):
            return True
    return False


def _is_version_number_ipv4(ip_s: str, text: str) -> bool:
    """Return True when a dotted quad in prose represents a software/firmware version or network ID."""
    if ip_s.endswith(".0"):
        return True
    parts = ip_s.split(".")
    if len(parts) == 4 and parts[0].isdigit() and int(parts[0]) < 10 and parts[2] == "0":
        return True
    return bool(
        re.search(
            rf"(?:v(?:ersion)?|rel(?:ease)?|build|patch|prior\s+to|before|through|update|firmware)\s*[:=]?\s*{re.escape(ip_s)}\b",
            text,
            re.IGNORECASE,
        )
    )


def _is_sentence_collision_domain(dom_s: str, text: str) -> bool:
    """Return True when a prose token like `BEC.In` only appears with capitalized post-dot start."""
    if "." not in dom_s:
        return False
    prefix = dom_s.rsplit(".", 1)[0]
    cap_pat = rf"(?i:\b{re.escape(prefix)}\.)[A-Z]"
    if not re.search(cap_pat, text):
        return False
    exact_lower_pat = rf"\b{re.escape(dom_s)}\b"
    defanged_lower_pat = rf"\b{re.escape(prefix)}(?:\[\.\]|\(\.\)|\{{\.\}}){re.escape(dom_s.rsplit('.', 1)[1])}\b"
    return not (re.search(exact_lower_pat, text) or re.search(defanged_lower_pat, text))


def link_advisory_observables(
    db: CTIGraphDB,
    *,
    report_id: str,
    text: str,
    source_id: str,
    ref_url: str = "",
    observed_at: Optional[str] = None,
    malware_ids: Sequence[str] = (),
    domains: Sequence[str] = ("supply-chain",),
    max_indicators: int = 15,
) -> int:
    """
    Extract high-signal URLs, IPv4s, domains, and file hashes from supply-chain advisories
    via `extract_triage_observables` and link them as domain-tagged `indicator` entities.
    """
    if not text or not report_id:
        return 0
    from cti.normalizer import check_warninglist
    from cti.triage import extract_triage_observables

    obs = extract_triage_observables(
        text,
        include_private=False,
        limit_per_type=max(int(max_indicators) * 5, 60),
    )
    ref_host = (urlparse(ref_url).hostname or "").strip().lower() if ref_url else ""
    dom_list = list(dict.fromkeys(str(d).strip().lower() for d in domains if str(d).strip())) or ["supply-chain"]
    dom_tags = [f"domain:{d}" for d in dom_list]
    obs_ts = observed_at or _utc_now_iso()

    candidates: List[Tuple[str, str]] = []
    seen_vals: Set[str] = set()
    url_hosts: Set[str] = set()

    for raw_url in obs.get("url") or []:
        u = str(raw_url or "").strip()
        if not u or u in seen_vals:
            continue
        if any(ch in u for ch in ("<", ">", "{", "}")) or "%s" in u or "redacted" in u.lower():
            continue
        if _is_advisory_reference_url(u):
            continue
        try:
            u_host = (urlparse(u).hostname or "").strip().lower()
        except ValueError:
            continue
        if _is_benign_advisory_host(u_host, ref_host=ref_host):
            continue
        if u_host and check_warninglist(u_host, "domain-name"):
            continue
        if u_host:
            url_hosts.add(u_host)
        seen_vals.add(u)
        candidates.append(("url", u))

    for raw_ip in obs.get("ipv4") or []:
        ip_s = str(raw_ip or "").strip()
        if not ip_s or ip_s in seen_vals:
            continue
        if _is_version_number_ipv4(ip_s, text):
            continue
        if check_warninglist(ip_s, "ipv4-addr"):
            continue
        seen_vals.add(ip_s)
        candidates.append(("ipv4-addr", ip_s))

    for raw_dom in obs.get("domain") or []:
        dom_s = str(raw_dom or "").strip().lower().rstrip(".")
        if not dom_s or dom_s in seen_vals or dom_s in url_hosts:
            continue
        if not _is_plausible_advisory_domain(dom_s):
            continue
        if _is_sentence_collision_domain(dom_s, text):
            continue
        if _is_benign_advisory_host(dom_s, ref_host=ref_host):
            continue
        if check_warninglist(dom_s, "domain-name"):
            continue
        seen_vals.add(dom_s)
        candidates.append(("domain-name", dom_s))

    for raw_hash in obs.get("hash") or []:
        h_s = str(raw_hash or "").strip().lower()
        if not h_s or h_s in seen_vals:
            continue
        seen_vals.add(h_s)
        candidates.append((HASH_LENGTH_TO_TYPE.get(len(h_s), "file:sha256"), h_s))

    dom_tag_slug = f"{dom_list[0]}-ioc"
    linked = 0
    for sub_type, val in candidates[:max_indicators]:
        ind_id, _ = db.upsert_entity(
            entity_type="indicator",
            canonical_name=val,
            sub_type=sub_type,
            source_id=source_id,
            description=f"IOC ({sub_type}) extracted from {source_id} ({dom_list[0]}) advisory.",
            tags=[*dom_tags, dom_tag_slug, "advisory-extracted"],
            observed_at=obs_ts,
            evidence_reference=ref_url or None,
            attributes={
                "intel_domains": dom_list,
                "primary_domain": dom_list[0],
                "extracted_from_advisory": True,
                "advisory_ref": ref_url or "",
            },
        )
        db.upsert_relationship(
            source_id=ind_id,
            relationship_type="REPORTED_IN",
            target_id=report_id,
            evidence_source_id=source_id,
            report_entity_id=report_id,
            epistemic_claim="REPORTED",
            source_status="REPORTED",
            evidence_snippet=f"Extracted observable '{val}' ({sub_type}) from {source_id} advisory.",
            evidence_grade=4,
            observed_at=obs_ts,
            source_reference=ref_url or None,
        )
        for mal_id in malware_ids:
            if not mal_id:
                continue
            if sub_type in ("url", "ipv4-addr", "domain-name"):
                db.upsert_relationship(
                    source_id=mal_id,
                    relationship_type="COMMUNICATES_WITH",
                    target_id=ind_id,
                    evidence_source_id=source_id,
                    report_entity_id=report_id,
                    epistemic_claim="REPORTED",
                    source_status="REPORTED",
                    evidence_snippet=f"Malicious package contacts '{val}' ({sub_type}) per {source_id} advisory.",
                    evidence_grade=4,
                    observed_at=obs_ts,
                    source_reference=ref_url or None,
                )
            elif sub_type in ("file-hash", "file:sha256", "file:sha1", "file:md5"):
                db.upsert_relationship(
                    source_id=ind_id,
                    relationship_type="INDICATES",
                    target_id=mal_id,
                    evidence_source_id=source_id,
                    report_entity_id=report_id,
                    epistemic_claim="REPORTED",
                    source_status="REPORTED",
                    evidence_snippet=f"File hash '{val}' associated with malicious package per {source_id} advisory.",
                    evidence_grade=4,
                    observed_at=obs_ts,
                    source_reference=ref_url or None,
                )
        linked += 1
    return linked


def _sync_ghsa_feed_stream(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    url: str,
    is_malware_feed: bool,
    source_key: str,
    ttl_seconds: int = 3600,
    force_refresh: bool = False,
    max_items: int = 40,
) -> Dict[str, Any]:
    """Ingest a GitHub Advisory stream strictly into `supply-chain` (malware) or `cve` (reviewed CVEs)."""
    status, body, from_cache = http.get_cached_or_fetch(
        url,
        headers={"Accept": "application/vnd.github+json"},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id=source_key,
    )
    early = _non_200_feed_result(source_key, status, body)
    if early is not None:
        return early

    try:
        items = json.loads(body)
    except json.JSONDecodeError:
        return {"source": source_key, "status": status, "ingested": 0, "error": "Invalid GHSA JSON"}
    if not isinstance(items, list):
        return {"source": source_key, "status": status, "ingested": 0, "error": "Malformed GHSA JSON"}

    sid = ensure_extended_feed_source(db, source_key)
    now_iso = _utc_now_iso()
    ingested = 0
    malware_linked = 0
    indicators_linked = 0

    for adv in items[:max_items]:
        if not isinstance(adv, dict):
            continue
        ghsa_id = str(adv.get("ghsa_id") or "").strip().upper()
        if not GHSA_RE.fullmatch(ghsa_id):
            continue
        summary = str(adv.get("summary") or f"GitHub Advisory {ghsa_id}").strip()
        desc = str(adv.get("description") or summary).strip()[:1200]
        html_url = str(adv.get("html_url") or f"https://github.com/advisories/{ghsa_id}").strip()
        pub_ts = _parse_ts_iso(adv.get("published_at") or adv.get("updated_at"), now_iso)
        sev = str(adv.get("severity") or ("critical" if is_malware_feed else "high")).strip().lower()
        cve_id = normalize_cve_id(str(adv.get("cve_id") or ""))
        cvss_score = (adv.get("cvss") or {}).get("score") if isinstance(adv.get("cvss"), dict) else None

        vulns = adv.get("vulnerabilities") if isinstance(adv.get("vulnerabilities"), list) else []
        ecosystems: List[str] = []
        pkg_names: List[str] = []
        for v in vulns[:5]:
            if not isinstance(v, dict):
                continue
            pkg = v.get("package") if isinstance(v.get("package"), dict) else {}
            eco = str(pkg.get("ecosystem") or "").strip()
            pname = str(pkg.get("name") or "").strip()
            if eco and eco not in ecosystems:
                ecosystems.append(eco)
            if pname and pname not in pkg_names:
                pkg_names.append(pname)

        primary_eco = ecosystems[0] if ecosystems else ""
        haystack = f"{summary} {desc} {' '.join(pkg_names)}"
        if is_malware_feed:
            domains = ["supply-chain"]
            if cve_id:
                domains.append("cve")
        else:
            domains = ["cve"]
        if _AI_STACK_KEYWORDS_RE.search(haystack):
            domains.append("ai")
        domain_tags = [f"domain:{d}" for d in domains]
        primary_domain = domains[0]

        rep_title = f"{ghsa_id}: {summary}"
        rep_tags = ["ghsa", *(["supply-chain"] if is_malware_feed else ["cve"]), *(ecosystems[:3]), *domain_tags]
        rep_id, is_new = db.upsert_entity(
            entity_type="report",
            canonical_name=rep_title,
            sub_type="malware-advisory" if is_malware_feed else "vulnerability-advisory",
            source_id=sid,
            description=desc,
            tags=rep_tags,
            published_at=pub_ts,
            observed_at=pub_ts,
            evidence_reference=html_url,
            attributes={
                "ghsa_id": ghsa_id,
                "cve_id": cve_id or None,
                "severity": sev,
                "cvss_v3_score": cvss_score,
                "ecosystem": primary_eco,
                "packages": pkg_names[:5],
                "is_malware_advisory": bool(is_malware_feed),
                "url": html_url,
                "published_at": pub_ts,
                "intel_domains": domains,
                "primary_domain": primary_domain,
            },
        )
        if is_new:
            ingested += 1

        vuln_id = None
        if cve_id:
            vuln_domains = list(dict.fromkeys(["cve", *(["supply-chain"] if is_malware_feed else []), *(["ai"] if "ai" in domains else [])]))
            vuln_id, _ = db.upsert_entity(
                entity_type="vulnerability",
                canonical_name=cve_id,
                sub_type="cve",
                source_id=sid,
                description=summary,
                tags=["ghsa", "cve", *(f"domain:{d}" for d in vuln_domains)],
                published_at=pub_ts,
                observed_at=pub_ts,
                evidence_reference=html_url,
                attributes={
                    "cve_id": cve_id,
                    "severity": sev,
                    "cvss_v3_score": cvss_score,
                    "intel_domains": vuln_domains,
                    "primary_domain": "cve",
                },
            )
            db.upsert_relationship(
                source_id=vuln_id,
                relationship_type="REPORTED_IN",
                target_id=rep_id,
                evidence_source_id=sid,
                report_entity_id=rep_id,
                epistemic_claim="REPORTED",
                source_status="REPORTED",
                evidence_snippet=f"GHSA {ghsa_id} links {cve_id}: {summary}.",
                evidence_grade=4,
                observed_at=pub_ts,
                source_reference=html_url,
            )

        created_pkg_ids: List[str] = []
        if is_malware_feed and pkg_names:
            for idx_p, pname in enumerate(pkg_names[:3]):
                eco_label = ecosystems[idx_p] if idx_p < len(ecosystems) else (primary_eco or "oss")
                canon_pkg = f"{eco_label.lower()}:{pname}"
                pkg_id, _ = db.upsert_entity(
                    entity_type="malware",
                    canonical_name=canon_pkg,
                    sub_type="malicious-package",
                    source_id=sid,
                    description=f"Malicious {eco_label} package flagged by GHSA {ghsa_id}: {summary}.",
                    tags=["ghsa-malware", "supply-chain", eco_label.lower(), *domain_tags],
                    published_at=pub_ts,
                    observed_at=pub_ts,
                    evidence_reference=html_url,
                    attributes={
                        "ecosystem": eco_label,
                        "package_name": pname,
                        "ghsa_id": ghsa_id,
                        "is_malware_advisory": True,
                        "severity": sev,
                        "url": html_url,
                        "intel_domains": domains,
                        "primary_domain": "supply-chain",
                    },
                )
                created_pkg_ids.append(pkg_id)
                malware_linked += 1
                if vuln_id:
                    db.upsert_relationship(
                        source_id=pkg_id,
                        relationship_type="EXPLOITS",
                        target_id=vuln_id,
                        evidence_source_id=sid,
                        epistemic_claim="CONFIRMED",
                        evidence_snippet=f"GHSA {ghsa_id} associates {canon_pkg} with {cve_id}.",
                        evidence_grade=5,
                        observed_at=pub_ts,
                        source_reference=html_url,
                    )

        if is_malware_feed:
            indicators_linked += link_advisory_observables(
                db,
                report_id=rep_id,
                text=f"{summary}\n{desc}",
                source_id=sid,
                ref_url=html_url,
                observed_at=pub_ts,
                malware_ids=created_pkg_ids,
                domains=domains,
            )

    return {
        "source": source_key,
        "status": status,
        "from_cache": bool(from_cache),
        "ingested": ingested,
        "malware_linked": malware_linked,
        "indicators_linked": indicators_linked,
    }


def sync_ghsa_malware_feed(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    url: str = GHSA_MALWARE_FEED_URL,
    ttl_seconds: int = 3600,
    force_refresh: bool = False,
    max_items: int = 40,
) -> Dict[str, Any]:
    """Proactively ingest GitHub Advisory Database malicious package stream (`type=malware`) into `supply-chain`."""
    return _sync_ghsa_feed_stream(
        db,
        http,
        url=url,
        is_malware_feed=True,
        source_key="ghsa-malware",
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        max_items=max_items,
    )


def sync_ghsa_critical_cve_feed(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    url: str = GHSA_CRITICAL_FEED_URL,
    ttl_seconds: int = 3600,
    force_refresh: bool = False,
    max_items: int = 40,
) -> Dict[str, Any]:
    """Ingest GitHub Advisory Database critical reviewed software CVEs (`type=reviewed&severity=critical`) into `cve`."""
    return _sync_ghsa_feed_stream(
        db,
        http,
        url=url,
        is_malware_feed=False,
        source_key="github-advisory",
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        max_items=max_items,
    )


def sync_openssf_malicious_packages_feed(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    ecosystems: Sequence[str] = OSV_SUPPLY_CHAIN_ECOSYSTEMS,
    ttl_seconds: int = 3600,
    force_refresh: bool = False,
    max_per_ecosystem: int = 6,
) -> Dict[str, Any]:
    """
    Ingest OpenSSF Malicious Packages (`MAL-*`) across npm, PyPI, Go, crates.io, and Maven
    using keyless OSV bulk `modified_id.csv` indexes + `api.osv.dev/v1/vulns/MAL-*`, and
    extract linked IOCs into `supply-chain` indicators.
    """
    sid = ensure_extended_feed_source(db, "openssf-malicious-packages")
    now_iso = _utc_now_iso()
    ingested = 0
    malware_linked = 0
    indicators_linked = 0
    ecosystems_polled: List[str] = []
    mal_ids_seen: Set[str] = set()
    any_200 = False
    all_304 = True
    last_status = 200
    from_cache_any = False

    for eco in ecosystems:
        eco_name = str(eco or "").strip()
        if not eco_name:
            continue
        csv_url = OSV_BULK_MODIFIED_CSV_URL.format(ecosystem=eco_name)
        status, body, from_cache = http.get_cached_or_fetch(
            csv_url,
            headers={"Accept": "text/csv, text/plain"},
            ttl_seconds=ttl_seconds,
            force_refresh=force_refresh,
            source_id="openssf-malicious-packages",
        )
        last_status = status
        from_cache_any = from_cache_any or bool(from_cache)
        if status == 304:
            continue
        all_304 = False
        if status != 200 or not body:
            continue
        any_200 = True
        ecosystems_polled.append(eco_name)

        mal_ids: List[str] = []
        for line in body.splitlines():
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 2:
                continue
            cand_id = parts[1].upper()
            if cand_id.startswith("MAL-") and cand_id not in mal_ids_seen:
                mal_ids_seen.add(cand_id)
                mal_ids.append(cand_id)
                if len(mal_ids) >= max(1, int(max_per_ecosystem)):
                    break

        for mal_id in mal_ids:
            detail_url = OSV_VULN_URL.format(vuln_id=mal_id)
            d_status, d_body, d_cached = http.get_cached_or_fetch(
                detail_url,
                headers={"Accept": "application/json"},
                ttl_seconds=max(ttl_seconds, 24 * 3600),
                force_refresh=False,
                source_id="openssf-malicious-packages",
            )
            from_cache_any = from_cache_any or bool(d_cached)
            if d_status != 200 or not d_body:
                continue
            try:
                rec = json.loads(d_body)
            except json.JSONDecodeError:
                continue
            if not isinstance(rec, dict):
                continue

            summary = str(rec.get("summary") or f"OpenSSF Malicious Package {mal_id}").strip()
            details = str(rec.get("details") or summary).strip()[:2000]
            pub_ts = _parse_ts_iso(rec.get("published") or rec.get("modified"), now_iso)
            osv_page = f"https://osv.dev/vulnerability/{mal_id}"
            ref_urls = [
                str(ref.get("url") or "").strip()
                for ref in (rec.get("references") or [])
                if isinstance(ref, dict) and str(ref.get("url") or "").strip()
            ]

            affected = rec.get("affected") if isinstance(rec.get("affected"), list) else []
            pkg_pairs: List[Tuple[str, str]] = []
            pkg_names: List[str] = []
            for aff in affected[:5]:
                if not isinstance(aff, dict):
                    continue
                pkg = aff.get("package") if isinstance(aff.get("package"), dict) else {}
                p_eco = str(pkg.get("ecosystem") or eco_name).strip()
                p_name = str(pkg.get("name") or "").strip()
                if p_name:
                    if (p_eco, p_name) not in pkg_pairs:
                        pkg_pairs.append((p_eco, p_name))
                    if p_name not in pkg_names:
                        pkg_names.append(p_name)

            haystack = f"{summary}\n{details}\n{' '.join(pkg_names)}"
            domains = ["supply-chain"]
            if _AI_STACK_KEYWORDS_RE.search(haystack):
                domains.append("ai")
            domain_tags = [f"domain:{d}" for d in domains]

            rep_title = f"{mal_id}: {summary}"
            rep_id, is_new = db.upsert_entity(
                entity_type="report",
                canonical_name=rep_title,
                sub_type="malware-advisory",
                source_id=sid,
                description=details[:1200],
                tags=["openssf-malicious-packages", "supply-chain", eco_name.lower(), *domain_tags],
                published_at=pub_ts,
                observed_at=pub_ts,
                evidence_reference=osv_page,
                attributes={
                    "osv_id": mal_id,
                    "is_malware_advisory": True,
                    "ecosystem": eco_name,
                    "packages": pkg_names[:5],
                    "url": osv_page,
                    "published_at": pub_ts,
                    "intel_domains": domains,
                    "primary_domain": "supply-chain",
                },
            )
            if is_new:
                ingested += 1

            pkg_ids: List[str] = []
            for p_eco, p_name in pkg_pairs[:3]:
                canon_pkg = f"{p_eco.lower()}:{p_name}"
                pkg_id, _ = db.upsert_entity(
                    entity_type="malware",
                    canonical_name=canon_pkg,
                    sub_type="malicious-package",
                    source_id=sid,
                    description=f"Malicious {p_eco} package tracked by OpenSSF {mal_id}: {summary}.",
                    tags=["openssf-malicious-packages", "supply-chain", p_eco.lower(), *domain_tags],
                    published_at=pub_ts,
                    observed_at=pub_ts,
                    evidence_reference=osv_page,
                    attributes={
                        "osv_id": mal_id,
                        "ecosystem": p_eco,
                        "package_name": p_name,
                        "is_malware_advisory": True,
                        "url": osv_page,
                        "intel_domains": domains,
                        "primary_domain": "supply-chain",
                    },
                )
                pkg_ids.append(pkg_id)
                malware_linked += 1
                db.upsert_relationship(
                    source_id=pkg_id,
                    relationship_type="REPORTED_IN",
                    target_id=rep_id,
                    evidence_source_id=sid,
                    report_entity_id=rep_id,
                    epistemic_claim="CONFIRMED",
                    evidence_snippet=f"OpenSSF {mal_id} identifies malicious package {canon_pkg}.",
                    evidence_grade=5,
                    observed_at=pub_ts,
                    source_reference=osv_page,
                )

            indicators_linked += link_advisory_observables(
                db,
                report_id=rep_id,
                text=f"{summary}\n{details}\n" + "\n".join(ref_urls),
                source_id=sid,
                ref_url=osv_page,
                observed_at=pub_ts,
                malware_ids=pkg_ids,
                domains=domains,
            )

    if all_304 and not any_200:
        return {"source": "openssf-malicious-packages", "status": 304, "ingested": 0, "not_modified": True}
    if not any_200:
        return {"source": "openssf-malicious-packages", "status": last_status, "ingested": 0, "error": f"HTTP {last_status}"}
    return {
        "source": "openssf-malicious-packages",
        "status": 200,
        "from_cache": from_cache_any,
        "ecosystems": ecosystems_polled,
        "ingested": ingested,
        "malware_linked": malware_linked,
        "indicators_linked": indicators_linked,
    }


def sync_mitre_atlas_feed(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    url: str = MITRE_ATLAS_STIX_URL,
    ttl_seconds: int = 24 * 3600,
    force_refresh: bool = False,
    max_items: int = 200,
) -> Dict[str, Any]:
    """Ingest MITRE ATLAS STIX 2.1 AI/ML adversarial techniques (`AML.T*`) into `ai` domain."""
    status, body, from_cache = http.get_cached_or_fetch(
        url,
        headers={"Accept": "application/json"},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id="mitre-atlas",
    )
    early = _non_200_feed_result("mitre-atlas", status, body)
    if early is not None:
        return early

    try:
        bundle = json.loads(body)
    except json.JSONDecodeError as exc:
        return {"source": "mitre-atlas", "status": status, "ingested": 0, "error": f"Invalid JSON: {exc}"}

    objs = bundle.get("objects") if isinstance(bundle, dict) else None
    if not isinstance(objs, list):
        return {"source": "mitre-atlas", "status": status, "ingested": 0, "error": "Malformed ATLAS bundle"}

    sid = ensure_extended_feed_source(db, "mitre-atlas")
    ingested = 0
    for obj in objs:
        if ingested >= max_items:
            break
        if not isinstance(obj, dict) or obj.get("type") != "attack-pattern":
            continue
        name = str(obj.get("name") or "").strip()
        if not name:
            continue
        ext_refs = obj.get("external_references") if isinstance(obj.get("external_references"), list) else []
        aml_id = ""
        ref_url = "https://atlas.mitre.org/"
        for er in ext_refs:
            if isinstance(er, dict) and str(er.get("external_id") or "").startswith("AML."):
                aml_id = str(er["external_id"]).strip()
                ref_url = str(er.get("url") or ref_url).strip()
                break
        if not aml_id:
            continue
        tactics = [
            str(kc.get("phase_name") or "").strip()
            for kc in (obj.get("kill_chain_phases") or [])
            if isinstance(kc, dict) and kc.get("phase_name")
        ]
        canon = f"{aml_id} - {name}"
        pub_ts = _parse_ts_iso(obj.get("modified") or obj.get("created"), _utc_now_iso())
        db.upsert_entity(
            entity_type="attack-pattern",
            canonical_name=canon,
            sub_type="mitre-atlas",
            source_id=sid,
            description=str(obj.get("description") or "")[:1200],
            tags=["domain:ai", "mitre-atlas", *tactics],
            published_at=pub_ts,
            observed_at=pub_ts,
            evidence_reference=ref_url,
            aliases=[aml_id, name],
            attributes={
                "atlas_id": aml_id,
                "tactics": tactics,
                "matrix": "MITRE ATLAS",
                "url": ref_url,
                "intel_domains": ["ai"],
                "primary_domain": "ai",
            },
        )
        ingested += 1

    return {
        "source": "mitre-atlas",
        "status": status,
        "from_cache": bool(from_cache),
        "ingested": ingested,
    }


def sync_kubernetes_cve_feed(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    url: str = K8S_OFFICIAL_CVE_FEED_URL,
    ttl_seconds: int = 6 * 3600,
    force_refresh: bool = False,
    max_items: int = 35,
) -> Dict[str, Any]:
    """Ingest official Kubernetes SIG Security CVE JSON feed into `cloud` + `cve` domains."""
    status, body, from_cache = http.get_cached_or_fetch(
        url,
        headers={"Accept": "application/json"},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id="k8s-cve-feed",
    )
    early = _non_200_feed_result("k8s-cve-feed", status, body)
    if early is not None:
        return early

    try:
        payload = json.loads(body)
    except json.JSONDecodeError as exc:
        return {"source": "k8s-cve-feed", "status": status, "ingested": 0, "error": f"Invalid JSON: {exc}"}

    items = payload.get("items") if isinstance(payload, dict) else None
    if not isinstance(items, list):
        return {"source": "k8s-cve-feed", "status": status, "ingested": 0, "error": "Malformed Kubernetes CVE feed"}

    sid = ensure_extended_feed_source(db, "k8s-cve-feed")
    now_iso = _utc_now_iso()
    ingested = 0
    for item in items[:max_items]:
        if not isinstance(item, dict):
            continue
        cve_id = normalize_cve_id(str(item.get("id") or ""))
        if not cve_id:
            continue
        summary = str(item.get("summary") or item.get("title") or f"Kubernetes vulnerability {cve_id}").strip()
        content_text = str(item.get("content_text") or summary).strip()
        issue_url = str(item.get("url") or item.get("external_url") or url).strip()
        pub_ts = _parse_ts_iso(item.get("date_published"), now_iso)
        m_cvss = re.search(r"(CVSS:\d\.\d/[A-Za-z0-9:/._-]+)", content_text)
        m_score = re.search(r"CVSS Rating:\s*\*{0,2}([0-9]+(?:\.[0-9]+)?)\*{0,2}", content_text)
        cvss_vector = m_cvss.group(1) if m_cvss else ""
        try:
            cvss_score = float(m_score.group(1)) if m_score else None
        except ValueError:
            cvss_score = None
        sev = "unknown"
        if cvss_score is not None:
            sev = "critical" if cvss_score >= 9.0 else ("high" if cvss_score >= 7.0 else ("medium" if cvss_score >= 4.0 else "low"))

        _, is_new = db.upsert_entity(
            entity_type="vulnerability",
            canonical_name=cve_id,
            sub_type="cve",
            source_id=sid,
            description=f"{summary}\n{content_text}"[:1200],
            tags=["domain:cloud", "domain:cve", "kubernetes-cve", "k8s"],
            published_at=pub_ts,
            observed_at=pub_ts,
            evidence_reference=issue_url,
            attributes={
                "cve_id": cve_id,
                "vendor": "Kubernetes",
                "product": "Kubernetes",
                "severity": sev,
                "cvss_v3_score": cvss_score,
                "cvss_vector": cvss_vector,
                "url": issue_url,
                "published_at": pub_ts,
                "intel_domains": ["cloud", "cve"],
                "primary_domain": "cloud",
            },
        )
        if is_new:
            ingested += 1

    return {
        "source": "k8s-cve-feed",
        "status": status,
        "from_cache": bool(from_cache),
        "ingested": ingested,
    }


def sync_feodo_tracker_feed(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    url: str = FEODO_TRACKER_JSON_URL,
    ttl_seconds: int = 3600,
    force_refresh: bool = False,
    max_items: int = 500,
) -> Dict[str, Any]:
    """Ingest abuse.ch Feodo Tracker botnet C2 IPs (`INDICATES` -> `malware`) into `network`."""
    status, body, from_cache = http.get_cached_or_fetch(
        url,
        headers={"Accept": "application/json"},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id="abusech-feodo",
    )
    early = _non_200_feed_result("abusech-feodo", status, body)
    if early is not None:
        return early

    try:
        rows = json.loads(body)
    except json.JSONDecodeError as exc:
        return {"source": "abusech-feodo", "status": status, "ingested": 0, "error": f"Invalid JSON: {exc}"}
    if not isinstance(rows, list):
        return {"source": "abusech-feodo", "status": status, "ingested": 0, "error": "Malformed Feodo JSON"}

    sid = ensure_extended_feed_source(db, "abusech-feodo")
    now_iso = _utc_now_iso()
    malware_ids: Dict[str, str] = {}
    ingested = 0
    for rec in rows[:max_items]:
        if not isinstance(rec, dict):
            continue
        ip_val = str(rec.get("ip_address") or "").strip()
        if not _is_valid_public_ipv4(ip_val) or check_warninglist(ip_val, "ipv4-addr"):
            continue
        malware_name = str(rec.get("malware") or "Feodo Botnet").strip() or "Feodo Botnet"
        obs_ts = _parse_ts_iso(rec.get("last_online") or rec.get("first_seen"), now_iso)
        port_raw = rec.get("port")
        try:
            c2_port = int(port_raw) if port_raw is not None else None
        except (TypeError, ValueError):
            c2_port = None
        if malware_name not in malware_ids:
            mid, _ = db.upsert_entity(
                entity_type="malware",
                canonical_name=malware_name,
                sub_type="botnet-malware",
                source_id=sid,
                description=f"Botnet malware family ({malware_name}) tracked by abuse.ch Feodo Tracker.",
                tags=["domain:network", "feodo", "botnet", malware_name.lower().replace(" ", "-")],
                observed_at=obs_ts,
                attributes={"intel_domains": ["network"], "primary_domain": "network"},
            )
            malware_ids[malware_name] = mid

        eid, _ = db.upsert_entity(
            entity_type="indicator",
            canonical_name=ip_val,
            sub_type="ipv4-addr",
            source_id=sid,
            description=f"{malware_name} C2 IPv4 {ip_val}" + (f":{c2_port}" if c2_port else ""),
            tags=["domain:network", "feodo", "c2-server", malware_name.lower().replace(" ", "-")],
            observed_at=obs_ts,
            evidence_reference=url,
            attributes={
                "c2_framework": malware_name,
                "feodo_status": str(rec.get("status") or ""),
                "asn_or_context": str(rec.get("as_name") or ""),
                "country": str(rec.get("country") or ""),
                **({"c2_port": c2_port} if c2_port else {}),
                "intel_domains": ["network"],
                "primary_domain": "network",
            },
        )
        db.upsert_relationship(
            source_id=eid,
            relationship_type="INDICATES",
            target_id=malware_ids[malware_name],
            evidence_source_id=sid,
            epistemic_claim="CONFIRMED",
            evidence_snippet=f"abuse.ch Feodo Tracker associates {ip_val}" + (f":{c2_port}" if c2_port else "") + f" with {malware_name}.",
            evidence_grade=5,
            observed_at=obs_ts,
            source_reference=url,
        )
        ingested += 1

    return {
        "source": "abusech-feodo",
        "status": status,
        "from_cache": bool(from_cache),
        "ingested": ingested,
    }


def sync_msrc_updates_feed(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    url: str = MSRC_CVRF_UPDATES_URL,
    ttl_seconds: int = 6 * 3600,
    force_refresh: bool = False,
    max_items: int = 12,
) -> Dict[str, Any]:
    """Ingest Microsoft Security Response Center (MSRC) CVRF update releases into `cve`."""
    status, body, from_cache = http.get_cached_or_fetch(
        url,
        headers={"Accept": "application/json"},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id="msrc-updates",
    )
    early = _non_200_feed_result("msrc-updates", status, body)
    if early is not None:
        return early

    try:
        payload = json.loads(body)
    except json.JSONDecodeError as exc:
        return {"source": "msrc-updates", "status": status, "ingested": 0, "error": f"Invalid JSON: {exc}"}

    updates = payload.get("value") if isinstance(payload, dict) else None
    if not isinstance(updates, list):
        return {"source": "msrc-updates", "status": status, "ingested": 0, "error": "Malformed MSRC updates JSON"}

    sid = ensure_extended_feed_source(db, "msrc-updates")
    sorted_updates = sorted(
        (u for u in updates if isinstance(u, dict) and u.get("ID")),
        key=lambda u: str(u.get("CurrentReleaseDate") or u.get("InitialReleaseDate") or ""),
        reverse=True,
    )
    now_iso = _utc_now_iso()
    ingested = 0
    for item in sorted_updates[:max_items]:
        rel_id = str(item.get("ID") or "").strip()
        title = str(item.get("DocumentTitle") or f"MSRC Security Updates {rel_id}").strip()
        cvrf_url = str(item.get("CvrfUrl") or f"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{rel_id}").strip()
        pub_ts = _parse_ts_iso(item.get("CurrentReleaseDate") or item.get("InitialReleaseDate"), now_iso)
        canon = f"MSRC {rel_id}: {title}" if rel_id not in title else f"MSRC {title}"
        rep_id, is_new = db.upsert_entity(
            entity_type="report",
            canonical_name=canon,
            sub_type="vendor-advisory",
            source_id=sid,
            description=f"Microsoft MSRC security update release {rel_id} ({title}). CVRF bundle: {cvrf_url}",
            tags=["domain:cve", "msrc", "microsoft", "cvrf"],
            published_at=pub_ts,
            observed_at=pub_ts,
            evidence_reference=cvrf_url,
            attributes={
                "msrc_release_id": rel_id,
                "cvrf_url": cvrf_url,
                "severity": str(item.get("Severity") or "high").lower(),
                "url": cvrf_url,
                "published_at": pub_ts,
                "intel_domains": ["cve"],
                "primary_domain": "cve",
            },
        )
        if is_new:
            ingested += 1
        raw_cves: List[str] = []
        for c_cand in (item.get("CVEs") or item.get("cves") or item.get("Vulnerability") or []):
            if isinstance(c_cand, dict):
                cid = normalize_cve_id(str(c_cand.get("CVE") or c_cand.get("cve") or ""))
            else:
                cid = normalize_cve_id(str(c_cand or ""))
            if cid and cid not in raw_cves:
                raw_cves.append(cid)
        for m_cve in CVE_RE.findall(f"{title} {item.get('Summary') or ''}"):
            cid = normalize_cve_id(m_cve)
            if cid and cid not in raw_cves:
                raw_cves.append(cid)
        for cid in raw_cves[:40]:
            vid, _ = db.upsert_entity(
                entity_type="vulnerability",
                canonical_name=cid,
                sub_type="cve",
                source_id=sid,
                published_at=pub_ts,
                observed_at=pub_ts,
                evidence_reference=cvrf_url,
                tags=["domain:cve", "msrc", "microsoft"],
                attributes={
                    "cve_id": cid,
                    "vendor": "Microsoft",
                    "msrc_release_id": rel_id,
                    "intel_domains": ["cve"],
                    "primary_domain": "cve",
                },
            )
            db.upsert_relationship(
                source_id=vid,
                relationship_type="REPORTED_IN",
                target_id=rep_id,
                evidence_source_id=sid,
                report_entity_id=rep_id,
                epistemic_claim="CONFIRMED",
                evidence_snippet=f"Microsoft MSRC release {rel_id} addresses {cid}.",
                evidence_grade=5,
                observed_at=pub_ts,
                source_reference=cvrf_url,
            )

    return {
        "source": "msrc-updates",
        "status": status,
        "from_cache": bool(from_cache),
        "ingested": ingested,
    }


def sync_redhat_cve_feed(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    url: str = REDHAT_CVE_FEED_URL,
    ttl_seconds: int = 6 * 3600,
    force_refresh: bool = False,
    max_items: int = 25,
) -> Dict[str, Any]:
    """Ingest Red Hat Security Data CVE API into `cve`."""
    status, body, from_cache = http.get_cached_or_fetch(
        url,
        headers={"Accept": "application/json"},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id="redhat-security-data",
    )
    early = _non_200_feed_result("redhat-security-data", status, body)
    if early is not None:
        return early

    try:
        items = json.loads(body)
    except json.JSONDecodeError as exc:
        return {"source": "redhat-security-data", "status": status, "ingested": 0, "error": f"Invalid JSON: {exc}"}
    if not isinstance(items, list):
        return {"source": "redhat-security-data", "status": status, "ingested": 0, "error": "Malformed Red Hat CVE JSON"}

    sid = ensure_extended_feed_source(db, "redhat-security-data")
    now_iso = _utc_now_iso()
    ingested = 0
    for item in items[:max_items]:
        if not isinstance(item, dict):
            continue
        cve_id = normalize_cve_id(str(item.get("CVE") or ""))
        if not cve_id:
            continue
        sev = str(item.get("severity") or "unknown").strip().lower()
        try:
            score_raw = item.get("cvss3_score") or item.get("cvss_score")
            cvss_score = float(score_raw) if score_raw is not None else None
        except (TypeError, ValueError):
            cvss_score = None
        vec = str(item.get("cvss3_scoring_vector") or item.get("cvss_scoring_vector") or "").strip()
        cwe = str(item.get("CWE") or "").strip()
        desc = str(item.get("bugzilla_description") or f"Red Hat security flaw {cve_id}").strip()[:1200]
        ref_url = str(item.get("resource_url") or f"https://access.redhat.com/security/cve/{cve_id}").strip()
        pub_ts = _parse_ts_iso(item.get("public_date"), now_iso)
        _, is_new = db.upsert_entity(
            entity_type="vulnerability",
            canonical_name=cve_id,
            sub_type="cve",
            source_id=sid,
            description=desc,
            tags=["domain:cve", "redhat", "linux-cve"],
            published_at=pub_ts,
            observed_at=pub_ts,
            evidence_reference=ref_url,
            attributes={
                "cve_id": cve_id,
                "vendor": "Red Hat",
                "severity": sev,
                "cvss_v3_score": cvss_score,
                "cvss_vector": vec,
                "cwe_id": cwe,
                "url": ref_url,
                "published_at": pub_ts,
                "intel_domains": ["cve"],
                "primary_domain": "cve",
            },
        )
        if is_new:
            ingested += 1

    return {
        "source": "redhat-security-data",
        "status": status,
        "from_cache": bool(from_cache),
        "ingested": ingested,
    }


_FEED_RUNNERS: Dict[str, Tuple[str, Callable[..., Dict[str, Any]]]] = {
    "tor-exit": ("anonymizers", sync_tor_exit_list),
    "firehol": ("anonymizers", sync_firehol_ip_feed),
    "emerging-threats": ("network", sync_emerging_threats_feed),
    "spamhaus-drop": ("network", sync_spamhaus_drop_feed),
    "urlhaus": ("phishing", sync_urlhaus_recent),
    "openphish": ("phishing", sync_openphish_feed),
    "phishstats": ("phishing", sync_phishstats_feed),
    "cert-pl": ("phishing", sync_cert_pl_phishing_feed),
    "sslbl": ("c2", sync_sslbl_feeds),
    "feodo": ("c2", sync_feodo_tracker_feed),
    "c2-trackers": ("c2", sync_c2_framework_trackers),
    "threatfox": ("c2", sync_threatfox_feed),
    "malwarebazaar": ("c2", sync_malwarebazaar_recent),
    "ransomware": ("ransomware", sync_ransomware_victims),
    "radar-bgp": ("routing", sync_cloudflare_radar_bgp_events),
    "safedep-blog": ("supply-chain", sync_safedep_blog_feed),
    "ghsa-malware": ("supply-chain", sync_ghsa_malware_feed),
    "openssf-malicious": ("supply-chain", sync_openssf_malicious_packages_feed),
    "ghsa-cves": ("cve", sync_ghsa_critical_cve_feed),
    "enisa-euvd": ("cve", sync_enisa_euvd_feed),
    "nuclei-pocs": ("cve", sync_nuclei_poc_index_feed),
    "mitre-atlas": ("ai", sync_mitre_atlas_feed),
    "ai-osv": ("ai", sync_ai_ecosystem_osv_feed),
    "k8s-cves": ("cloud", sync_kubernetes_cve_feed),
    "warninglists": ("cloud", sync_misp_warninglists_and_cloud_ranges),
    "msrc-updates": ("cve", sync_msrc_updates_feed),
    "redhat-cves": ("cve", sync_redhat_cve_feed),
}


def sync_extended_threat_feeds(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    categories: Optional[Sequence[str]] = None,
    ttl_seconds: int = 3600,
    force_refresh: bool = False,
) -> Dict[str, Any]:
    """
    Synchronize selected (or all) extended threat feeds safely with per-feed failure isolation.
    Categories: `anonymizers`, `phishing`, `c2`, `ransomware`, `routing`, `supply-chain`, `misp` (or individual feed keys).
    """
    selected = {c.strip().lower() for c in (categories or ["all"]) if c.strip()}
    run_all = "all" in selected

    results: Dict[str, Any] = {}
    total_ingested = 0
    errors: List[str] = []

    for feed_key, (cat_name, fn) in _FEED_RUNNERS.items():
        if not (run_all or cat_name in selected or feed_key in selected or (feed_key == "urlhaus" and "urlhaus" in selected)):
            continue
        try:
            res = fn(db, http, ttl_seconds=ttl_seconds, force_refresh=force_refresh)
            results[feed_key] = res
            total_ingested += int(res.get("ingested") or 0) + int(res.get("ip_ingested") or 0) + int(res.get("ja3_ingested") or 0)
            if res.get("error"):
                errors.append(f"{feed_key}: {res['error']}")
        except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            results[feed_key] = {"source": feed_key, "ingested": 0, "error": str(exc)}
            errors.append(f"{feed_key}: {exc}")

    if run_all or "misp" in selected:
        try:
            from cti.taxii_misp import sync_misp_osint_feed

            m_res = sync_misp_osint_feed(db, http, ttl_seconds=ttl_seconds, force_refresh=force_refresh)
            results["misp"] = m_res
            total_ingested += int(m_res.get("indicators_ingested") or 0)
            if m_res.get("error"):
                errors.append(f"misp: {m_res['error']}")
        except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            results["misp"] = {"source": "misp-osint-feed", "ingested": 0, "error": str(exc)}
            errors.append(f"misp: {exc}")

    return {
        "total_ingested": total_ingested,
        "feeds": results,
        "errors": errors,
    }


def summarize_extended_threat_overlaps(db: CTIGraphDB) -> Dict[str, Any]:
    """
    Check for graph overlaps between cloud runtime telemetry (`COMMUNICATES_WITH` from
    `cloud-principal` / `cloud-resource`) and extended CTI threat indicators
    (Tor exits, FireHOL, C2 frameworks, SSLBL, URLhaus, OpenPhish, MISP, ThreatBook).
    """
    rows = db.conn.execute(
        """
        SELECT DISTINCT
            e_src.canonical_name AS cloud_entity,
            e_src.entity_type AS cloud_entity_type,
            e_ind.canonical_name AS indicator,
            e_ind.sub_type AS indicator_type,
            COALESCE(
                (SELECT '[' || GROUP_CONCAT(REPLACE(REPLACE(eo.tags_json, '[', ''), ']', ''), ',') || ']'
                 FROM entity_observations eo WHERE eo.entity_id = e_ind.id AND eo.tags_json != '[]'),
                '[]'
            ) AS tags_json,
            e_ind.attributes_json,
            r.last_observed_at
        FROM relationships r
        JOIN entities e_src ON e_src.id = r.source_id
        JOIN entities e_ind ON e_ind.id = r.target_id
        WHERE r.relationship_type = 'COMMUNICATES_WITH'
          AND e_src.entity_type IN ('cloud-principal', 'cloud-resource')
          AND e_ind.entity_type = 'indicator'
        ORDER BY r.last_observed_at DESC, e_ind.canonical_name ASC
        LIMIT 200
        """
    ).fetchall()

    from cti.cidr_index import build_cidr_index_from_db

    cidr_index = build_cidr_index_from_db(db)
    overlaps: List[Dict[str, Any]] = []
    for row in rows:
        try:
            tags = json.loads(row["tags_json"] or "[]")
        except (json.JSONDecodeError, TypeError, ValueError):
            tags = []
        try:
            attrs = json.loads(row["attributes_json"] or "{}")
        except (json.JSONDecodeError, TypeError, ValueError):
            attrs = {}
        threat_signals: List[str] = []
        if attrs.get("is_anonymizer"):
            threat_signals.append(str(attrs.get("anonymizer_type") or "anonymizer"))
        if attrs.get("is_spamhaus_drop"):
            threat_signals.append("spamhaus-drop")
        if attrs.get("c2_framework"):
            threat_signals.append(f"c2:{attrs['c2_framework']}")
        if attrs.get("agentic_tool"):
            threat_signals.append(f"agentic:{attrs['agentic_tool']}")
        if attrs.get("urlhaus_threat"):
            threat_signals.append(f"urlhaus:{attrs['urlhaus_threat']}")
        if attrs.get("phishing_source"):
            threat_signals.append(f"phishing:{attrs['phishing_source']}")
        if attrs.get("sslbl_port"):
            threat_signals.append("sslbl")
        for t in tags:
            tl = str(t).lower()
            if tl in ("tor-exit", "firehol", "spamhaus-drop", "urlhaus", "openphish", "phishstats", "sslbl", "c2-server", "misp-osint"):
                if tl not in threat_signals:
                    threat_signals.append(tl)

        ind_val = str(row["indicator"] or "").strip()
        ip_cand = ind_val.split(":", 1)[0] if (ind_val.count(":") == 1 and "." in ind_val) else ind_val
        cidr_hit = cidr_index.lookup_best(ip_cand) if ip_cand and "/" not in ip_cand else None
        if cidr_hit is not None:
            cidr_sig = f"cidr:{cidr_hit['cidr']}"
            if cidr_sig not in threat_signals:
                threat_signals.append(cidr_sig)
            try:
                c_attrs = json.loads(cidr_hit["entity"].get("attributes_json") or "{}")
            except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError):
                c_attrs = {}
            if c_attrs.get("is_spamhaus_drop") and "spamhaus-drop" not in threat_signals:
                threat_signals.append("spamhaus-drop")
            if c_attrs.get("is_anonymizer"):
                anon_lbl = str(c_attrs.get("anonymizer_type") or "firehol")
                if anon_lbl not in threat_signals:
                    threat_signals.append(anon_lbl)

        if threat_signals:
            overlaps.append(
                {
                    "cloud_entity": row["cloud_entity"],
                    "cloud_entity_type": row["cloud_entity_type"],
                    "indicator": row["indicator"],
                    "indicator_type": row["indicator_type"],
                    "threat_signals": threat_signals,
                    "last_observed_at": row["last_observed_at"] or "",
                }
            )

    return {
        "cloud_indicator_overlap_count": len(overlaps),
        "overlaps": overlaps,
    }
