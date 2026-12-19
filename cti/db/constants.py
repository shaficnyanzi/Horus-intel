"""Canonical source aliases and shared cloud/hosting ASN classification helpers."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Optional, Tuple


SOURCE_ID_ALIASES: Dict[str, str] = {
    "abuse.ch-feodotracker": "abusech-feodo",
    "abuse.ch feodotracker": "abusech-feodo",
    "feodotracker": "abusech-feodo",
    "urlhaus": "abusech-urlhaus",
    "abuse.ch urlhaus": "abusech-urlhaus",
    "abuse.ch-urlhaus": "abusech-urlhaus",
    "wiz-cloud-threat-research": "wiz-rss",
    "wiz cloud threat research": "wiz-rss",
    "datadog-security-labs": "datadog-rss",
    "datadog security labs": "datadog-rss",
    "palo-alto-unit-42": "unit42-rss",
    "palo alto unit 42": "unit42-rss",
    "palo alto networks unit 42": "unit42-rss",
    "cisa-cybersecurity-advisories": "cisa-advisories",
    "cisa cybersecurity advisories": "cisa-advisories",
    "cert-eu": "certeu-rss",
    "cisa kev": "cisa-kev",
    "nvd": "nvd-api",
    "threatbook-artex-real-time-ioc-feed": "threatbook-artex",
    "threatbook artex real-time ioc feed": "threatbook-artex",
    "threatbook-cyberstrike-ai-real-time-ioc-feed": "threatbook-csai",
    "threatbook cyberstrike ai real-time ioc feed": "threatbook-csai",
}

# Verified numeric ASN catalog for shared cloud, VPS, CDN, and hosting providers
VERIFIED_SHARED_PROVIDER_ASNS: Dict[str, Dict[str, str]] = {
    "AS14618": {
        "asn_handle": "AMAZON-AES",
        "provider_organization": "Amazon Web Services (AWS)",
        "provider_category": "cloud_iaas",
    },
    "AS16509": {
        "asn_handle": "AMAZON-02",
        "provider_organization": "Amazon Web Services (AWS)",
        "provider_category": "cloud_iaas",
    },
    "AS14061": {
        "asn_handle": "DIGITALOCEAN-ASN",
        "provider_organization": "DigitalOcean, LLC",
        "provider_category": "cloud_iaas",
    },
    "AS393406": {
        "asn_handle": "DIGITALOCEAN-ASN-2",
        "provider_organization": "DigitalOcean, LLC",
        "provider_category": "cloud_iaas",
    },
    "AS7684": {
        "asn_handle": "SAKURA-B",
        "provider_organization": "SAKURA Internet Inc.",
        "provider_category": "vps_hosting_isp",
    },
    "AS9370": {
        "asn_handle": "SAKURA-A",
        "provider_organization": "SAKURA Internet Inc.",
        "provider_category": "vps_hosting_isp",
    },
    "AS15169": {
        "asn_handle": "GOOGLE",
        "provider_organization": "Google Cloud Platform (GCP)",
        "provider_category": "cloud_iaas",
    },
    "AS396982": {
        "asn_handle": "GOOGLE-CLOUD-PLATFORM",
        "provider_organization": "Google Cloud Platform (GCP)",
        "provider_category": "cloud_iaas",
    },
    "AS8075": {
        "asn_handle": "MICROSOFT-CORP-MSN-AS-BLOCK",
        "provider_organization": "Microsoft Azure",
        "provider_category": "cloud_iaas",
    },
    "AS13335": {
        "asn_handle": "CLOUDFLARENET",
        "provider_organization": "Cloudflare, Inc.",
        "provider_category": "cdn_edge",
    },
    "AS24940": {
        "asn_handle": "HETZNER-AS",
        "provider_organization": "Hetzner Online GmbH",
        "provider_category": "vps_hosting_isp",
    },
    "AS16276": {
        "asn_handle": "OVH",
        "provider_organization": "OVH SAS",
        "provider_category": "vps_hosting_isp",
    },
    "AS63949": {
        "asn_handle": "LINODE-AP",
        "provider_organization": "Akamai Connected Cloud / Linode",
        "provider_category": "cloud_iaas",
    },
    "AS20473": {
        "asn_handle": "AS-CHOOPA",
        "provider_organization": "The Constant Company / Vultr",
        "provider_category": "cloud_iaas",
    },
    "AS31898": {
        "asn_handle": "ORACLE-BMC-31898",
        "provider_organization": "Oracle Cloud Infrastructure (OCI)",
        "provider_category": "cloud_iaas",
    },
    "AS45102": {
        "asn_handle": "ALIBABA-CN-NET",
        "provider_organization": "Alibaba Cloud",
        "provider_category": "cloud_iaas",
    },
}

# Known shared cloud & hosting BGP handle prefixes (where upstream feed provided only a text handle/name)
SHARED_PROVIDER_HANDLE_PATTERNS: Tuple[Tuple[str, str, str], ...] = (
    ("AMAZON-AES", "Amazon Web Services (AWS)", "cloud_iaas"),
    ("AMAZON-02", "Amazon Web Services (AWS)", "cloud_iaas"),
    ("AMAZON", "Amazon Web Services (AWS)", "cloud_iaas"),
    ("DIGITALOCEAN-ASN", "DigitalOcean, LLC", "cloud_iaas"),
    ("DIGITALOCEAN", "DigitalOcean, LLC", "cloud_iaas"),
    ("SAKURA-B", "SAKURA Internet Inc.", "vps_hosting_isp"),
    ("SAKURA INTERNET", "SAKURA Internet Inc.", "vps_hosting_isp"),
    ("GOOGLE-CLOUD", "Google Cloud Platform (GCP)", "cloud_iaas"),
    ("MICROSOFT-CORP", "Microsoft Azure", "cloud_iaas"),
    ("CLOUDFLARENET", "Cloudflare, Inc.", "cdn_edge"),
    ("HETZNER", "Hetzner Online GmbH", "vps_hosting_isp"),
    ("OVH", "OVH SAS", "vps_hosting_isp"),
    ("LINODE", "Akamai Connected Cloud / Linode", "cloud_iaas"),
    ("CHOOPA", "The Constant Company / Vultr", "cloud_iaas"),
    ("VULTR", "The Constant Company / Vultr", "cloud_iaas"),
    ("ORACLE-BMC", "Oracle Cloud Infrastructure (OCI)", "cloud_iaas"),
    ("ALIBABA", "Alibaba Cloud", "cloud_iaas"),
    ("AKAMAI", "Akamai Technologies", "cdn_edge"),
    ("FASTLY", "Fastly, Inc.", "cdn_edge"),
)

_EXPLICIT_ASN_RE = re.compile(r"\bAS(\d{1,10})\b", re.IGNORECASE)


def classify_hosting_provider_asn(
    raw_label: str,
    explicit_asn: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Classify an infrastructure or ASN label into shared cloud/hosting provider context
    vs. adversary-controlled infrastructure.
    - Extracts a `verified_asn` (e.g. 'AS14061') ONLY when an explicit numeric ASN
      identifier is present in `explicit_asn` or `raw_label`. Never invents or assumes
      an ASN number from provider names alone (since providers operate multiple ASNs).
    - Normalizes whitespace without collapsing distinct provider labels unless verified
      ASN identity matches.
    """
    clean_label = re.sub(r"\s+", " ", (raw_label or "").strip())
    upper_label = clean_label.upper()

    verified_asn: Optional[str] = None
    for candidate in (explicit_asn, clean_label):
        if candidate:
            m = _EXPLICIT_ASN_RE.search(str(candidate))
            if m:
                verified_asn = f"AS{m.group(1)}"
                break

    if verified_asn and verified_asn in VERIFIED_SHARED_PROVIDER_ASNS:
        meta = VERIFIED_SHARED_PROVIDER_ASNS[verified_asn]
        return {
            "normalized_label": clean_label or verified_asn,
            "normalized_provider_name": meta["provider_organization"],
            "asn_handle": meta["asn_handle"],
            "verified_asn": verified_asn,
            "candidate_asns": [verified_asn],
            "provider_organization": meta["provider_organization"],
            "provider_category": meta["provider_category"],
            "is_shared_provider": True,
            "infrastructure_role": "shared_hosting_provider",
            "maliciousness_inferred_from_ownership": False,
        }

    for handle_prefix, org_name, category in SHARED_PROVIDER_HANDLE_PATTERNS:
        if handle_prefix in upper_label:
            cand_asns = sorted(
                asn_key
                for asn_key, asn_meta in VERIFIED_SHARED_PROVIDER_ASNS.items()
                if asn_meta["provider_organization"] == org_name
                or asn_meta["asn_handle"] == handle_prefix
            )
            return {
                "normalized_label": clean_label,
                "normalized_provider_name": org_name,
                "asn_handle": handle_prefix,
                "verified_asn": verified_asn,
                "candidate_asns": [verified_asn] if verified_asn else cand_asns,
                "provider_organization": org_name,
                "provider_category": category,
                "is_shared_provider": True,
                "infrastructure_role": "shared_hosting_provider",
                "maliciousness_inferred_from_ownership": False,
            }

    return {
        "normalized_label": clean_label,
        "normalized_provider_name": clean_label,
        "asn_handle": clean_label if verified_asn else "",
        "verified_asn": verified_asn,
        "candidate_asns": [verified_asn] if verified_asn else [],
        "provider_organization": "",
        "provider_category": "unknown",
        "is_shared_provider": False,
        "infrastructure_role": "unclassified_infrastructure",
        "maliciousness_inferred_from_ownership": False,
    }


def is_shared_cloud_or_hosting_provider(
    canonical_name: str,
    sub_type: str = "",
    attributes: Optional[Dict[str, Any]] = None,
) -> bool:
    """
    Determine whether an infrastructure entity represents a shared cloud/hosting
    provider or ASN context rather than adversary-controlled C2 infrastructure.
    """
    attrs = attributes or {}
    if attrs.get("infrastructure_role") == "adversary_infrastructure" and attrs.get("is_shared_provider") is False:
        return False
    if bool(attrs.get("is_shared_provider")) or attrs.get("infrastructure_role") == "shared_hosting_provider":
        return True
    if (sub_type or "").strip().lower() == "asn-hosting":
        return True
    info = classify_hosting_provider_asn(
        canonical_name, explicit_asn=attrs.get("verified_asn")
    )
    return bool(info["is_shared_provider"])


def can_merge_provider_entities(
    entity_a: Dict[str, Any],
    entity_b: Dict[str, Any],
    has_supporting_evidence: bool = False,
) -> Dict[str, Any]:
    """
    Determine whether two provider/infrastructure entities may be merged.
    Strictly prohibits merging similarly named entities (such as 'DIGITALOCEAN-ASN'
    and 'DIGITALOCEAN-ASN - DigitalOcean, LLC') based only on their names.
    Requires both entities to carry a matching authoritative numeric ASN identifier
    (`verified_asn`, e.g., 'AS14061') AND supporting evidence.
    """
    attrs_a = (
        json.loads(entity_a["attributes_json"])
        if isinstance(entity_a.get("attributes_json"), str) and entity_a.get("attributes_json")
        else (entity_a.get("attributes") or {})
    )
    attrs_b = (
        json.loads(entity_b["attributes_json"])
        if isinstance(entity_b.get("attributes_json"), str) and entity_b.get("attributes_json")
        else (entity_b.get("attributes") or {})
    )

    asn_a = str(attrs_a.get("verified_asn") or "").strip().upper()
    asn_b = str(attrs_b.get("verified_asn") or "").strip().upper()
    if not asn_a:
        info_a = classify_hosting_provider_asn(str(entity_a.get("canonical_name") or ""))
        asn_a = str(info_a["verified_asn"] or "")
    if not asn_b:
        info_b = classify_hosting_provider_asn(str(entity_b.get("canonical_name") or ""))
        asn_b = str(info_b["verified_asn"] or "")

    if not asn_a or not asn_b:
        return {
            "can_merge": False,
            "verified_asn": None,
            "reason": "Merge rejected: One or both provider entities lack a verified authoritative ASN identifier (cannot merge based on name similarity alone).",
        }
    if asn_a != asn_b:
        return {
            "can_merge": False,
            "verified_asn": None,
            "reason": f"Merge rejected: Authoritative ASN mismatch ({asn_a} != {asn_b}).",
        }
    if not has_supporting_evidence:
        return {
            "can_merge": False,
            "verified_asn": asn_a,
            "reason": f"Merge rejected: Matching ASN {asn_a} requires explicit supporting evidence before entity consolidation.",
        }
    return {
        "can_merge": True,
        "verified_asn": asn_a,
        "reason": f"Verified authoritative ASN match ({asn_a}) with supporting evidence.",
    }


def normalize_source_id(source_id: str) -> str:
    """Resolve legacy/display source identifiers to their canonical source ID."""
    if not source_id:
        return "unknown"
    raw = source_id.strip().lower()
    slug = raw.replace(" ", "-")
    return SOURCE_ID_ALIASES.get(raw) or SOURCE_ID_ALIASES.get(slug) or slug


def validate_information_credibility(
    information_credibility: Optional[str],
    credibility_note: Optional[str] = "",
) -> Tuple[str, str]:
    """
    Validate Admiralty Information Credibility ('1'..'6' or 'UNKNOWN').
    Numeric credibility assessments ('1'..'6') require a non-empty credibility_note.
    """
    cred = str(information_credibility or "UNKNOWN").strip().upper()
    if not cred:
        cred = "UNKNOWN"
    note = str(credibility_note or "").strip()
    if cred not in ("1", "2", "3", "4", "5", "6", "UNKNOWN"):
        raise ValueError(
            f"Invalid information_credibility '{information_credibility}'. "
            "Allowed values are '1'..'6' or 'UNKNOWN'."
        )
    if cred in ("1", "2", "3", "4", "5", "6") and not note:
        raise ValueError(
            f"Numeric information_credibility '{cred}' requires a non-empty "
            "credibility_note documenting the claim-level assessment rationale."
        )
    return cred, note


