#!/usr/bin/env python3
"""
CloudSentinel: On-Demand Cloud Enumeration & Threat Intelligence CLI
====================================================================
A lightweight, zero-cost local threat intelligence aggregator and delta-sync engine
focused on Cloud Discovery & Enumeration (AWS, Azure, GCP, Kubernetes) mapped to
MITRE ATT&CK Cloud Matrix techniques.

Data Sources (100% Free / Unauthenticated or Community Tier):
  1. CISA Known Exploited Vulnerabilities (KEV) JSON Feed
  2. Threat Research RSS Feeds (Wiz, Palo Alto Unit 42, Datadog Security Labs)
  3. URLhaus (abuse.ch) Public CSV Recent Feed (or REST API with optional URLHAUS_AUTH_KEY)
  4. GreyNoise Community API (/v3/community/{ip} unauthenticated or with GREYNOISE_API_KEY)
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import requests
import os
import re
import sqlite3
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

import feedparser
from rich import box
from rich.align import Align
from rich.columns import Columns
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text

from cti.http_client import CachedHttpClient, SourceSyncMetrics, SyncRunSummary

# ---------------------------------------------------------------------------
# Configuration & Constants
# ---------------------------------------------------------------------------

PROJECT_DIR = Path(__file__).resolve().parent
DEFAULT_DB_PATH = PROJECT_DIR / "data" / "threat_intel.db"
HTTP_TIMEOUT = 20
USER_AGENT = "Horus-Intel-TI/2.0 (Local On-Demand Multi-Domain Threat Intelligence Engine)"

RSS_FEEDS: Dict[str, str] = {
    "Wiz Cloud Threat Research": "https://www.wiz.io/feed/rss.xml",
    "Datadog Security Labs": "https://securitylabs.datadoghq.com/rss/feed.xml",
    "Palo Alto Unit 42": "https://unit42.paloaltonetworks.com/feed/",
}

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
URLHAUS_API_RECENT_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/250/"
ABUSECH_FEODO_JSON_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
GREYNOISE_COMMUNITY_URL = "https://api.greynoise.io/v3/community/{ip}"
SANS_ISC_PORT_URL = "https://isc.sans.edu/api/port/{port}?json"

# Cloud & Container Enumeration Ports monitored for active scanning volume
CLOUD_DISCOVERY_PORTS: Dict[int, Tuple[str, str, str]] = {
    6443: ("Kubernetes API Server (:6443)", "T1580", "Kubernetes"),
    10250: ("Kubernetes Kubelet API (:10250)", "T1580", "Kubernetes"),
    2375: ("Unencrypted Docker Daemon (:2375)", "T1526", "Kubernetes"),
    2379: ("etcd Cluster Key-Value Store (:2379)", "T1580", "Kubernetes"),
    8443: ("Cloud / Kubernetes Web Dashboard (:8443)", "T1538", "Multi-Cloud"),
    9000: ("MinIO / S3-Compatible Object Storage (:9000)", "T1619", "AWS"),
}

CVE_REGEX = re.compile(r"(?<![A-Za-z0-9_\-])CVE-\d{4}-\d{4,19}(?![A-Za-z0-9_\-])", re.IGNORECASE)
IPV4_REGEX = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)


# ---------------------------------------------------------------------------
# MITRE ATT&CK Cloud Discovery & Enumeration Taxonomy
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MitreTechnique:
    technique_id: str
    name: str
    tactic: str
    cloud_scopes: Tuple[str, ...]
    description: str
    keywords: Tuple[str, ...]
    regex_patterns: Tuple[re.Pattern[str], ...] = field(default_factory=tuple)


MITRE_CLOUD_TECHNIQUES: Dict[str, MitreTechnique] = {
    "T1580": MitreTechnique(
        technique_id="T1580",
        name="Cloud Infrastructure Discovery",
        tactic="Discovery",
        cloud_scopes=("AWS", "Azure", "GCP", "K8s"),
        description="Adversaries attempt to discover infrastructure resources, EC2/VM instances, VPCs, and cluster APIs.",
        keywords=(
            "describeinstances",
            "listbuckets",
            "cloud infrastructure discovery",
            "aws enumeration",
            "azure enumeration",
            "gcp enumeration",
            "ec2 metadata",
            "imds",
            "imdsv1",
            "169.254.169.254",
            "kube-apiserver",
            "kubelet",
            "/api/v1/namespaces",
            "/pods",
            "cloudtrail",
            "getcalleridentity",
            "sts:getcalleridentity",
            "resource graph",
            "cloud enumeration",
            "cloud reconnaissance",
            "infrastructure discovery",
        ),
        regex_patterns=(
            re.compile(r"\b(?:ec2|rds|eks|aks|gke):[a-z0-9_*]+\b", re.I),
            re.compile(r"169\.254\.169\.254", re.I),
            re.compile(r":(?:6443|10250|10255|2379|2375|2376)\b"),
        ),
    ),
    "T1619": MitreTechnique(
        technique_id="T1619",
        name="Cloud Storage Object Discovery",
        tactic="Discovery",
        cloud_scopes=("AWS S3", "Azure Blob", "GCS"),
        description="Adversaries enumerate objects inside cloud storage buckets, blobs, or exposed object stores.",
        keywords=(
            "s3 bucket",
            "s3:listbucket",
            "s3:getobject",
            "amazonaws.com",
            "blob.core.windows.net",
            "storage.googleapis.com",
            "exposed bucket",
            "public bucket",
            "open bucket",
            "azure blob",
            "gcs bucket",
            "cloud storage",
            "minio",
            "object storage",
            "r2.cloudflarestorage",
            "digitaloceanspaces",
            "backblaze",
        ),
        regex_patterns=(
            re.compile(r"[a-z0-9.-]+\.s3[.-][a-z0-9-]*\.amazonaws\.com", re.I),
            re.compile(r"[a-z0-9-]+\.blob\.core\.windows\.net", re.I),
            re.compile(r"storage\.googleapis\.com/[a-z0-9._-]+", re.I),
        ),
    ),
    "T1538": MitreTechnique(
        technique_id="T1538",
        name="Cloud Service Dashboard",
        tactic="Discovery",
        cloud_scopes=("AWS/Azure/GCP Console", "K8s UI"),
        description="Adversaries use cloud management consoles, Kubernetes dashboards, or web portals to survey resources.",
        keywords=(
            "cloud console",
            "aws management console",
            "azure portal",
            "gcp console",
            "kubernetes dashboard",
            "traefik dashboard",
            "portainer",
            "rancher",
            "argocd",
            "grafana",
            "consul ui",
            "nomad ui",
            "cloud service dashboard",
            "vcenter",
            "esxi",
        ),
        regex_patterns=(
            re.compile(r"/(?:api/v1/namespaces/kubernetes-dashboard|dashboard/)", re.I),
        ),
    ),
    "T1087.004": MitreTechnique(
        technique_id="T1087.004",
        name="Account Discovery: Cloud Account",
        tactic="Discovery",
        cloud_scopes=("AWS IAM", "Entra ID", "GCP IAM"),
        description="Adversaries enumerate cloud accounts, service principals, IAM roles, and users.",
        keywords=(
            "iam:listusers",
            "iam:listroles",
            "iam:getaccountauthorizationdetails",
            "entra id",
            "azure ad",
            "azuread",
            "service principal",
            "iam enumeration",
            "iam reconnaissance",
            "iam privilege escalation",
            "cloud privilege escalation",
            "sts:assumerole",
            "managed identity",
            "workload identity",
            "oauth",
            "oidc",
            "saml",
        ),
        regex_patterns=(
            re.compile(r"\biam:[a-z0-9_*]+\b", re.I),
            re.compile(r"\bsts:[a-z0-9_*]+\b", re.I),
        ),
    ),
    "T1526": MitreTechnique(
        technique_id="T1526",
        name="Cloud Service Discovery",
        tactic="Discovery",
        cloud_scopes=("AWS", "Azure", "GCP", "Multi-Cloud"),
        description="Adversaries enumerate enabled cloud services, serverless functions, secrets managers, and container registries.",
        keywords=(
            "aws lambda",
            "aws ecs",
            "amazon ecs",
            "aws ecr",
            "amazon ecr",
            "azure acr",
            "google gcr",
            "secretsmanager",
            "key vault",
            "keyvault",
            "cloud run",
            "cloud functions",
            "bedrock",
            "vertex ai",
            "sagemaker",
            "cloud service discovery",
            "container registry",
            "docker registry",
        ),
        regex_patterns=(
            re.compile(r"\b(?:aws\s+lambda|lambda\s+function|ecs|ecr|acr|gcr)\b", re.I),
        ),
    ),
    "T1552.005": MitreTechnique(
        technique_id="T1552.005",
        name="Cloud Instance Metadata API",
        tactic="Credential Access",
        cloud_scopes=("AWS/Azure IMDS", "GCP Metadata"),
        description="Adversaries abuse SSRF or local execution to query the instance metadata service (169.254.169.254) for temporary IAM credentials.",
        keywords=(
            "169.254.169.254",
            "metadata.google.internal",
            "latest/meta-data/iam",
            "metadata/identity/oauth2/token",
            "imds",
            "imdsv1",
            "imdsv2",
            "ssrf",
            "instance metadata",
            "metadata endpoint",
        ),
        regex_patterns=(
            re.compile(r"latest/meta-data", re.I),
            re.compile(r"metadata\.google\.internal", re.I),
        ),
    ),
}

CLOUD_RELEVANCE_TERMS: Tuple[str, ...] = (
    "aws",
    "amazon",
    "s3",
    "ec2",
    "iam",
    "azure",
    "entra",
    "office 365",
    "sharepoint",
    "exchange",
    "gcp",
    "google cloud",
    "kubernetes",
    "k8s",
    "kubelet",
    "docker",
    "container",
    "rancher",
    "portainer",
    "vmware",
    "esxi",
    "vcenter",
    "citrix",
    "fortinet",
    "ivanti",
    "palo alto",
    "pan-os",
    "gitlab",
    "jenkins",
    "teamcity",
    "terraform",
    "hashicorp",
    "vault",
    "consul",
    "minio",
    "grafana",
    "apache",
    "nginx",
    "traefik",
    "envoy",
    "ingress",
    "ssrf",
    "metadata",
    "cloud",
    "tenant",
    "oauth",
    "saml",
    "oidc",
)


def classify_mitre_techniques(text: str) -> Tuple[List[str], List[str]]:
    """
    Map unstructured text/URL/signature content to MITRE ATT&CK Cloud Discovery
    technique IDs and detected cloud provider scopes.
    """
    lowered = text.lower()
    matched_ids: List[str] = []
    providers: set[str] = set()

    if any(k in lowered for k in ("aws", "amazon", "s3", "ec2", "eks", "lambda", "cloudtrail")):
        providers.add("AWS")
    if any(k in lowered for k in ("azure", "entra", "blob.core", "aks", "key vault", "microsoft", "sharepoint", "exchange")):
        providers.add("Azure")
    if any(k in lowered for k in ("gcp", "google cloud", "gke", "googleapis", "vertex ai")):
        providers.add("GCP")
    if any(k in lowered for k in ("kubernetes", "k8s", "kubelet", "kube-", "helm", "pod", "rancher", "argocd", "docker", "container", "runc")):
        providers.add("Kubernetes")

    for tech_id, tech in MITRE_CLOUD_TECHNIQUES.items():
        hit = any(kw in lowered for kw in tech.keywords)
        if not hit and tech.regex_patterns:
            hit = any(pattern.search(text) for pattern in tech.regex_patterns)
        if hit:
            matched_ids.append(tech_id)

    return matched_ids, sorted(providers)


def is_cloud_relevant(text: str) -> bool:
    """Return True if the text matches cloud/container/edge infrastructure keywords."""
    lowered = text.lower()
    if any(term in lowered for term in CLOUD_RELEVANCE_TERMS):
        return True
    matched_mitre, _ = classify_mitre_techniques(text)
    return bool(matched_mitre)


# ---------------------------------------------------------------------------
# Local SQLite Storage & Delta-Sync Engine
# ---------------------------------------------------------------------------


class ThreatIntelDB:
    """SQLite persistence layer with hash/URL/CVE deduplication and delta tracking."""

    def __init__(self, db_path: Path = DEFAULT_DB_PATH) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self.conn:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS articles (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT UNIQUE NOT NULL,
                    url_hash TEXT UNIQUE NOT NULL,
                    source TEXT NOT NULL,
                    title TEXT NOT NULL,
                    published_at TEXT,
                    summary TEXT,
                    mitre_techniques TEXT,
                    cloud_providers TEXT,
                    extracted_cves TEXT,
                    first_seen_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS cves (
                    cve_id TEXT PRIMARY KEY NOT NULL,
                    vendor TEXT,
                    product TEXT,
                    vulnerability_name TEXT,
                    date_added TEXT,
                    short_description TEXT,
                    required_action TEXT,
                    known_ransomware TEXT,
                    mitre_techniques TEXT,
                    cloud_providers TEXT,
                    source TEXT NOT NULL,
                    first_seen_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS indicators (
                    indicator_hash TEXT PRIMARY KEY NOT NULL,
                    indicator_value TEXT NOT NULL,
                    original_value TEXT,
                    indicator_type TEXT NOT NULL,
                    source TEXT NOT NULL,
                    sources_json TEXT DEFAULT '[]',
                    threat_type TEXT,
                    tags TEXT,
                    mitre_techniques TEXT,
                    cloud_providers TEXT,
                    confidence TEXT,
                    first_observed_at TEXT,
                    last_observed_at TEXT,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    last_collected_at TEXT
                );

                CREATE TABLE IF NOT EXISTS entities (
                    id TEXT PRIMARY KEY NOT NULL,
                    entity_type TEXT NOT NULL,
                    canonical_name TEXT NOT NULL,
                    original_value TEXT,
                    sub_type TEXT DEFAULT '',
                    description TEXT DEFAULT '',
                    attributes_json TEXT DEFAULT '{}',
                    first_reported_at TEXT,
                    last_reported_at TEXT,
                    first_observed_at TEXT,
                    last_observed_at TEXT,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    last_collected_at TEXT,
                    source_reliability TEXT DEFAULT 'UNKNOWN',
                    information_credibility TEXT DEFAULT 'UNKNOWN',
                    confidence_score REAL DEFAULT 50.0,
                    evidence_credibility_score REAL DEFAULT 50.0,
                    freshness_score REAL DEFAULT 1.0,
                    operational_relevance_score REAL DEFAULT 100.0,
                    score_breakdown_json TEXT DEFAULT '{}',
                    is_revoked INTEGER DEFAULT 0,
                    warninglist_match TEXT
                );

                CREATE TABLE IF NOT EXISTS observation_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    entity_id TEXT,
                    indicator_hash TEXT,
                    source_id TEXT NOT NULL,
                    source_name TEXT NOT NULL,
                    original_value TEXT NOT NULL,
                    normalized_value TEXT NOT NULL,
                    indicator_type TEXT DEFAULT '',
                    threat_type TEXT DEFAULT '',
                    tags_json TEXT DEFAULT '[]',
                    attributes_json TEXT DEFAULT '{}',
                    source_reliability TEXT DEFAULT 'UNKNOWN',
                    information_credibility TEXT DEFAULT 'UNKNOWN',
                    credibility_note TEXT DEFAULT '',
                    source_claim_status TEXT DEFAULT 'REPORTED',
                    is_benign_claim INTEGER DEFAULT 0,
                    published_at TEXT,
                    first_observed_at TEXT,
                    last_observed_at TEXT,
                    collected_at TEXT NOT NULL,
                    source_reference TEXT DEFAULT '',
                    evidence_snippet TEXT DEFAULT '',
                    is_backfill INTEGER DEFAULT 0,
                    migration_note TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS sync_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_timestamp TEXT NOT NULL,
                    new_articles INTEGER DEFAULT 0,
                    new_cves INTEGER DEFAULT 0,
                    new_indicators INTEGER DEFAULT 0,
                    notes TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_articles_published ON articles(published_at DESC);
                CREATE INDEX IF NOT EXISTS idx_cves_date_added ON cves(date_added DESC);
                CREATE INDEX IF NOT EXISTS idx_indicators_last_seen ON indicators(last_seen_at DESC);
                """
            )
            existing_ind_cols = {
                str(r[1])
                for r in self.conn.execute("PRAGMA table_info(indicators)").fetchall()
            }
            for col_name, col_def in [
                ("original_value", "TEXT"),
                ("sources_json", "TEXT DEFAULT '[]'"),
                ("first_observed_at", "TEXT"),
                ("last_observed_at", "TEXT"),
                ("last_collected_at", "TEXT"),
            ]:
                if col_name not in existing_ind_cols:
                    self.conn.execute(
                        f"ALTER TABLE indicators ADD COLUMN {col_name} {col_def}"
                    )

            existing_oh_cols = {
                str(r[1])
                for r in self.conn.execute("PRAGMA table_info(observation_history)").fetchall()
            }
            for col_name, col_def in [
                ("credibility_note", "TEXT DEFAULT ''"),
                ("is_backfill", "INTEGER DEFAULT 0"),
                ("migration_note", "TEXT DEFAULT ''"),
            ]:
                if col_name not in existing_oh_cols:
                    self.conn.execute(
                        f"ALTER TABLE observation_history ADD COLUMN {col_name} {col_def}"
                    )

            self.conn.executescript(
                """
                CREATE TRIGGER IF NOT EXISTS trg_observation_history_no_update
                BEFORE UPDATE ON observation_history
                BEGIN
                    SELECT RAISE(ABORT, 'observation_history is append-only: UPDATE is prohibited');
                END;

                CREATE TRIGGER IF NOT EXISTS trg_observation_history_no_delete
                BEFORE DELETE ON observation_history
                BEGIN
                    SELECT RAISE(ABORT, 'observation_history is append-only: DELETE is prohibited');
                END;
                """
            )

    @staticmethod
    def _sha256(value: str) -> str:
        return hashlib.sha256(value.strip().lower().encode("utf-8")).hexdigest()

    @staticmethod
    def _now_iso() -> str:
        return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def close(self) -> None:
        try:
            self.conn.close()
        except sqlite3.Error:
            pass

    def upsert_article(
        self,
        *,
        url: str,
        source: str,
        title: str,
        published_at: Optional[str],
        summary: str,
        mitre_techniques: Sequence[str],
        cloud_providers: Sequence[str],
        extracted_cves: Sequence[str],
    ) -> bool:
        """Insert article if URL not seen before. Returns True if newly inserted (delta)."""
        url_clean = url.strip()
        url_hash = self._sha256(url_clean)
        now = self._now_iso()
        pub_val = published_at.strip() if published_at and published_at.strip() else None
        cur = self.conn.cursor()
        cur.execute(
            """
            INSERT OR IGNORE INTO articles (
                url, url_hash, source, title, published_at, summary,
                mitre_techniques, cloud_providers, extracted_cves, first_seen_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                url_clean,
                url_hash,
                source,
                title.strip(),
                pub_val,
                summary.strip()[:1000],
                json.dumps(list(mitre_techniques)),
                json.dumps(list(cloud_providers)),
                json.dumps(list(extracted_cves)),
                now,
            ),
        )
        self.conn.commit()
        return cur.rowcount > 0

    def upsert_cve(
        self,
        *,
        cve_id: str,
        vendor: str = "",
        product: str = "",
        vulnerability_name: str = "",
        date_added: str = "",
        short_description: str = "",
        description: str = "",
        required_action: str = "",
        known_ransomware: str = "Unknown",
        mitre_techniques: Sequence[str] = (),
        cloud_providers: Sequence[str] = (),
        source: str = "CISA KEV",
        in_cisa_kev: Optional[bool] = None,
    ) -> bool:
        """Insert CVE if not already stored. Returns True if newly inserted (delta)."""
        from cti.normalizer import validate_cve_id

        desc = (short_description or description or "").strip()
        cve_check = validate_cve_id(cve_id, source_id=source, in_cisa_kev=in_cisa_kev)
        now = self._now_iso()
        if not cve_check["is_valid_format"]:
            # Record rejected malformed CVE candidate into observation_history if table exists
            try:
                self.conn.execute(
                    """
                    INSERT INTO observation_history (
                        source_id, source_name, original_value, normalized_value,
                        indicator_type, threat_type, tags_json, attributes_json,
                        source_reliability, information_credibility, credibility_note, source_claim_status,
                        is_benign_claim, published_at, first_observed_at, last_observed_at,
                        collected_at, source_reference, evidence_snippet, is_backfill, migration_note
                    ) VALUES (?, ?, ?, '', 'vulnerability', '', '[]', ?, 'UNKNOWN', 'UNKNOWN', '', 'UNVERIFIED', 0, ?, NULL, NULL, ?, '', ?, 0, 'REJECTED_INVALID_CVE_FORMAT')
                    """,
                    (
                        source,
                        source,
                        str(cve_id or ""),
                        json.dumps({"rejection_reason": cve_check["rejection_reason"]}),
                        date_added,
                        now,
                        f"Rejected malformed CVE identifier '{cve_id}': {cve_check['rejection_reason']}",
                    ),
                )
                self.conn.commit()
            except (sqlite3.Error, ValueError, TypeError):
                pass
            return False

        canon_cve = str(cve_check["canonical_id"])
        cur = self.conn.cursor()
        cur.execute(
            """
            INSERT OR IGNORE INTO cves (
                cve_id, vendor, product, vulnerability_name, date_added,
                short_description, required_action, known_ransomware,
                mitre_techniques, cloud_providers, source, first_seen_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                canon_cve,
                vendor,
                product,
                vulnerability_name,
                date_added,
                desc[:1000],
                required_action,
                known_ransomware,
                json.dumps(list(mitre_techniques)),
                json.dumps(list(cloud_providers)),
                source,
                now,
            ),
        )
        self.conn.commit()
        return cur.rowcount > 0

    def upsert_indicator(
        self,
        *,
        indicator_value: str,
        indicator_type: str,
        source: str,
        threat_type: str,
        tags: Sequence[str],
        mitre_techniques: Sequence[str],
        cloud_providers: Sequence[str],
        confidence: str = "high",
        original_value: Optional[str] = None,
        observed_at: Optional[str] = None,
        information_credibility: str = "UNKNOWN",
        credibility_note: str = "",
    ) -> bool:
        """
        Deduplicate indicator by SHA-256 hash of its normalized value while
        preserving all contributing sources, tags, MITRE techniques, original
        raw values, canonical indicator entity linkage (`entity_id`), and an
        append-only observation_history record.
        Never invents `first_observed_at` / `last_observed_at` when `observed_at` is None.
        Returns True if newly inserted, False if an existing indicator was enriched.
        """
        from cti.database import normalize_source_id, validate_information_credibility
        from cti.models import make_entity_id
        from cti.normalizer import canonicalize_observable

        obs_cred, obs_cred_note = validate_information_credibility(
            information_credibility, credibility_note
        )
        raw_orig = original_value if original_value is not None else indicator_value
        norm_val = indicator_value.strip()
        collected_now = self._now_iso()
        obs_ts = observed_at.strip() if observed_at and observed_at.strip() else None

        # Derive canonical indicator entity_id matching CTIGraphDB.upsert_entity
        clean_val = norm_val
        asn_label = ""
        if " (" in norm_val and norm_val.endswith(")"):
            clean_val, asn_part = norm_val.split(" (", 1)
            clean_val = clean_val.strip()
            asn_label = asn_part[:-1].strip()
        elif " (" in raw_orig and raw_orig.endswith(")"):
            _, asn_part = raw_orig.split(" (", 1)
            asn_label = asn_part[:-1].strip()

        if indicator_type == "port-telemetry" and " — " in clean_val:
            clean_val = clean_val.split(" — ", 1)[0].strip()

        canon_val, inferred_sub = canonicalize_observable(clean_val, indicator_type)
        sub_type = indicator_type or inferred_sub
        ind_hash = self._sha256(f"{indicator_type}:{canon_val}")
        entity_id = make_entity_id("indicator", canon_val)
        canon_source_id = normalize_source_id(source)

        cur = self.conn.cursor()

        # Ensure the referenced indicator entity row exists in `entities`
        cur.execute(
            """
            INSERT OR IGNORE INTO entities (
                id, entity_type, canonical_name, original_value, sub_type, description,
                attributes_json, first_observed_at, last_observed_at,
                first_seen_at, last_seen_at, last_collected_at,
                source_reliability, information_credibility
            ) VALUES (?, 'indicator', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'UNKNOWN', ?)
            """,
            (
                entity_id,
                canon_val,
                raw_orig,
                sub_type,
                f"{threat_type} observed via {source}",
                json.dumps(
                    {
                        "threat_type": threat_type,
                        "cloud_providers": list(cloud_providers),
                        "original_display": raw_orig,
                        "asn_or_context": asn_label,
                    }
                ),
                obs_ts,
                obs_ts,
                collected_now,
                collected_now,
                collected_now,
                obs_cred,
            ),
        )

        existing = cur.execute(
            "SELECT * FROM indicators WHERE indicator_hash = ?",
            (ind_hash,),
        ).fetchone()

        attrs_payload = {
            "mitre_techniques": list(mitre_techniques),
            "cloud_providers": list(cloud_providers),
            "confidence": confidence,
        }
        prior_hist = cur.execute(
            """
            SELECT normalized_value, threat_type, tags_json, attributes_json,
                   information_credibility, credibility_note, last_observed_at
            FROM observation_history
            WHERE entity_id = ? AND source_id = ?
            ORDER BY id DESC LIMIT 1
            """,
            (entity_id, canon_source_id),
        ).fetchone()
        is_unchanged_repeat = False
        if prior_hist is not None:
            try:
                prior_tags = set(json.loads(prior_hist["tags_json"] or "[]"))
                prior_attrs = json.loads(prior_hist["attributes_json"] or "{}")
            except (TypeError, ValueError):
                prior_tags = set()
                prior_attrs = {}
            is_unchanged_repeat = bool(
                str(prior_hist["normalized_value"] or "") == canon_val
                and str(prior_hist["threat_type"] or "") == (threat_type or "")
                and set(tags).issubset(prior_tags)
                and prior_attrs == attrs_payload
                and str(prior_hist["information_credibility"] or "UNKNOWN") == obs_cred
                and str(prior_hist["credibility_note"] or "") == obs_cred_note
                and (
                    not obs_ts
                    or (
                        prior_hist["last_observed_at"] is not None
                        and obs_ts <= str(prior_hist["last_observed_at"])
                    )
                )
            )

        # Append immutable provenance record to `observation_history` only on first sight or material change
        if not is_unchanged_repeat:
            cur.execute(
                """
                INSERT INTO observation_history (
                    entity_id, indicator_hash, source_id, source_name, original_value, normalized_value,
                    indicator_type, threat_type, tags_json, attributes_json,
                    information_credibility, credibility_note,
                    source_claim_status, first_observed_at, last_observed_at,
                    collected_at, evidence_snippet, is_backfill, migration_note
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '')
                """,
                (
                    entity_id,
                    ind_hash,
                    canon_source_id,
                    source,
                    raw_orig,
                    canon_val,
                    indicator_type,
                    threat_type or "",
                    json.dumps(list(tags)),
                    json.dumps(attrs_payload),
                    obs_cred,
                    obs_cred_note,
                    "REPORTED",
                    obs_ts,
                    obs_ts,
                    collected_now,
                    f"Observed indicator '{raw_orig}' via {source}",
                ),
            )

        if existing is not None:
            existing_sources = json.loads(existing["sources_json"] or "[]")
            if not existing_sources and existing["source"]:
                existing_sources = [existing["source"]]
            if source not in existing_sources:
                existing_sources.append(source)

            existing_tags = json.loads(existing["tags"] or "[]")
            merged_tags = list(dict.fromkeys(list(existing_tags) + list(tags)))

            existing_mitre = json.loads(existing["mitre_techniques"] or "[]")
            merged_mitre = list(dict.fromkeys(list(existing_mitre) + list(mitre_techniques)))

            existing_provs = json.loads(existing["cloud_providers"] or "[]")
            merged_provs = list(dict.fromkeys(list(existing_provs) + list(cloud_providers)))

            first_obs = existing["first_observed_at"] or obs_ts
            if existing["first_observed_at"] and obs_ts:
                first_obs = min(str(existing["first_observed_at"]), obs_ts)
            last_obs = existing["last_observed_at"] or obs_ts
            if existing["last_observed_at"] and obs_ts:
                last_obs = max(str(existing["last_observed_at"]), obs_ts)

            cur.execute(
                """
                UPDATE indicators
                SET sources_json = ?,
                    tags = ?,
                    mitre_techniques = ?,
                    cloud_providers = ?,
                    threat_type = CASE WHEN threat_type IS NULL OR threat_type = '' THEN ? ELSE threat_type END,
                    first_observed_at = ?,
                    last_observed_at = ?,
                    last_seen_at = ?,
                    last_collected_at = ?
                WHERE indicator_hash = ?
                """,
                (
                    json.dumps(existing_sources),
                    json.dumps(merged_tags),
                    json.dumps(merged_mitre),
                    json.dumps(merged_provs),
                    threat_type,
                    first_obs,
                    last_obs,
                    collected_now,
                    collected_now,
                    ind_hash,
                ),
            )
            self.conn.commit()
            return False

        cur.execute(
            """
            INSERT INTO indicators (
                indicator_hash, indicator_value, original_value, indicator_type,
                source, sources_json, threat_type, tags, mitre_techniques,
                cloud_providers, confidence, first_observed_at, last_observed_at,
                first_seen_at, last_seen_at, last_collected_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ind_hash,
                canon_val,
                raw_orig,
                indicator_type,
                source,
                json.dumps([source]),
                threat_type,
                json.dumps(list(tags)),
                json.dumps(list(mitre_techniques)),
                json.dumps(list(cloud_providers)),
                confidence,
                obs_ts,
                obs_ts,
                collected_now,
                collected_now,
                collected_now,
            ),
        )
        self.conn.commit()
        return True

    def record_sync_run(
        self, new_articles: int, new_cves: int, new_indicators: int, notes: str = ""
    ) -> None:
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO sync_runs (run_timestamp, new_articles, new_cves, new_indicators, notes)
                VALUES (?, ?, ?, ?, ?)
                """,
                (self._now_iso(), new_articles, new_cves, new_indicators, notes),
            )

    def get_totals(self) -> Dict[str, Any]:
        cur = self.conn.cursor()
        articles = cur.execute("SELECT COUNT(*) FROM articles").fetchone()[0]
        cves = cur.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
        indicators = cur.execute("SELECT COUNT(*) FROM indicators").fetchone()[0]
        last_sync = cur.execute(
            "SELECT * FROM sync_runs ORDER BY id DESC LIMIT 1"
        ).fetchone()
        return {
            "articles": articles,
            "cves": cves,
            "indicators": indicators,
            "last_sync": dict(last_sync) if last_sync else None,
        }

    def get_mitre_distribution(self) -> List[Tuple[str, int]]:
        """Aggregate counts per MITRE technique across articles, CVEs, and indicators."""
        counts: Dict[str, int] = {tech_id: 0 for tech_id in MITRE_CLOUD_TECHNIQUES}
        cur = self.conn.cursor()
        for table in ("articles", "cves", "indicators"):
            for row in cur.execute(f"SELECT mitre_techniques FROM {table}"):
                raw = row["mitre_techniques"]
                if not raw:
                    continue
                for tech_id in json.loads(raw):
                    counts[tech_id] = counts.get(tech_id, 0) + 1
        return sorted(counts.items(), key=lambda item: item[1], reverse=True)

    def get_provider_distribution(self) -> Dict[str, int]:
        counts: Dict[str, int] = {"AWS": 0, "Azure": 0, "GCP": 0, "Kubernetes": 0}
        cur = self.conn.cursor()
        for table in ("articles", "cves", "indicators"):
            for row in cur.execute(f"SELECT cloud_providers FROM {table}"):
                raw = row["cloud_providers"]
                if not raw:
                    continue
                for provider in json.loads(raw):
                    if provider in counts:
                        counts[provider] += 1
        return counts

    def get_recent_articles(self, limit: int = 8) -> List[sqlite3.Row]:
        cur = self.conn.cursor()
        return cur.execute(
            "SELECT * FROM articles ORDER BY published_at DESC, id DESC LIMIT ?",
            (limit,),
        ).fetchall()

    def get_recent_cves(self, limit: int = 8) -> List[sqlite3.Row]:
        cur = self.conn.cursor()
        return cur.execute(
            "SELECT * FROM cves ORDER BY date_added DESC, first_seen_at DESC LIMIT ?",
            (limit,),
        ).fetchall()

    def get_recent_indicators(self, limit: int = 8) -> List[sqlite3.Row]:
        cur = self.conn.cursor()
        return cur.execute(
            "SELECT * FROM indicators ORDER BY last_seen_at DESC LIMIT ?",
            (limit,),
        ).fetchall()

    def search(self, query: str, limit: int = 20) -> Dict[str, List[Dict[str, Any]]]:
        """Search across articles, CVEs, and indicators by keyword, CVE, or MITRE ID."""
        pattern = f"%{query.strip()}%"
        cur = self.conn.cursor()
        articles = [
            dict(r)
            for r in cur.execute(
                """
                SELECT source, title, url, published_at, mitre_techniques, cloud_providers
                FROM articles
                WHERE title LIKE ? OR summary LIKE ? OR mitre_techniques LIKE ? OR extracted_cves LIKE ?
                ORDER BY published_at DESC LIMIT ?
                """,
                (pattern, pattern, pattern, pattern, limit),
            ).fetchall()
        ]
        cves = [
            dict(r)
            for r in cur.execute(
                """
                SELECT cve_id, vendor, product, vulnerability_name, date_added, mitre_techniques
                FROM cves
                WHERE cve_id LIKE ? OR vendor LIKE ? OR product LIKE ? OR vulnerability_name LIKE ? OR short_description LIKE ? OR mitre_techniques LIKE ?
                ORDER BY date_added DESC LIMIT ?
                """,
                (pattern, pattern, pattern, pattern, pattern, pattern, limit),
            ).fetchall()
        ]
        indicators = [
            dict(r)
            for r in cur.execute(
                """
                SELECT indicator_value, indicator_type, source, threat_type, tags, mitre_techniques, last_seen_at
                FROM indicators
                WHERE indicator_value LIKE ? OR tags LIKE ? OR threat_type LIKE ? OR mitre_techniques LIKE ?
                ORDER BY last_seen_at DESC LIMIT ?
                """,
                (pattern, pattern, pattern, pattern, limit),
            ).fetchall()
        ]
        return {"articles": articles, "cves": cves, "indicators": indicators}


# ---------------------------------------------------------------------------
# Data Ingestion Collectors
# ---------------------------------------------------------------------------


RSS_FEED_SOURCE_IDS: Dict[str, str] = {
    "Wiz Cloud Threat Research": "wiz-rss",
    "Datadog Security Labs": "datadog-rss",
    "Palo Alto Unit 42": "unit42-rss",
}


class ThreatCollector:
    """
    Fetches and normalizes threat data from RSS, CISA KEV, URLhaus, and GreyNoise
    using persistent SQLite caching, conditional HTTP requests, rate limiting, and failure isolation.
    """

    def __init__(
        self,
        db: ThreatIntelDB,
        console: Console,
        http_client: Optional[CachedHttpClient] = None,
    ) -> None:
        self.db = db
        self.console = console
        self.http = http_client or CachedHttpClient(db.conn)
        self.session = self.http.session

    def ingest_rss_feeds(
        self, summary: Optional[SyncRunSummary] = None
    ) -> Tuple[int, List[str]]:
        """Fetch threat research articles from Wiz, Unit 42, and Datadog Labs with caching."""
        new_count = 0
        errors: List[str] = []
        now_iso = self.db._now_iso()

        for source_name, feed_url in RSS_FEEDS.items():
            src_id = RSS_FEED_SOURCE_IDS.get(
                source_name, source_name.lower().replace(" ", "-")
            )
            src_metric = SourceSyncMetrics(source_id=src_id, start_time=now_iso)
            if summary:
                summary.add_source_metrics(src_metric)

            feed_new = 0
            feed_unchanged = 0

            try:
                res = self.http.get_cached_or_fetch(
                    feed_url,
                    ttl_seconds=3600,
                    source_id=src_id,
                    metrics=src_metric,
                )

                if res.status_code == 304 or res.is_304:
                    src_metric.finalize(
                        new_records=0,
                        unchanged_records=0,
                        explicit_status="CACHE_REUSE",
                    )
                    self.http.record_source_sync_completed(src_id)
                    continue

                if res.status_code != 200:
                    err = res.error or f"HTTP {res.status_code}"
                    errors.append(f"RSS [{source_name}]: {err}")
                    src_metric.finalize(explicit_status="FAILED", error=err)
                    continue

                parsed = feedparser.parse(res.text)
                if parsed.bozo and not parsed.entries:
                    err = f"Malformed XML feed: {parsed.bozo_exception}"
                    errors.append(f"RSS [{source_name}]: {err}")
                    src_metric.finalize(explicit_status="FAILED", error=err)
                    continue

                for entry in parsed.entries[:30]:
                    title = getattr(entry, "title", "Untitled")
                    link = getattr(entry, "link", "")
                    if not link:
                        continue
                    summary_raw = getattr(entry, "summary", "") or getattr(
                        entry, "description", ""
                    )
                    summary_clean = re.sub(r"<[^>]+>", " ", summary_raw)
                    summary_clean = re.sub(r"\s+", " ", summary_clean).strip()

                    published = getattr(entry, "published", "") or getattr(
                        entry, "updated", ""
                    )
                    published_iso = self._normalize_date(published)

                    combined_text = f"{title} {summary_clean}"
                    mitre_ids, providers = classify_mitre_techniques(combined_text)

                    cves = sorted(
                        {m.upper() for m in CVE_REGEX.findall(combined_text)}
                    )

                    if self.db.upsert_article(
                        url=link,
                        source=source_name,
                        title=title,
                        published_at=published_iso,
                        summary=summary_clean,
                        mitre_techniques=mitre_ids,
                        cloud_providers=providers,
                        extracted_cves=cves,
                    ):
                        feed_new += 1
                        new_count += 1
                    else:
                        feed_unchanged += 1

                src_metric.finalize(
                    new_records=feed_new, unchanged_records=feed_unchanged
                )
                self.http.record_source_sync_completed(src_id)

            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                err_msg = str(exc)
                errors.append(f"RSS [{source_name}]: {err_msg}")
                src_metric.finalize(explicit_status="FAILED", error=err_msg)

        return new_count, errors

    def ingest_cisa_kev(
        self, max_recent: int = 200, summary: Optional[SyncRunSummary] = None
    ) -> Tuple[int, List[str]]:
        """Fetch CISA Known Exploited Vulnerabilities with persistent caching and rate limiting."""
        new_count = 0
        unchanged_count = 0
        errors: List[str] = []
        now_iso = self.db._now_iso()

        src_metric = SourceSyncMetrics(source_id="cisa-kev", start_time=now_iso)
        if summary:
            summary.add_source_metrics(src_metric)

        try:
            res = self.http.get_cached_or_fetch(
                CISA_KEV_URL,
                ttl_seconds=3600,
                source_id="cisa-kev",
                metrics=src_metric,
            )

            if res.status_code == 304 or res.is_304:
                src_metric.finalize(
                    new_records=0, unchanged_records=0, explicit_status="CACHE_REUSE"
                )
                self.http.record_source_sync_completed("cisa-kev")
                return 0, []

            if res.status_code != 200:
                err = res.error or f"HTTP {res.status_code}"
                errors.append(f"CISA KEV: {err}")
                src_metric.finalize(explicit_status="FAILED", error=err)
                return 0, errors

            try:
                data = json.loads(res.text)
            except (json.JSONDecodeError, TypeError, ValueError) as j_exc:
                err = f"Malformed JSON: {j_exc}"
                errors.append(f"CISA KEV: {err}")
                src_metric.finalize(explicit_status="FAILED", error=err)
                return 0, errors

            vulns = data.get("vulnerabilities", [])
            vulns.sort(key=lambda v: v.get("dateAdded", ""), reverse=True)

            for v in vulns[:max_recent]:
                cve_id = v.get("cveID", "")
                vendor = v.get("vendorProject", "")
                product = v.get("product", "")
                name = v.get("vulnerabilityName", "")
                desc = v.get("shortDescription", "")
                date_added = v.get("dateAdded", "")
                action = v.get("requiredAction", "")
                ransomware = v.get("knownRansomwareCampaignUse", "Unknown")

                combined = f"{vendor} {product} {name} {desc}"
                if not is_cloud_relevant(combined):
                    continue

                mitre_ids, providers = classify_mitre_techniques(combined)

                if self.db.upsert_cve(
                    cve_id=cve_id,
                    vendor=vendor,
                    product=product,
                    vulnerability_name=name,
                    date_added=date_added,
                    short_description=desc,
                    required_action=action,
                    known_ransomware=ransomware,
                    mitre_techniques=mitre_ids,
                    cloud_providers=providers,
                    source="CISA KEV",
                    in_cisa_kev=True,
                ):
                    new_count += 1
                else:
                    unchanged_count += 1

            src_metric.finalize(
                new_records=new_count, unchanged_records=unchanged_count
            )
            self.http.record_source_sync_completed("cisa-kev")

        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            err = str(exc)
            errors.append(f"CISA KEV: {err}")
            src_metric.finalize(explicit_status="FAILED", error=err)

        return new_count, errors

    def ingest_urlhaus_and_greynoise(
        self, summary: Optional[SyncRunSummary] = None
    ) -> Tuple[int, List[str]]:
        """
        Query GreyNoise Community API, SANS ISC Cloud/Container Port Telemetry,
        and URLhaus with caching and failure isolation.
        """
        new_count = 0
        errors: List[str] = []
        candidate_ips: List[str] = []
        now_iso = self.db._now_iso()

        # 1. URLhaus API (if free abuse.ch Auth-Key is configured in environment)
        urlhaus_key = (
            os.environ.get("ABUSECH_AUTH_KEY")
            or os.environ.get("URLHAUS_AUTH_KEY")
            or ""
        ).strip()
        if urlhaus_key:
            m_uh = SourceSyncMetrics(source_id="abusech-urlhaus", start_time=now_iso)
            if summary:
                summary.add_source_metrics(m_uh)
            uh_new = 0
            uh_unchanged = 0
            try:
                res = self.http.get_cached_or_fetch(
                    URLHAUS_API_RECENT_URL,
                    headers={"Auth-Key": urlhaus_key},
                    ttl_seconds=3600,
                    source_id="abusech-urlhaus",
                    metrics=m_uh,
                )
                if res.status_code == 304 or res.is_304:
                    m_uh.finalize(new_records=0, explicit_status="CACHE_REUSE")
                    self.http.record_source_sync_completed("abusech-urlhaus")
                elif res.status_code == 200:
                    entries = json.loads(res.text).get("urls", [])
                    for item in entries[:200]:
                        url_val = item.get("url", "")
                        threat = item.get("threat", "malware_download")
                        tags = item.get("tags") or []
                        parsed_url = urlparse(url_val)
                        host = parsed_url.hostname or ""

                        if IPV4_REGEX.fullmatch(host) and host not in candidate_ips and len(candidate_ips) < 5:
                            candidate_ips.append(host)

                        combined = f"{url_val} {threat} {' '.join(tags)}"
                        mitre_ids, providers = classify_mitre_techniques(combined)
                        if not (mitre_ids or providers):
                            continue

                        if self.db.upsert_indicator(
                            indicator_value=url_val,
                            indicator_type="url-endpoint",
                            source="URLhaus",
                            threat_type=threat,
                            tags=tags,
                            mitre_techniques=mitre_ids,
                            cloud_providers=providers or ["Multi-Cloud"],
                            confidence="high",
                        ):
                            uh_new += 1
                            new_count += 1
                        else:
                            uh_unchanged += 1
                    m_uh.finalize(new_records=uh_new, unchanged_records=uh_unchanged)
                    self.http.record_source_sync_completed("abusech-urlhaus")
                else:
                    err = res.error or f"HTTP {res.status_code}"
                    errors.append(f"URLhaus: {err}")
                    m_uh.finalize(explicit_status="FAILED", error=err)
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                err = str(exc)
                errors.append(f"URLhaus: {err}")
                m_uh.finalize(explicit_status="FAILED", error=err)

        # 2. Cloud/Container Discovery Port Probe Telemetry
        m_sans = SourceSyncMetrics(source_id="sans-isc", start_time=now_iso)
        if summary:
            summary.add_source_metrics(m_sans)
        sans_new = 0
        sans_unchanged = 0
        for port, (port_desc, mitre_id, provider) in CLOUD_DISCOVERY_PORTS.items():
            try:
                res = self.http.get_cached_or_fetch(
                    SANS_ISC_PORT_URL.format(port=port),
                    ttl_seconds=86400,
                    source_id="sans-isc",
                    metrics=m_sans,
                )
                if res.status_code in (200, 304) and not res.is_304:
                    text_body = res.text
                    records = 0
                    sources = 0
                    date_str = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
                    try:
                        pdata = json.loads(text_body)
                        data_block = (
                            pdata.get("data")
                            or pdata.get("port", {}).get("data")
                            or pdata
                        )
                        if isinstance(data_block, dict):
                            records = int(data_block.get("records") or 0)
                            sources = int(data_block.get("sources") or 0)
                            date_str = str(data_block.get("date") or date_str)
                    except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError):
                        m_rec = re.search(r"<records>(\d+)</records>", text_body)
                        m_src = re.search(r"<sources>(\d+)</sources>", text_body)
                        if m_rec:
                            records = int(m_rec.group(1))
                        if m_src:
                            sources = int(m_src.group(1))

                    if sources or records:
                        sig_val = f"tcp/{port} — {port_desc} [Scanners: {sources:,} IPs | Probes: {records:,}/day]"
                        canon_sig = f"tcp/{port}"
                        if self.db.upsert_indicator(
                            indicator_value=canon_sig,
                            original_value=sig_val,
                            indicator_type="port-telemetry",
                            source="SANS ISC DShield",
                            threat_type="cloud_port_enumeration",
                            tags=[
                                f"port:{port}",
                                f"sources:{sources}",
                                f"date:{date_str}",
                                f"port_desc:{port_desc}",
                            ],
                            mitre_techniques=[mitre_id],
                            cloud_providers=[provider],
                            confidence="high",
                        ):
                            sans_new += 1
                            new_count += 1
                        else:
                            sans_unchanged += 1
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                errors.append(f"Cloud Port Telemetry [{port}]: {exc}")

        m_sans.finalize(new_records=sans_new, unchanged_records=sans_unchanged)
        if m_sans.status in ("SUCCESS", "SUCCESS_NO_NEW_DATA", "CACHE_REUSE"):
            self.http.record_source_sync_completed("sans-isc")

        # 3. Abuse.ch Feodo Tracker Active C2 Blocklist
        m_feodo = SourceSyncMetrics(source_id="abusech-feodo", start_time=now_iso)
        if summary:
            summary.add_source_metrics(m_feodo)
        feodo_new = 0
        feodo_unchanged = 0
        try:
            res = self.http.get_cached_or_fetch(
                ABUSECH_FEODO_JSON_URL,
                ttl_seconds=3600,
                source_id="abusech-feodo",
                metrics=m_feodo,
            )
            if res.status_code == 304 or res.is_304:
                m_feodo.finalize(new_records=0, explicit_status="CACHE_REUSE")
                self.http.record_source_sync_completed("abusech-feodo")
            elif res.status_code == 200:
                try:
                    feodo_list = json.loads(res.text)
                except (json.JSONDecodeError, TypeError, ValueError) as j_err:
                    feodo_list = []
                    errors.append(f"abuse.ch FeodoTracker: Malformed JSON: {j_err}")
                if isinstance(feodo_list, list):
                    for entry in feodo_list[:15]:
                        ip_str = str(entry.get("ip_address", "")).strip()
                        port_num = entry.get("port", "")
                        malware = entry.get("malware", "c2_node")
                        as_name = entry.get("as_name", "")
                        status = entry.get("status", "online")
                        if not IPV4_REGEX.fullmatch(ip_str):
                            continue
                        if ip_str not in candidate_ips and len(candidate_ips) < 6:
                            candidate_ips.append(ip_str)

                        endpoint = f"{ip_str}:{port_num}" if port_num else ip_str
                        raw_feodo_val = f"{endpoint} ({as_name})" if as_name else endpoint
                        combined = f"{ip_str}:{port_num} {malware} {as_name}"
                        mitre_ids, providers = classify_mitre_techniques(combined)
                        tags = [malware, f"status:{status}"]
                        if port_num:
                            tags.append(f"port:{port_num}")
                        if as_name:
                            tags.append(f"asn:{as_name}")
                        if self.db.upsert_indicator(
                            indicator_value=endpoint,
                            original_value=raw_feodo_val,
                            indicator_type="c2-endpoint",
                            source="abuse.ch FeodoTracker",
                            threat_type=malware,
                            tags=tags,
                            mitre_techniques=mitre_ids,
                            cloud_providers=providers or ["Multi-Cloud"],
                            confidence="high",
                        ):
                            feodo_new += 1
                            new_count += 1
                        else:
                            feodo_unchanged += 1
                m_feodo.finalize(new_records=feodo_new, unchanged_records=feodo_unchanged)
                self.http.record_source_sync_completed("abusech-feodo")
            else:
                err = res.error or f"HTTP {res.status_code}"
                errors.append(f"abuse.ch FeodoTracker: {err}")
                m_feodo.finalize(explicit_status="FAILED", error=err)
        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            err = str(exc)
            errors.append(f"abuse.ch FeodoTracker: {err}")
            m_feodo.finalize(explicit_status="FAILED", error=err)

        # 4. GreyNoise Community API lookup on discovered host/scanner IPs
        m_gn = SourceSyncMetrics(source_id="greynoise-community", start_time=now_iso)
        if summary:
            summary.add_source_metrics(m_gn)
        gn_new = 0
        gn_unchanged = 0
        gn_key = os.environ.get("GREYNOISE_API_KEY", "").strip()
        gn_headers = {"Accept": "application/json"}
        if gn_key:
            gn_headers["key"] = gn_key

        for ip in candidate_ips[:4]:
            try:
                gn_url = GREYNOISE_COMMUNITY_URL.format(ip=ip)
                res = self.http.get_cached_or_fetch(
                    gn_url,
                    headers=gn_headers,
                    ttl_seconds=86400,
                    source_id="greynoise-community",
                    metrics=m_gn,
                )
                if res.status_code == 200 and not res.is_304:
                    try:
                        gn_data = json.loads(res.text)
                    except (json.JSONDecodeError, TypeError, ValueError):
                        gn_data = {}
                    noise = gn_data.get("noise", False)
                    riot = gn_data.get("riot", False)
                    classification = gn_data.get("classification", "unknown")
                    name = gn_data.get("name", "Opportunistic Cloud Scanner")
                    if noise or riot or classification != "unknown":
                        tags = [
                            f"class:{classification}",
                            f"noise:{noise}",
                            name,
                        ]
                        gn_mitre, _ = classify_mitre_techniques(
                            f"{ip} {name} {classification}"
                        )
                        raw_scanner_val = f"{ip} ({name})"
                        if self.db.upsert_indicator(
                            indicator_value=ip,
                            original_value=raw_scanner_val,
                            indicator_type="ipv4-scanner",
                            source="GreyNoise Community",
                            threat_type=f"scanner:{classification}",
                            tags=tags,
                            mitre_techniques=gn_mitre,
                            cloud_providers=["Multi-Cloud"],
                            confidence="high" if classification == "malicious" else "medium",
                        ):
                            gn_new += 1
                            new_count += 1
                        else:
                            gn_unchanged += 1
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                errors.append(f"GreyNoise [{ip}]: {exc}")

        m_gn.finalize(new_records=gn_new, unchanged_records=gn_unchanged)
        if m_gn.status in ("SUCCESS", "SUCCESS_NO_NEW_DATA", "CACHE_REUSE"):
            self.http.record_source_sync_completed("greynoise-community")

        return new_count, errors

    @staticmethod
    def _normalize_date(raw_date: str) -> Optional[str]:
        if not raw_date or not raw_date.strip():
            return None
        try:
            from email.utils import parsedate_to_datetime

            parsed_dt = parsedate_to_datetime(raw_date)
            return parsed_dt.strftime("%Y-%m-%d")
        except (ValueError, TypeError, OverflowError):
            cleaned = raw_date.strip()[:10]
            if re.fullmatch(r"\d{4}-\d{2}-\d{2}", cleaned):
                return cleaned
            return None


# ---------------------------------------------------------------------------
# Baseline Seed Telemetry (Used with --seed for offline/demo validation)
# ---------------------------------------------------------------------------


def seed_baseline_cloud_telemetry(db: ThreatIntelDB) -> Tuple[int, int, int]:
    """
    Populate realistic, high-signal cloud enumeration & vulnerability findings
    so the analyst can test or demo the dashboard immediately (even offline).
    """
    sample_articles = [
        {
            "url": "https://www.wiz.io/blog/cloud-enumeration-iam-reconnaissance-techniques",
            "source": "Wiz Cloud Threat Research",
            "title": "Unauthenticated AWS & Azure IAM Enumeration Techniques in the Wild",
            "published_at": "2026-10-28",
            "summary": "Analysis of stealthy IAM role discovery (T1087.004) and S3 bucket enumeration (T1619) abusing sts:AssumeRole and cross-account trust policies without triggering CloudTrail anomalies.",
            "mitre_techniques": ["T1580", "T1087.004", "T1619"],
            "cloud_providers": ["AWS", "Azure"],
            "extracted_cves": [],
        },
        {
            "url": "https://securitylabs.datadoghq.com/articles/imds-ssrf-credential-harvesting-trends/",
            "source": "Datadog Security Labs",
            "title": "From SSRF to Full Account Takeover: IMDSv1 Abuse & Cloud Service Discovery",
            "published_at": "2026-11-01",
            "summary": "Attackers continue probing 169.254.169.254/latest/meta-data/iam/security-credentials/ across exposed Kubernetes ingress controllers and web proxies, immediately running DescribeInstances and ListBuckets.",
            "mitre_techniques": ["T1552.005", "T1580", "T1619"],
            "cloud_providers": ["AWS", "Kubernetes"],
            "extracted_cves": ["CVE-2024-3400"],
        },
        {
            "url": "https://unit42.paloaltonetworks.com/kubernetes-dashboard-and-kubelet-api-enumeration/",
            "source": "Palo Alto Unit 42",
            "title": "Mass Scanning of Exposed Kubelet (10250) and Kubernetes Service Dashboards",
            "published_at": "2026-11-04",
            "summary": "Botnets and cloud threat actors targeting unauthenticated Kubernetes API servers (/api/v1/namespaces), Kubernetes Dashboards, and Rancher/Portainer management consoles.",
            "mitre_techniques": ["T1580", "T1538", "T1526"],
            "cloud_providers": ["Kubernetes", "GCP", "AWS"],
            "extracted_cves": ["CVE-2023-3676"],
        },
    ]

    sample_cves = [
        {
            "cve_id": "CVE-2024-21626",
            "vendor": "Linux Foundation / Docker",
            "product": "runc (Container Runtime)",
            "vulnerability_name": "runc Process.cwd File Descriptor Leak Container Escape",
            "date_added": "2026-10-15",
            "short_description": "runc contains a file descriptor leak vulnerability allowing breakout from container to Kubernetes/cloud host filesystem.",
            "required_action": "Upgrade runc to 1.1.12 or later across EKS, AKS, and GKE nodes.",
            "known_ransomware": "Unknown",
            "mitre_techniques": ["T1580", "T1526"],
            "cloud_providers": ["Kubernetes", "AWS", "Azure", "GCP"],
        },
        {
            "cve_id": "CVE-2023-28432",
            "vendor": "MinIO",
            "product": "MinIO Object Storage",
            "vulnerability_name": "MinIO Cluster Information Disclosure Vulnerability",
            "date_added": "2026-10-20",
            "short_description": "MinIO object storage deployments return all environment variables including MINIO_SECRET_KEY and cloud storage credentials via /minio/bootstrap/v1/verify.",
            "required_action": "Apply vendor security updates and restrict object storage management endpoints.",
            "known_ransomware": "Known",
            "mitre_techniques": ["T1619", "T1580"],
            "cloud_providers": ["AWS", "Kubernetes"],
        },
    ]

    sample_indicators = [
        {
            "indicator_value": "http://198.51.100.42:10250/pods",
            "indicator_type": "url-probe",
            "source": "GreyNoise Community",
            "threat_type": "k8s_kubelet_enumeration",
            "tags": ["kubelet-scan", "port-10250", "container-discovery"],
            "mitre_techniques": ["T1580"],
            "cloud_providers": ["Kubernetes"],
            "confidence": "high",
        },
        {
            "indicator_value": "https://public-staging-backups-prod.s3.amazonaws.com/?list-type=2",
            "indicator_type": "url-probe",
            "source": "URLhaus",
            "threat_type": "s3_bucket_listing_probe",
            "tags": ["s3-enumeration", "listbucket", "exposed-storage"],
            "mitre_techniques": ["T1619"],
            "cloud_providers": ["AWS"],
            "confidence": "high",
        },
        {
            "indicator_value": "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            "indicator_type": "ssrf-signature",
            "source": "GreyNoise Community",
            "threat_type": "imds_credential_probe",
            "tags": ["imdsv1", "ssrf", "aws-metadata", "iam-harvest"],
            "mitre_techniques": ["T1552.005", "T1580"],
            "cloud_providers": ["AWS"],
            "confidence": "high",
        },
        {
            "indicator_value": "http://203.0.113.88:8443/api/v1/namespaces/kubernetes-dashboard/services/",
            "indicator_type": "url-probe",
            "source": "GreyNoise Community",
            "threat_type": "cloud_dashboard_enumeration",
            "tags": ["k8s-dashboard", "exposed-ui", "cluster-recon"],
            "mitre_techniques": ["T1538", "T1580"],
            "cloud_providers": ["Kubernetes"],
            "confidence": "medium",
        },
    ]

    new_a = sum(1 for a in sample_articles if db.upsert_article(**a))
    new_c = sum(1 for c in sample_cves if db.upsert_cve(**c))
    new_i = sum(1 for i in sample_indicators if db.upsert_indicator(**i))
    return new_a, new_c, new_i


# ---------------------------------------------------------------------------
# Rich Terminal Dashboard UI
# ---------------------------------------------------------------------------


def _safe_json_obj(raw: Any, default: Any) -> Any:
    """Parse JSON column safely without failing dashboard rendering."""
    if not raw:
        return default
    try:
        val = json.loads(raw)
        return val if isinstance(val, type(default)) else default
    except (json.JSONDecodeError, TypeError, ValueError):
        return default


_DASHBOARD_DOMAIN_ORDER: Tuple[str, ...] = (
    "cve",
    "cloud",
    "email",
    "phishing",
    "network",
    "ai",
    "supply-chain",
)


def _diversify_by_domain_and_source(
    rows: List[Dict[str, Any]],
    limit: int,
    *,
    domains_key: str = "domains",
    source_key: str = "primary_source",
) -> List[Dict[str, Any]]:
    """
    Select up to `limit` items while guaranteeing representation across every
    populated intelligence domain first, then filling remaining slots with
    recency + per-source diversity.
    """
    if len(rows) <= limit:
        return rows

    selected: List[Dict[str, Any]] = []
    used_indices: Set[int] = set()
    source_counts: Dict[str, int] = {}

    # Pass 1: pick newest representative for each populated domain (prefer primary domain match)
    for dom in _DASHBOARD_DOMAIN_ORDER:
        if len(selected) >= limit:
            break
        best_idx: Optional[int] = None
        fallback_idx: Optional[int] = None
        for idx, row in enumerate(rows):
            if idx in used_indices:
                continue
            doms = row.get(domains_key) or []
            if dom not in doms:
                continue
            if doms and doms[0] == dom:
                best_idx = idx
                break
            if fallback_idx is None:
                fallback_idx = idx
        chosen = best_idx if best_idx is not None else fallback_idx
        if chosen is not None:
            used_indices.add(chosen)
            picked = rows[chosen]
            selected.append(picked)
            src = str(picked.get(source_key) or "unknown").strip().lower()
            source_counts[src] = source_counts.get(src, 0) + 1

    if len(selected) >= limit:
        return selected[:limit]

    # Pass 2: fill remaining slots by recency while capping per-source dominance
    per_src_cap = max(2, (limit + 2) // 3)
    overflow: List[Dict[str, Any]] = []
    for idx, row in enumerate(rows):
        if idx in used_indices:
            continue
        src = str(row.get(source_key) or "unknown").strip().lower()
        if source_counts.get(src, 0) < per_src_cap:
            selected.append(row)
            source_counts[src] = source_counts.get(src, 0) + 1
            if len(selected) >= limit:
                return selected
        else:
            overflow.append(row)

    for row in overflow:
        if len(selected) >= limit:
            break
        selected.append(row)
    return selected


def _query_graph_reports_for_dashboard(
    conn: sqlite3.Connection,
    limit: int,
    classify_fn: Any,
) -> List[Dict[str, Any]]:
    """Fetch recent multi-domain report entities balanced across domains and sources."""
    fetch_cap = max(limit * 40, 300)
    rows = conn.execute(
        """
        SELECT
            e.id,
            e.canonical_name,
            e.sub_type,
            e.attributes_json,
            COALESCE(NULLIF(e.last_reported_at, ''), NULLIF(e.first_reported_at, ''), e.last_seen_at) AS rep_ts,
            MIN(eo.source_id) AS primary_source,
            GROUP_CONCAT(DISTINCT eo.source_id) AS all_sources,
            MAX(eo.tags_json) AS tags_json
        FROM entities e
        LEFT JOIN entity_observations eo ON eo.entity_id = e.id
        WHERE e.entity_type = 'report'
          AND COALESCE(e.is_revoked, 0) = 0
        GROUP BY e.id
        ORDER BY rep_ts DESC, e.last_seen_at DESC
        LIMIT ?
        """,
        (fetch_cap,),
    ).fetchall()
    candidates: List[Dict[str, Any]] = []
    for r in rows:
        attrs = _safe_json_obj(r["attributes_json"], {})
        tags = _safe_json_obj(r["tags_json"], [])
        src = str(r["primary_source"] or "local-graph")
        domains = attrs.get("intel_domains")
        if not isinstance(domains, list) or not domains:
            domains = classify_fn(
                text=str(r["canonical_name"] or ""),
                source_id=src,
                entity_type="report",
                sub_type=str(r["sub_type"] or ""),
                tags=tags,
                attributes=attrs,
            )
        candidates.append(
            {
                "date": str(r["rep_ts"] or "N/A")[:10],
                "primary_source": src,
                "title": str(r["canonical_name"] or ""),
                "url": str(attrs.get("url") or "").strip(),
                "cve_id": str(attrs.get("cve_id") or "").strip(),
                "domains": [str(d) for d in domains[:3]],
            }
        )
    return _diversify_by_domain_and_source(candidates, limit, domains_key="domains")


def _query_graph_cves_for_dashboard(
    conn: sqlite3.Connection,
    limit: int,
) -> Tuple[Dict[str, int], List[Dict[str, Any]]]:
    """Fetch priority KEV/EUVD/PoC/high-CVSS vulnerabilities and KPI counts."""
    rows = conn.execute(
        """
        SELECT
            e.id,
            e.canonical_name,
            e.description,
            e.attributes_json,
            COALESCE(NULLIF(e.last_reported_at, ''), NULLIF(e.last_observed_at, ''), e.last_seen_at) AS cve_ts,
            GROUP_CONCAT(DISTINCT eo.source_id) AS all_sources
        FROM entities e
        LEFT JOIN entity_observations eo ON eo.entity_id = e.id
        WHERE e.entity_type = 'vulnerability'
          AND COALESCE(e.is_revoked, 0) = 0
        GROUP BY e.id
        """
    ).fetchall()
    kev_count = 0
    euvd_count = 0
    poc_count = 0
    scored: List[Tuple[Tuple[int, int, int, float, str], Dict[str, Any]]] = []
    for r in rows:
        attrs = _safe_json_obj(r["attributes_json"], {})
        in_kev = 1 if attrs.get("in_cisa_kev") else 0
        in_euvd = 1 if attrs.get("enisa_exploited") else 0
        has_poc = 1 if (attrs.get("poc_available") or attrs.get("nuclei_template_present")) else 0
        kev_count += in_kev
        euvd_count += in_euvd
        poc_count += has_poc
        try:
            cvss = float(attrs.get("cvss_v3_score")) if attrs.get("cvss_v3_score") is not None else 0.0
        except (TypeError, ValueError):
            cvss = 0.0
        try:
            epss = float(attrs.get("epss_score")) if attrs.get("epss_score") is not None else None
        except (TypeError, ValueError):
            epss = None

        signals: List[str] = []
        if in_kev:
            signals.append("[bold red]KEV[/bold red]")
        if in_euvd:
            signals.append("[bold yellow]ENISA[/bold yellow]")
        if has_poc:
            signals.append("[bold magenta]PoC[/bold magenta]")
        if "ai" in (attrs.get("intel_domains") or []):
            signals.append("[bold cyan]AI[/bold cyan]")
        if not signals:
            signals.append("[dim]Advisory[/dim]")

        cve_ts = str(r["cve_ts"] or "")
        srcs = [s for s in str(r["all_sources"] or "").split(",") if s]
        rec = {
            "cve_id": str(r["canonical_name"] or ""),
            "signals": " ".join(signals),
            "cvss": f"{cvss:.1f}" if cvss > 0 else "—",
            "epss": f"{epss * 100:.1f}%" if epss is not None and epss <= 1.0 else (f"{epss:.1f}%" if epss is not None else "—"),
            "sources": ", ".join(srcs[:3]) or "local-graph",
            "summary": str(attrs.get("vulnerability_name") or r["description"] or "")[:135],
        }
        scored.append(((in_kev, in_euvd, has_poc, cvss, cve_ts), rec))

    scored.sort(key=lambda item: item[0], reverse=True)
    return (
        {"kev": kev_count, "euvd": euvd_count, "poc": poc_count, "total": len(rows)},
        [item[1] for item in scored[:limit]],
    )


def _query_graph_indicators_for_dashboard(
    conn: sqlite3.Connection,
    limit: int,
    classify_fn: Any,
) -> List[Dict[str, Any]]:
    """Fetch active non-expired high-signal indicators balanced across domains and sources."""
    fetch_cap = max(limit * 15, 120)
    rows = conn.execute(
        """
        SELECT
            ranked.id,
            ranked.canonical_name,
            ranked.sub_type,
            ranked.description,
            ranked.attributes_json,
            ranked.effective_seen_at,
            ranked.source_id AS primary_source,
            ranked.tags_json,
            ranked.is_priority
        FROM (
            SELECT
                e.id,
                e.canonical_name,
                e.sub_type,
                e.description,
                e.attributes_json,
                COALESCE(NULLIF(e.last_observed_at, ''), e.last_seen_at) AS effective_seen_at,
                COALESCE(eo.source_id, 'local-graph') AS source_id,
                eo.tags_json,
                CASE WHEN eo.source_id IN (
                    'abusech-threatfox', 'abusech-bazaar', 'abusech-urlhaus',
                    'abusech-feodo', 'abusech-sslbl', 'openphish', 'misp-osint-feed',
                    'openssf-malicious-packages', 'ghsa-malware',
                    'spamhaus-drop', 'emerging-threats'
                ) THEN 1 ELSE 0 END AS is_priority,
                ROW_NUMBER() OVER (
                    PARTITION BY COALESCE(eo.source_id, 'local-graph')
                    ORDER BY COALESCE(NULLIF(e.last_observed_at, ''), e.last_seen_at) DESC
                ) AS rn
            FROM entities e
            LEFT JOIN entity_observations eo ON eo.entity_id = e.id
            WHERE e.entity_type = 'indicator'
              AND COALESCE(e.is_revoked, 0) = 0
              AND COALESCE(e.warninglist_match, '') = ''
              AND COALESCE(json_extract(e.attributes_json, '$.lifecycle_state'), 'active') != 'expired'
        ) ranked
        WHERE ranked.rn <= 3
        ORDER BY ranked.is_priority DESC, ranked.effective_seen_at DESC
        LIMIT ?
        """,
        (fetch_cap,),
    ).fetchall()

    candidates: List[Dict[str, Any]] = []
    seen_eids: Set[str] = set()
    for r in rows:
        eid = str(r["id"])
        if eid in seen_eids:
            continue
        attrs = _safe_json_obj(r["attributes_json"], {})
        if str(attrs.get("lifecycle_state") or "").strip().lower() == "expired":
            continue
        seen_eids.add(eid)
        tags = _safe_json_obj(r["tags_json"], [])
        src = str(r["primary_source"] or "local-graph")
        domains = attrs.get("intel_domains")
        if not isinstance(domains, list) or not domains:
            domains = classify_fn(
                text=f"{r['canonical_name']} {r['description'] or ''}",
                source_id=src,
                entity_type="indicator",
                sub_type=str(r["sub_type"] or ""),
                tags=tags,
                attributes=attrs,
            )
        dom_list = [str(d) for d in domains[:3]] or ["network"]
        candidates.append(
            {
                "id": eid,
                "seen": str(r["effective_seen_at"] or "")[:10] or "N/A",
                "primary_source": src,
                "sub_type": str(r["sub_type"] or "indicator"),
                "value": str(r["canonical_name"] or ""),
                "domains": dom_list,
                "domain": ", ".join(dom_list[:2]),
                "malware_hint": str(attrs.get("malware_family") or attrs.get("threat_type") or attrs.get("urlhaus_threat") or attrs.get("agentic_tool") or "").strip(),
                "tags": [str(t) for t in tags[:4]],
            }
        )

    selected = _diversify_by_domain_and_source(candidates, limit, domains_key="domains")
    if selected:
        sel_ids = [s["id"] for s in selected]
        placeholders = ",".join("?" for _ in sel_ids)
        rel_rows = conn.execute(
            f"""
            SELECT r.source_id AS ind_id, t.canonical_name AS target_name, t.entity_type AS target_type
            FROM relationships r
            JOIN entities t ON t.id = r.target_id
            WHERE r.relationship_type = 'INDICATES'
              AND r.source_id IN ({placeholders})
            """,
            sel_ids,
        ).fetchall()
        ind_targets: Dict[str, List[str]] = {}
        for rr in rel_rows:
            ind_targets.setdefault(str(rr["ind_id"]), []).append(f"{rr['target_name']} ({rr['target_type']})")
        for item in selected:
            item["linked_threats"] = ind_targets.get(item["id"], [])
    return selected


def render_dashboard(db: ThreatIntelDB, console: Console, limit: int = 8) -> None:
    """Render the Rich multi-domain terminal intelligence dashboard directly from CTIGraphDB."""
    from cti.database import CTIGraphDB
    from cti.domains import (
        classify_intel_domains,
        render_all_domains_matrix_rich,
        summarize_all_domains,
    )

    totals = db.get_totals()
    graph_db = CTIGraphDB(db.conn)
    g_sum = graph_db.get_graph_summary()
    matrix = summarize_all_domains(graph_db, days=30)

    last_sync = totals["last_sync"]
    sync_str = (
        f"Last Sync: [bold cyan]{last_sync['run_timestamp']}[/bold cyan]"
        if last_sync
        else "Last Sync: [yellow]Local Seed / Cached DB[/yellow]"
    )

    # 1. Header Banner
    header_text = Text.from_markup(
        "[bold white on blue] HORUS-INTEL [/bold white on blue] "
        "[bold cyan]On-Demand Multi-Domain Cyber Threat Intelligence Dashboard (7 Domains)[/bold cyan]\n"
        f"[dim]SQLite Store:[/dim] {db.db_path}  •  {sync_str}  •  "
        f"[dim]Graph:[/dim] {g_sum['total_entities']} Entities / {g_sum['total_relationships']} Links"
    )
    console.print(Panel(header_text, box=box.DOUBLE_EDGE, border_style="bright_blue"))

    ent_counts = g_sum.get("entities_by_type") or {}
    ep_counts = g_sum.get("relationships_by_epistemic_status") or {}
    cve_stats, top_cves = _query_graph_cves_for_dashboard(db.conn, limit=limit)
    recent_reports = _query_graph_reports_for_dashboard(db.conn, limit=limit, classify_fn=classify_intel_domains)
    recent_indicators = _query_graph_indicators_for_dashboard(db.conn, limit=limit, classify_fn=classify_intel_domains)

    # 2. Multi-Domain KPI Summary Cards
    kpi_cards = [
        Panel(
            Align.center(
                f"[bold bright_cyan]{g_sum['total_entities']}[/bold bright_cyan]\n"
                f"[dim]{ent_counts.get('report', 0)} Reports • {ent_counts.get('indicator', 0)} IOCs[/dim]"
            ),
            title="[bold]CTI Graph Entities[/bold]",
            border_style="cyan",
        ),
        Panel(
            Align.center(
                f"[bold bright_red]{cve_stats['total']}[/bold bright_red]\n"
                f"[dim]{cve_stats['kev']} KEV • {cve_stats['euvd']} EUVD • {cve_stats['poc']} PoC[/dim]"
            ),
            title="[bold]Tracked CVEs[/bold]",
            border_style="red",
        ),
        Panel(
            Align.center(
                f"[bold bright_yellow]{ent_counts.get('threat-actor', 0)} / {ent_counts.get('malware', 0)}[/bold bright_yellow]\n"
                f"[dim]Actors / Malware • {ent_counts.get('campaign', 0)} Campaigns[/dim]"
            ),
            title="[bold]Adversaries & Malware[/bold]",
            border_style="yellow",
        ),
        Panel(
            Align.center(
                f"[bold bright_green]{g_sum['total_relationships']}[/bold bright_green]\n"
                f"[dim]{ep_counts.get('CONFIRMED', 0)} Confirmed • {ep_counts.get('ASSESSED', 0)} Assessed[/dim]"
            ),
            title="[bold]Correlated Links[/bold]",
            border_style="green",
        ),
    ]
    console.print(Columns(kpi_cards, equal=True, expand=True))

    # 3. 7-Domain Intelligence Matrix (CVE, Cloud, Email, Phishing, Network, AI, Supply Chain)
    render_all_domains_matrix_rich(matrix, console)

    # 4. Top MITRE ATT&CK Techniques Across All Domains
    mitre_rows = db.conn.execute(
        """
        SELECT
            e.canonical_name,
            e.sub_type,
            e.attributes_json,
            COUNT(r.id) AS hit_count
        FROM entities e
        LEFT JOIN relationships r
          ON r.target_id = e.id AND r.relationship_type = 'USES_TECHNIQUE'
        WHERE e.entity_type = 'attack-pattern'
          AND COALESCE(e.is_revoked, 0) = 0
        GROUP BY e.id
        ORDER BY hit_count DESC, e.canonical_name ASC
        LIMIT ?
        """,
        (max(1, int(limit)),),
    ).fetchall()

    mitre_table = Table(
        title="Top Observed MITRE ATT&CK Techniques (All Domains)",
        box=box.ROUNDED,
        header_style="bold bright_magenta",
        expand=True,
    )
    mitre_table.add_column("MITRE ID", style="bold cyan", no_wrap=True, min_width=10)
    mitre_table.add_column("Technique Name", style="bold white", ratio=3, min_width=22)
    mitre_table.add_column("Tactic", style="magenta", ratio=1, min_width=10)
    mitre_table.add_column("Platforms / Scope", style="green", ratio=2, min_width=14)
    mitre_table.add_column("Links", justify="right", style="bold yellow", no_wrap=True, min_width=5)
    mitre_table.add_column("Distribution", no_wrap=True, min_width=12)

    if mitre_rows:
        max_hits = max((int(r["hit_count"] or 0) for r in mitre_rows), default=1) or 1
        for mr in mitre_rows:
            cname = str(mr["canonical_name"] or "")
            mattrs = _safe_json_obj(mr["attributes_json"], {})
            mid = str(mattrs.get("mitre_id") or "").strip()
            tname = cname
            if " - " in cname:
                p_id, p_name = cname.split(" - ", 1)
                mid = mid or p_id.strip()
                tname = p_name.strip()
            tactics = mattrs.get("tactics") or []
            tactic_str = ", ".join(str(t) for t in tactics[:2]) if tactics else str(mr["sub_type"] or "—")
            platforms = mattrs.get("platforms") or []
            plat_str = ", ".join(str(p) for p in platforms[:3]) if platforms else "Multi-Domain"
            cnt = int(mr["hit_count"] or 0)
            bar_len = int((cnt / max_hits) * 10) if cnt > 0 else 0
            bar = "█" * bar_len + "░" * (10 - bar_len)
            mitre_table.add_row(mid or "—", tname, tactic_str, plat_str, str(cnt), f"[bright_magenta]{bar}[/bright_magenta]")
    else:
        mitre_table.add_row("—", "No ATT&CK techniques in graph yet. Run `kb-sync`.", "—", "—", "0", "░░░░░░░░░░")
    console.print(mitre_table)

    # 5. Recent Multi-Domain Research Advisories & Intelligence Reports
    art_table = Table(
        title="Recent Multi-Domain Research Advisories & Threat Reports",
        box=box.SIMPLE_HEAD,
        header_style="bold bright_cyan",
        expand=True,
        show_lines=True,
    )
    art_table.add_column("Date", style="dim", no_wrap=True, min_width=10)
    art_table.add_column("Domains", style="green", no_wrap=True, min_width=14)
    art_table.add_column("Source", style="cyan", ratio=1, min_width=14)
    art_table.add_column("Advisory / Research Title", style="bold white", ratio=4, min_width=30)

    if recent_reports:
        for rep in recent_reports:
            cve_badge = f" [bold red]({rep['cve_id']})[/bold red]" if rep["cve_id"] else ""
            title_cell = f"{rep['title']}{cve_badge}"
            if rep["url"]:
                title_cell += f"\n[dim]{rep['url']}[/dim]"
            art_table.add_row(
                rep["date"],
                ", ".join(rep["domains"]) or "network",
                rep["primary_source"],
                title_cell,
            )
    else:
        art_table.add_row("—", "—", "—", "No reports ingested yet. Run `sync --domain all` or `--seed`.")
    console.print(art_table)

    # 6. Priority Exploited & Weaponized Vulnerabilities (CISA KEV, ENISA EUVD, PoCs, AI CVEs)
    cve_table = Table(
        title="Priority Vulnerabilities (CISA KEV, ENISA EUVD, PoCs & Critical CVEs)",
        box=box.SIMPLE_HEAD,
        header_style="bold bright_red",
        expand=True,
        show_lines=True,
    )
    cve_table.add_column("CVE ID", style="bold red", no_wrap=True, min_width=15)
    cve_table.add_column("Signals", no_wrap=True, min_width=14)
    cve_table.add_column("CVSS / EPSS", style="yellow", no_wrap=True, min_width=12)
    cve_table.add_column("Sources", style="cyan", ratio=1, min_width=16)
    cve_table.add_column("Vulnerability Summary", style="white", ratio=3, min_width=28)

    if top_cves:
        for cv in top_cves:
            cve_table.add_row(
                cv["cve_id"],
                cv["signals"],
                f"{cv['cvss']} / {cv['epss']}",
                cv["sources"],
                cv["summary"],
            )
    else:
        cve_table.add_row("—", "—", "—", "—", "No CVEs stored yet. Run `sync --domain cve`.")
    console.print(cve_table)

    # 7. Active High-Signal Indicators Across Domains
    ioc_table = Table(
        title="Recent High-Signal Indicators Across Domains (ThreatFox, MalwareBazaar, URLhaus, Phishing, Agentic AI)",
        box=box.SIMPLE_HEAD,
        header_style="bold bright_yellow",
        expand=True,
    )
    ioc_table.add_column("Seen", style="dim", no_wrap=True, min_width=10)
    ioc_table.add_column("Domain", style="green", no_wrap=True, min_width=12)
    ioc_table.add_column("Source", style="yellow", ratio=1, min_width=16)
    ioc_table.add_column("Indicator", style="bold white", ratio=3, min_width=26)
    ioc_table.add_column("Classification / Linked Threat", style="cyan", ratio=2, min_width=18)

    if recent_indicators:
        for ind in recent_indicators:
            linked = ind.get("linked_threats") or []
            cls_txt = ", ".join(linked[:2]) if linked else (ind["malware_hint"] or ", ".join(ind["tags"][:3]) or ind["sub_type"])
            ioc_table.add_row(
                ind["seen"],
                ind["domain"],
                f"{ind['primary_source']} ({ind['sub_type']})",
                ind["value"][:85],
                cls_txt,
            )
    else:
        ioc_table.add_row("—", "—", "—", "No active indicators stored yet.", "—")
    console.print(ioc_table)

    # 8. CTI Property Graph & Epistemic Correlation Summary + Agentic AI Panel
    try:
        if g_sum["total_entities"] > 0:
            ent_parts = [
                f"[bold]{k}[/bold]: [cyan]{v}[/cyan]"
                for k, v in sorted(g_sum["entities_by_type"].items())
            ]
            ep_parts = [
                f"[bold]{k}[/bold]: [magenta]{v}[/magenta]"
                for k, v in sorted(g_sum["relationships_by_epistemic_status"].items())
            ]
            graph_panel_text = (
                f"[bold white]Canonical Graph Entities ({g_sum['total_entities']}):[/bold white]  "
                + "  •  ".join(ent_parts)
                + "\n"
                f"[bold white]Evidence-Backed Relationships ({g_sum['total_relationships']}) by Epistemic Tier:[/bold white]  "
                + ("  •  ".join(ep_parts) if ep_parts else "None")
                + f"   ([dim]{g_sum['total_evidence_records']} Provenance Ledger Records[/dim])"
            )
            console.print(
                Panel(
                    graph_panel_text,
                    title="[bold bright_green]CTI Correlation Graph & Epistemic Provenance Summary (STIX 2.1 Compatible)[/bold bright_green]",
                    border_style="bright_green",
                )
            )
        from cti.collectors import summarize_agentic_tool_monitoring

        agentic = summarize_agentic_tool_monitoring(graph_db)
        overlaps = agentic.get("cloud_and_network_overlaps") or []
        if overlaps:
            active_tools = [t for t in (agentic.get("tracked_tools") or []) if int(t.get("active_ip_count") or 0) > 0]
            parts = [
                f"[bold red]{t['canonical_name']}[/bold red]: [yellow]{t['active_ip_count']}[/yellow] active IPs "
                f"[dim](updated {t.get('last_feed_updated') or 'live'})[/dim]"
                for t in active_tools
            ]
            ov_txt = f"\n[bold red]⚠ {len(overlaps)} overlap(s) with CloudTrail/Entra/other telemetry![/bold red] Run `ai-agents` for details."
            console.print(
                Panel(
                    "  •  ".join(parts) + ov_txt,
                    title="[bold bright_red]Real-Time AI Agentic Offensive Tool Feeds (ThreatBook ARTEX & CSAI)[/bold bright_red]",
                    border_style="bright_red",
                )
            )
    except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError):
        pass


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def _entity_matches_domains(ent: Dict[str, Any], dom_set: Set[str]) -> bool:
    """Return True if an entity row belongs to any canonical domain in `dom_set`."""
    if not dom_set:
        return True
    try:
        attrs = json.loads(ent.get("attributes_json") or "{}")
    except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError):
        attrs = {}
    stored: List[str] = []
    for item in (attrs.get("intel_domains") or []):
        d = str(item or "").strip().lower()
        if d and d not in stored:
            stored.append(d)
    for item in (ent.get("primary_domain"), attrs.get("primary_domain")):
        d = str(item or "").strip().lower()
        if d and d not in stored:
            stored.append(d)
    if stored:
        return bool(set(stored) & dom_set)

    from cti.domains import classify_intel_domains

    inferred = classify_intel_domains(
        text=f"{ent.get('canonical_name') or ''} {ent.get('description') or ''} {attrs.get('url') or ''}",
        source_id=str(ent.get("source_id") or ""),
        entity_type=str(ent.get("entity_type") or ""),
        sub_type=str(ent.get("entity_subtype") or ent.get("sub_type") or ""),
        attributes=attrs,
    )
    return bool(set(inferred) & dom_set)


_VISIBLE_CLI_ACTIONS: Tuple[str, ...] = (
    "run",
    "sync",
    "dashboard",
    "search",
    "stats",
    "investigate",
    "correlate",
    "kb-sync",
    "export",
    "ingest",
    "cloud-scan",
    "ui",
    "ai-agents",
    "feeds-sync",
    "taxii-poll",
    "misp-sync",
    "pkg-scan",
    "sbom-scan",
    "daily-news",
    "cve-watch",
    "cve-brief",
    "analyze",
    "triage",
    "case",
    "profile",
    "token",
    "alert",
    "db",
    "daemon",
)
_LEGACY_CLI_ALIASES: Tuple[str, ...] = ("db-hygiene", "db-prune", "db-backup")
_ALL_CLI_ACTIONS: frozenset[str] = frozenset(_VISIBLE_CLI_ACTIONS + _LEGACY_CLI_ALIASES)


def _normalize_cli_argv(raw_argv: Sequence[str]) -> List[str]:
    """
    Normalize CLI argv for argparse subparsers:
      - Bare invocations (or flags without a subcommand and without -h/--help) default to `run`.
      - Global flags (`--db`, `--offline`, `--seed`) placed before `<command>` are relocated right
        after `<command>` so Python's subparser never overwrites them with root/subparser defaults.
    """
    tokens = list(raw_argv)
    idx = 0
    found_action_idx: Optional[int] = None
    has_help = False
    pre_globals: List[str] = []
    pre_other: List[str] = []
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in ("-h", "--help"):
            has_help = True
            pre_other.append(tok)
        elif tok == "--db" and idx + 1 < len(tokens):
            pre_globals.extend([tok, tokens[idx + 1]])
            idx += 2
            continue
        elif tok.startswith("--db="):
            pre_globals.append(tok)
        elif tok in ("--offline", "--seed"):
            pre_globals.append(tok)
        elif not tok.startswith("-") and tok in _ALL_CLI_ACTIONS:
            found_action_idx = idx
            break
        else:
            pre_other.append(tok)
        idx += 1

    if found_action_idx is None:
        if has_help:
            return tokens
        return ["run", *tokens]

    if has_help:
        return tokens

    action_tok = tokens[found_action_idx]
    rest = tokens[found_action_idx + 1 :]
    return [action_tok, *pre_globals, *pre_other, *rest]


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    # Shared global flags accepted either before OR after the subcommand without clobbering.
    global_opts = argparse.ArgumentParser(add_help=False)
    global_opts.add_argument(
        "--db",
        type=Path,
        default=argparse.SUPPRESS,
        help=f"Path to SQLite database (default: {DEFAULT_DB_PATH})",
    )
    global_opts.add_argument(
        "--offline",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Disable automatic online feed refreshes during interactive CLI actions",
    )
    global_opts.add_argument(
        "--seed",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Seed baseline cloud enumeration & doctrinal CTI intelligence",
    )

    target_opt = argparse.ArgumentParser(add_help=False)
    target_opt.add_argument(
        "target",
        nargs="?",
        default="",
        help="Target entity name, alias, IOC, CVE, domain, or subcommand",
    )
    target_opt.add_argument(
        "extra_args",
        nargs="*",
        help="Additional positional arguments (e.g. 'case pin <case_id> <entity>')",
    )
    target_opt.add_argument(
        "--query",
        "-q",
        type=str,
        default="",
        help="Search or investigation target (alternative to positional target)",
    )

    output_opts = argparse.ArgumentParser(add_help=False)
    output_opts.add_argument(
        "--output",
        "-o",
        type=Path,
        default=None,
        help="Optional output file path (.json or .stix.json)",
    )
    output_opts.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output where supported",
    )

    domain_opt = argparse.ArgumentParser(add_help=False)
    domain_opt.add_argument(
        "--domain",
        type=str,
        default="",
        help=(
            "Intelligence domain filter: all, cve, cloud, email, phishing, network, ai, "
            "supply-chain (comma-separated supported)"
        ),
    )

    feed_opts = argparse.ArgumentParser(add_help=False)
    feed_opts.add_argument(
        "--extended-feeds",
        action="store_true",
        help="Include extended anonymizer/phishing/C2/ransomware/supply-chain feeds",
    )
    feed_opts.add_argument(
        "--refresh-feeds",
        action="store_true",
        help="Force-refresh real-time feeds bypassing HTTP cache TTL",
    )
    feed_opts.add_argument(
        "--feed-ttl",
        type=int,
        default=1800,
        help="HTTP cache TTL in seconds for automatic feed refreshes (default: 1800)",
    )

    alert_opts = argparse.ArgumentParser(add_help=False)
    alert_opts.add_argument("--alert-url", default="", help="Outbound webhook/SIEM/SOAR URL")
    alert_opts.add_argument(
        "--alert-format",
        default="webhook",
        choices=["webhook", "slack", "teams", "splunk-hec", "sentinel", "thehive", "jira"],
        help="Outbound alert payload format (default: webhook)",
    )
    alert_opts.add_argument(
        "--alert-token",
        default="",
        help="Bearer or Splunk HEC token (prefer env HORUS_ALERT_TOKEN)",
    )
    alert_opts.add_argument(
        "--alert-secret",
        default="",
        help="HMAC-SHA256 signing secret for X-Horus-Signature-256",
    )
    alert_opts.add_argument(
        "--allow-private-alerts",
        action="store_true",
        help="Permit outbound alerts to private/RFC1918/HTTP internal SIEM endpoints",
    )
    alert_opts.add_argument(
        "--allow-restricted-tlp",
        action="store_true",
        help="Permit dispatching TLP:AMBER+STRICT / TLP:RED alerts externally",
    )
    alert_opts.add_argument(
        "--stack-only",
        action="store_true",
        help="Restrict alerts strictly to entities matching the org tech-stack/PIR profile",
    )

    db_opts = argparse.ArgumentParser(add_help=False)
    db_opts.add_argument("--repair", action="store_true", help="Apply backup-verified FK & WAL repair")
    db_opts.add_argument(
        "--prune-orphans",
        action="store_true",
        help="Prune unrecoverable orphan FK rows after registering missing sources",
    )
    db_opts.add_argument(
        "--compact",
        action="store_true",
        help="Purge expired http_cache rows, VACUUM, and truncate WAL",
    )
    db_opts.add_argument("--dry-run", action="store_true", help="Preview DB pruning without deleting")
    db_opts.add_argument("--vacuum", action="store_true", help="Checkpoint WAL and VACUUM after pruning")
    db_opts.add_argument("--backup-dir", type=Path, default=None, help="Destination directory for backups")
    db_opts.add_argument("--max-backups", type=int, default=7, help="Maximum rotated backups (default: 7)")
    db_opts.add_argument(
        "--history-days",
        type=int,
        default=90,
        help=argparse.SUPPRESS,
    )
    db_opts.add_argument(
        "--bulk-ioc-days",
        type=int,
        default=30,
        help="Expire unlinked ephemeral bulk IOCs older than N days (default: 30)",
    )

    parser = argparse.ArgumentParser(
        prog="horus-intel",
        description=(
            "Horus-Intel: Multi-Domain Cyber Threat Intelligence, Attack-Path Correlation & SOC Workbench.\n"
            "Run `horus-intel <command> -h` for command-specific options."
        ),
        parents=[global_opts],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(
        dest="action",
        title="Commands",
        metavar="<command>",
    )

    # Core & Intelligence Exploration
    p_run = subparsers.add_parser(
        "run",
        parents=[global_opts, target_opt, output_opts, domain_opt, feed_opts],
        help="Delta-sync, correlate graph, and display dashboard (default)",
    )
    p_run.add_argument("--limit", type=int, default=8, help="Rows per dashboard table (default: 8)")
    p_run.add_argument("--days", type=int, default=1, help="Lookback window in days (default: 1)")

    subparsers.add_parser(
        "sync",
        parents=[global_opts, target_opt, output_opts, domain_opt, feed_opts],
        help="Ingest external threat feeds & correlate CTI graph (accepts --domain)",
    )

    p_dash = subparsers.add_parser(
        "dashboard",
        parents=[global_opts, target_opt, output_opts, domain_opt, feed_opts],
        help="Render Rich terminal intelligence dashboard from local SQLite DB",
    )
    p_dash.add_argument("--limit", type=int, default=8, help="Rows per dashboard table (default: 8)")
    p_dash.add_argument("--days", type=int, default=1, help="Lookback window in days (default: 1)")
    p_dash.add_argument("--llm", action="store_true", help="Enable guardrailed LLM analytical synthesis (with --domain)")
    p_dash.add_argument("--llm-model", default=None, help="Specific LLM model or alias (implies --llm)")
    p_dash.add_argument("--llm-provider", default="auto", choices=["auto", "ollama", "gemini", "openai"], help="LLM backend")

    p_search = subparsers.add_parser(
        "search",
        parents=[global_opts, target_opt, output_opts, domain_opt, feed_opts],
        help="Full-text FTS5 & LIKE search across graph entities",
    )
    p_search.add_argument("--rebuild-index", action="store_true", help="Rebuild SQLite FTS5 search index")
    p_search.add_argument("--limit", type=int, default=20, help="Max search results (default: 20)")

    subparsers.add_parser(
        "stats",
        parents=[global_opts, output_opts],
        help="Display CTI graph entity, relationship, and confidence statistics",
    )

    p_analyze = subparsers.add_parser(
        "analyze",
        parents=[global_opts, target_opt, output_opts, domain_opt],
        help="Isolated per-domain intelligence analysis or 7-domain matrix (all|cve|cloud|email|phishing|network|ai|supply-chain)",
    )
    p_analyze.add_argument("--days", type=int, default=30, help="Lookback window in days (default: 30)")
    p_analyze.add_argument("--limit", type=int, default=15, help="Rows per domain table (default: 15)")
    p_analyze.add_argument("--llm", action="store_true", help="Enable guardrailed LLM analytical synthesis")
    p_analyze.add_argument("--llm-model", default=None, help="Specific LLM model or alias (implies --llm)")
    p_analyze.add_argument("--llm-provider", default="auto", choices=["auto", "ollama", "gemini", "openai"], help="LLM backend")
    p_analyze.add_argument("--markdown", type=Path, default=None, help="Export Markdown domain analysis (.md)")

    # Investigation, Attack-Path & Detections
    p_inv = subparsers.add_parser(
        "investigate",
        parents=[global_opts, target_opt, output_opts, feed_opts],
        help="15-section evidence-backed investigation assessment & rule compilation",
    )
    p_inv.add_argument("--enrich", action="store_true", help="Live on-demand API enrichment (EPSS, NVD, GreyNoise, OTX, VT)")
    p_inv.add_argument("--as-of", type=str, default=None, help="ISO-8601 historical reconstruction timestamp")
    p_inv.add_argument("--max-depth", type=int, default=4, help="Cloud attack-path traversal depth (default: 4)")
    p_inv.add_argument("--detections", type=str, default="", help="Compile detections ('all' or 'sigma,kql,spl,cql,athena,gcp,suricata,yara')")
    p_inv.add_argument("--llm", action="store_true", help="Enable guardrailed LLM analytical synthesis")
    p_inv.add_argument("--llm-model", default=None, help="Specific LLM model or alias (implies --llm)")
    p_inv.add_argument("--llm-provider", default="auto", choices=["auto", "ollama", "gemini", "openai"], help="LLM backend")
    p_inv.add_argument("--markdown", type=Path, default=None, help="Export Markdown dossier (.md)")
    p_inv.add_argument("--html", type=Path, default=None, help="Export interactive standalone HTML dossier (.html)")
    p_inv.add_argument("--include-unverified", action="store_true", help="Include unverified/review-flagged hypotheses")

    subparsers.add_parser(
        "correlate",
        parents=[global_opts, target_opt, output_opts],
        help="Run evidence-driven CTI graph correlation engine",
    )
    subparsers.add_parser(
        "kb-sync",
        parents=[global_opts, output_opts],
        help="Sync MITRE ATT&CK STIX & MISP Galaxy doctrinal knowledge base",
    )

    p_export = subparsers.add_parser(
        "export",
        parents=[global_opts, target_opt, output_opts, domain_opt],
        help="Export verified graph subset as STIX 2.1 bundle",
    )
    p_export.add_argument("--include-unverified", action="store_true", help="Include unverified relationships in STIX bundle")

    p_ingest = subparsers.add_parser(
        "ingest",
        parents=[global_opts, target_opt, output_opts],
        help="Auto-detect and ingest STIX 2.1, AWS IAM/CloudTrail, Entra ID, GCP, or K8s snapshots",
    )
    p_ingest.add_argument("--provider", type=str, default="", choices=["", "aws", "azure", "entra", "gcp", "k8s", "kubernetes", "eks", "gke", "aks"])
    p_ingest.add_argument("--scope", type=str, default=None, help="AWS role ARN or GCP project/org ID")
    p_ingest.add_argument("--tenant", type=str, default=None, help="Microsoft Entra ID tenant GUID")
    p_ingest.add_argument("--source", type=str, default=None, help="Override source provenance ID")
    p_ingest.add_argument("--stream", action="store_true", help="Use micro-batched WAL streaming ingestion")
    p_ingest.add_argument("--batch-size", type=int, default=250, help="Streaming micro-batch size (default: 250)")
    p_ingest.add_argument("--archive-ndjson", type=Path, default=None, help="Optional NDJSON raw-event archive path")

    p_cscan = subparsers.add_parser(
        "cloud-scan",
        parents=[global_opts, target_opt, output_opts],
        help="Read-only live or snapshot cloud & Kubernetes security posture capture",
    )
    p_cscan.add_argument("--provider", type=str, default="", choices=["", "aws", "azure", "entra", "gcp", "k8s", "kubernetes", "eks", "gke", "aks"])
    p_cscan.add_argument("--scope", type=str, default=None, help="Cloud scope ID")
    p_cscan.add_argument("--tenant", type=str, default=None, help="Microsoft Entra ID tenant GUID")
    p_cscan.add_argument("--source", type=str, default=None, help="Override source provenance ID")
    p_cscan.add_argument("--live", action="store_true", help="Invoke local read-only cloud CLI (`aws`/`az`/`gcloud`)")

    # Feeds, CVE Watch, News & Supply-Chain
    p_feeds = subparsers.add_parser(
        "feeds-sync",
        parents=[global_opts, target_opt, output_opts, domain_opt, feed_opts],
        help="Sync extended CTI feeds (Tor, FireHOL, URLhaus, OpenPhish, SSLBL, Ransomware, MISP, OpenSSF)",
    )
    p_feeds.add_argument("--feeds", type=str, default="all", help="Comma-separated feed categories")

    p_taxii = subparsers.add_parser(
        "taxii-poll",
        parents=[global_opts, output_opts],
        help="Poll a remote TAXII 2.1 server collection",
    )
    p_taxii.add_argument("--url", type=str, default="", help="TAXII 2.1 discovery/API root URL")
    p_taxii.add_argument("--collection-id", type=str, default=None, help="TAXII 2.1 collection ID")
    p_taxii.add_argument("--added-after", type=str, default=None, help="ISO-8601 cursor")

    p_misp = subparsers.add_parser(
        "misp-sync",
        parents=[global_opts, output_opts],
        help="Sync MISP OSINT JSON feed",
    )
    p_misp.add_argument("--url", type=str, default="", help="MISP OSINT feed URL")

    p_pkg = subparsers.add_parser(
        "pkg-scan",
        parents=[global_opts, target_opt, output_opts],
        help="Check a package against OSV.dev vulnerabilities",
    )
    p_pkg.add_argument("--ecosystem", type=str, default="", help="Package ecosystem (PyPI, npm, Go, Maven, Alpine)")
    p_pkg.add_argument("--pkg-version", type=str, default="", help="Package version string")

    p_sbom = subparsers.add_parser(
        "sbom-scan",
        parents=[global_opts, target_opt, output_opts],
        help="Scan CycloneDX/SPDX SBOMs, lockfiles, OpenVEX, and GitHub Actions workflows",
    )
    p_sbom.add_argument("--vex", type=Path, default=None, help="Optional OpenVEX / CycloneDX VEX JSON path")

    p_news = subparsers.add_parser(
        "daily-news",
        parents=[global_opts, target_opt, output_opts, domain_opt, feed_opts],
        help="Daily CTI enrichment, anti-repetition ledger & LLM editorial publisher",
    )
    p_news.add_argument("--days", type=int, default=1, help="Candidate lookback window in days (default: 1)")
    p_news.add_argument("--dedup-days", type=int, default=30, help="Anti-repetition window in days (default: 30)")
    p_news.add_argument("--max-candidates", type=int, default=8, help="Max candidate stories (default: 8)")
    p_news.add_argument("--max-enrich", type=int, default=6, help="Max unseen CVE/IOC enrichments (default: 6)")
    p_news.add_argument("--news-scope", default="all", choices=["all", "cve", "intel"], help="Editorial scope filter")
    p_news.add_argument("--dry-run", action="store_true", help="Preview without writing publication ledger")
    p_news.add_argument("--no-enrich", action="store_true", help="Skip live enrichment")
    p_news.add_argument("--no-llm", action="store_true", help="Deterministic editorial draft without LLM")
    p_news.add_argument("--history", action="store_true", help="Show previously published daily-news editions")
    p_news.add_argument("--limit", type=int, default=15, help="Max historical editions to show (default: 15)")
    p_news.add_argument("--url", type=str, default="", help="Optional Zero Wire / custom feed URL override")
    p_news.add_argument("--llm-model", default=None, help="Specific Ollama/LLM model")
    p_news.add_argument("--llm-provider", default="auto", choices=["auto", "ollama", "gemini", "openai"], help="LLM backend")
    p_news.add_argument("--markdown", type=Path, default=None, help="Export Markdown edition (.md)")

    p_cwatch = subparsers.add_parser(
        "cve-watch",
        parents=[global_opts, target_opt, output_opts, feed_opts],
        help="Live CISA KEV + CIRCL CVE v5 + NVD + Zero Wire + EPSS feed",
    )
    p_cwatch.add_argument("--severity", default="", type=str.lower, choices=["", "critical", "high", "medium", "low", "info"])
    p_cwatch.add_argument("--kev-only", action="store_true", help="Filter strictly to CISA KEV entries")
    p_cwatch.add_argument("--days", type=int, default=7, help="Lookback window in days (default: 7)")
    p_cwatch.add_argument("--limit", type=int, default=20, help="Max CVE rows (default: 20)")
    p_cwatch.add_argument("--url", type=str, default="", help="Optional Zero Wire feed URL override")

    p_cbrief = subparsers.add_parser(
        "cve-brief",
        parents=[global_opts, target_opt, output_opts, feed_opts],
        help="Single-CVE attack-surface profile, executive verdict & optional LLM analysis",
    )
    p_cbrief.add_argument("--enrich", action="store_true", help="Live on-demand CVE enrichment")
    p_cbrief.add_argument("--llm", action="store_true", help="Enable guardrailed LLM synthesis")
    p_cbrief.add_argument("--llm-model", default=None, help="Specific LLM model or alias")
    p_cbrief.add_argument("--llm-provider", default="auto", choices=["auto", "ollama", "gemini", "openai"])
    p_cbrief.add_argument("--markdown", type=Path, default=None, help="Export Markdown brief (.md)")
    p_cbrief.add_argument("--detections", type=str, default="", help="Compile detections for the CVE")

    # SOC Analyst Workstation & Triage
    p_triage = subparsers.add_parser(
        "triage",
        parents=[global_opts, target_opt, output_opts, domain_opt],
        help="Batch IOC/advisory extraction, refanging, CIDR containment & --yara matching",
    )
    p_triage.add_argument("--enrich", action="store_true", help="Perform live API enrichment on matched IOCs")
    p_triage.add_argument("--yara", action="store_true", help="Compile a YARA rule for CRITICAL/HIGH matches")
    p_triage.add_argument("--include-private", action="store_true", help="Include RFC1918/private IPv4 ranges")
    p_triage.add_argument("--as-of", type=str, default=None, help="Historical triage lookup timestamp")
    p_triage.add_argument("--detections", type=str, default="", help="Compile SIEM/EDR detection rules")
    p_triage.add_argument("--max-depth", type=int, default=4, help="Cloud attack-path traversal depth")

    p_case = subparsers.add_parser(
        "case",
        parents=[global_opts, target_opt, output_opts],
        help="Analyst investigation notebook (create/list/show/pin/note/status/export)",
    )
    p_case.add_argument("--tlp", default="TLP:AMBER", help="Traffic Light Protocol marking (default: TLP:AMBER)")
    p_case.add_argument("--note", default="", help="Analyst note for 'case create' / 'case pin' / 'case note'")
    p_case.add_argument("--status", default="", help="Case status (OPEN, IN_PROGRESS, CONTAINED, CLOSED)")
    p_case.add_argument("--severity", default="", type=str.lower, choices=["", "critical", "high", "medium", "low", "info"])
    p_case.add_argument("--limit", type=int, default=20, help="Max cases to list (default: 20)")
    p_case.add_argument("--markdown", type=Path, default=None, help="Export Markdown brief (.md)")
    p_case.add_argument("--include-unverified", action="store_true", help="Include unverified links in exported case STIX")

    p_prof = subparsers.add_parser(
        "profile",
        parents=[global_opts, target_opt, output_opts],
        help="Organization tech-stack & Priority Intelligence Requirement (PIR) profile",
    )
    p_prof.add_argument("--org", default="", help="Organization name")
    p_prof.add_argument("--sector", default="", help="Industry sector")
    p_prof.add_argument("--stack", default="", help="Comma-separated technology stack items")
    p_prof.add_argument("--pir-packages", default="", help="Comma-separated tracked package names")
    p_prof.add_argument("--pir-domains", default="", help="Comma-separated owned crown-jewel domains")
    p_prof.add_argument("--pir-asns", default="", help="Comma-separated owned ASNs")
    p_prof.add_argument("--pir-keywords", default="", help="Comma-separated PIR keywords")
    p_prof.add_argument("--cloud-providers", default="", help="Comma-separated cloud providers (aws,azure,gcp)")

    # Web UI, Auth, Alerting & Lifecycle Operations
    p_ui = subparsers.add_parser(
        "ui",
        parents=[global_opts, target_opt, domain_opt, feed_opts],
        help="Launch interactive localhost browser workspace or export standalone HTML",
    )
    p_ui.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1; 0.0.0.0 in containers)")
    p_ui.add_argument("--port", type=int, default=8765, help="HTTP port (default: 8765)")
    p_ui.add_argument("--allow-enrich", action="store_true", help="Enable writable API endpoints in Web UI")
    p_ui.add_argument("--no-browser", action="store_true", help="Start Web UI without opening browser")
    p_ui.add_argument("--allowed-hosts", default="", help="Comma-separated allowed HTTP Host headers")
    p_ui.add_argument("--trust-proxy-auth", action="store_true", help="Enable trusted reverse-proxy SSO headers")
    p_ui.add_argument("--trusted-proxies", default="", help="Comma-separated trusted proxy IPs/CIDRs")
    p_ui.add_argument("--rate-limit-rpm", type=int, default=None, help="Per-IP requests/min limit (0=disabled)")
    p_ui.add_argument("--as-of", type=str, default=None, help="Historical graph view timestamp")
    p_ui.add_argument("--html", type=Path, default=None, help="Export standalone interactive HTML file")

    p_ai = subparsers.add_parser(
        "ai-agents",
        parents=[global_opts, target_opt, output_opts, feed_opts],
        help="Real-time ThreatBook ARTEX & Cyberstrike AI threat monitor",
    )
    p_ai.add_argument("--limit", type=int, default=15, help="Max rows (default: 15)")

    p_tok = subparsers.add_parser(
        "token",
        parents=[global_opts, target_opt, output_opts],
        help="Manage RBAC API bearer tokens (create/list/revoke)",
    )
    p_tok.add_argument("--role", default="analyst", choices=["viewer", "analyst", "ingestor", "admin"], help="Token RBAC role")
    p_tok.add_argument("--expires-days", type=int, default=90, help="Expiration lifetime in days (0=non-expiring)")
    p_tok.add_argument("--label", default="", help="Descriptive label")
    p_tok.add_argument("--include-unverified", action="store_true", help="Include revoked tokens in `token list`")

    p_alert = subparsers.add_parser(
        "alert",
        parents=[global_opts, target_opt, output_opts, alert_opts],
        help="Evaluate & dispatch outbound SIEM/SOAR/webhook alerts with TLP & SSRF guards",
    )
    p_alert.add_argument("--severity", default="", type=str.lower, choices=["", "critical", "high", "medium", "low", "info"])
    p_alert.add_argument("--days", type=int, default=1, help="Alert evaluation lookback days (default: 1)")
    p_alert.add_argument("--limit", type=int, default=20, help="Max alert items (default: 20)")
    p_alert.add_argument("--dry-run", action="store_true", help="Evaluate alerts without sending HTTP requests")

    subparsers.add_parser(
        "db",
        parents=[global_opts, target_opt, output_opts, db_opts],
        help="Unified SQLite lifecycle operations (audit|repair|compact|prune|backup)",
    )

    p_daemon = subparsers.add_parser(
        "daemon",
        parents=[global_opts, output_opts, feed_opts, alert_opts],
        help="Headless scheduled sync, operational pruning, backup & alerting daemon loop",
    )
    p_daemon.add_argument("--interval-minutes", type=float, default=60.0, help="Cycle interval in minutes (default: 60)")
    p_daemon.add_argument("--max-cycles", type=int, default=1, help="Max cycles (0=run until SIGTERM; default: 1)")
    p_daemon.add_argument("--backup-dir", type=Path, default=None, help="Backup destination directory")
    p_daemon.add_argument("--max-backups", type=int, default=7, help="Maximum rotated backups (default: 7)")
    p_daemon.add_argument("--dry-run", action="store_true", help="Run daemon cycle without pruning/alert network writes")
    p_daemon.add_argument("--vacuum", action="store_true", help="VACUUM database on daemon cycles")
    p_daemon.add_argument("--history-days", type=int, default=90, help=argparse.SUPPRESS)
    p_daemon.add_argument("--bulk-ioc-days", type=int, default=30, help="Expire unlinked bulk IOCs older than N days")

    # Hidden backward-compatible aliases (intentionally omitted from `-h` command table)
    for alias in _LEGACY_CLI_ALIASES:
        subparsers.add_parser(alias, parents=[global_opts, target_opt, output_opts, db_opts])

    ns = parser.parse_args(_normalize_cli_argv(raw_argv))
    cli_defaults: Dict[str, Any] = {
        "db": DEFAULT_DB_PATH,
        "offline": False,
        "seed": False,
        "action": "run",
        "target": "",
        "extra_args": [],
        "query": "",
        "domain": "",
        "output": None,
        "json": False,
        "limit": 8,
        "days": 1,
        "repair": False,
        "prune_orphans": False,
        "compact": False,
        "dry_run": False,
        "vacuum": False,
        "backup_dir": None,
        "max_backups": 7,
        "history_days": 90,
        "bulk_ioc_days": 30,
        "enrich": False,
        "as_of": None,
        "max_depth": 4,
        "detections": "",
        "include_unverified": False,
        "provider": "",
        "scope": None,
        "tenant": None,
        "source": None,
        "live": False,
        "stream": False,
        "batch_size": 250,
        "archive_ndjson": None,
        "feeds": "all",
        "extended_feeds": False,
        "refresh_feeds": False,
        "feed_ttl": 1800,
        "url": "",
        "collection_id": None,
        "added_after": None,
        "ecosystem": "",
        "pkg_version": "",
        "severity": "",
        "kev_only": False,
        "dedup_days": 30,
        "max_candidates": 8,
        "max_enrich": 6,
        "news_scope": "all",
        "no_enrich": False,
        "no_llm": False,
        "history": False,
        "llm": False,
        "llm_model": None,
        "llm_provider": "auto",
        "port": 8765,
        "allow_enrich": False,
        "no_browser": False,
        "markdown": None,
        "html": None,
        "yara": False,
        "include_private": False,
        "vex": None,
        "tlp": "TLP:AMBER",
        "note": "",
        "status": "",
        "org": "",
        "sector": "",
        "stack": "",
        "pir_packages": "",
        "pir_domains": "",
        "pir_asns": "",
        "pir_keywords": "",
        "cloud_providers": "",
        "rebuild_index": False,
        "host": "127.0.0.1",
        "allowed_hosts": "",
        "trust_proxy_auth": False,
        "trusted_proxies": "",
        "rate_limit_rpm": None,
        "role": "analyst",
        "expires_days": 90,
        "label": "",
        "alert_url": "",
        "alert_format": "webhook",
        "alert_token": "",
        "alert_secret": "",
        "allow_private_alerts": False,
        "allow_restricted_tlp": False,
        "stack_only": False,
        "interval_minutes": 60.0,
        "max_cycles": 1,
    }
    for attr_name, default_val in cli_defaults.items():
        if not hasattr(ns, attr_name):
            setattr(ns, attr_name, default_val)
    return ns


def _bootstrap_and_correlate_graph(
    db: ThreatIntelDB,
    console: Console,
    *,
    run_online_collectors: bool = False,
    sync_online_kb: bool = False,
    http_client: Optional[CachedHttpClient] = None,
    summary: Optional[SyncRunSummary] = None,
) -> Tuple[Any, Any, Any, Dict[str, Any]]:
    """
    Initialize the STIX 2.1 property graph inside the SQLite database,
    seed the doctrinal knowledge base, migrate any legacy rows, optionally
    run extended multi-source collectors (FIRST EPSS, ThreatFox, Mandiant/Talos/MS RSS),
    and execute the deterministic multi-hop correlation engine.
    """
    from cti.collectors import MultiSourceCollector, migrate_legacy_tables_to_graph
    from cti.correlator import IntelligenceCorrelator
    from cti.database import CTIGraphDB
    from cti.http_client import CachedHttpClient
    from cti.domains import TRUSTED_FEED_HOSTS
    from cti.knowledge_base import (
        seed_doctrinal_knowledge_base,
        sync_etda_threat_groups_online,
        sync_malpedia_online,
        sync_misp_galaxy_online,
        sync_mitre_attack_stix_online,
    )

    graph_db = CTIGraphDB(db.conn)
    if http_client is not None:
        client = http_client
    elif sync_online_kb or run_online_collectors:
        client = CachedHttpClient(db.conn, trusted_hosts=TRUSTED_FEED_HOSTS)
    else:
        client = CachedHttpClient(db.conn)
    g_sum = graph_db.get_graph_summary()
    if g_sum["total_entities"] == 0 or run_online_collectors or sync_online_kb:
        kb_counts = seed_doctrinal_knowledge_base(graph_db)
        mig_counts = migrate_legacy_tables_to_graph(db.conn, graph_db)
    else:
        kb_counts = {}
        mig_counts = {}

    ms_collector = MultiSourceCollector(graph_db, client)
    extra_notes: List[str] = []

    if sync_online_kb:
        gal_added, gal_note = sync_misp_galaxy_online(graph_db, client)
        kb_counts["misp_galaxy_actors"] = gal_added
        if gal_note:
            extra_notes.append(gal_note)

        mitre_counts, mitre_note = sync_mitre_attack_stix_online(graph_db, client)
        kb_counts["mitre_attack"] = mitre_counts
        if mitre_note:
            extra_notes.append(mitre_note)

        malp_counts, malp_note = sync_malpedia_online(graph_db, client)
        kb_counts["malpedia"] = malp_counts
        if malp_note:
            extra_notes.append(malp_note)

        etda_counts, etda_note = sync_etda_threat_groups_online(graph_db, client)
        kb_counts["etda_threat_groups"] = etda_counts
        if etda_note:
            extra_notes.append(etda_note)

    if run_online_collectors:
        rep_added, r_notes = ms_collector.sync_extended_research_feeds()
        epss_updated, epss_note = ms_collector.enrich_vulnerabilities_with_epss()
        tf_added, tf_note = ms_collector.sync_threatfox_recent()
        mig_counts["extended_reports"] = rep_added
        mig_counts["epss_enriched"] = epss_updated
        mig_counts["threatfox_iocs"] = tf_added
        mig_counts["agentic_ai_iocs"] = 0
        extra_notes.extend(r_notes)
        if epss_note:
            extra_notes.append(epss_note)
        if tf_note:
            extra_notes.append(tf_note)

    correlator = IntelligenceCorrelator(graph_db)
    corr_stats = correlator.run_all_correlations()

    return (
        graph_db,
        ms_collector,
        correlator,
        {
            "kb": kb_counts,
            "migration": mig_counts,
            "correlation": corr_stats,
            "notes": extra_notes,
        },
    )


def _sync_realtime_agentic_feeds_if_due(
    db: ThreatIntelDB,
    *,
    ttl_seconds: int = 1800,
    force_refresh: bool = False,
) -> Dict[str, Any]:
    """
    Keep ThreatBook real-time AI agentic offensive tool IOCs (`ARTEX.txt` and `CSAI.txt`)
    automatically synchronized up to `ttl_seconds` whenever Sentinel runs.
    Fails fast and cleanly when offline or unreachable without blocking local workflows.
    """
    if (
        os.environ.get("HORUS_INTEL_OFFLINE", "").strip().lower() in ("1", "true", "yes")
        or os.environ.get("CLOUDSENTINEL_OFFLINE", "").strip().lower() in ("1", "true", "yes")
    ):
        return {"skipped_offline": True, "total_new_indicators": 0, "feeds": {}, "notes": []}
    try:
        from cti.collectors import MultiSourceCollector
        from cti.database import CTIGraphDB
        from cti.http_client import CachedHttpClient

        graph_db = CTIGraphDB(db.conn)
        client = CachedHttpClient(db.conn)
        collector = MultiSourceCollector(graph_db, client)
        return collector.sync_threatbook_agentic_feeds(
            ttl_seconds=max(60, int(ttl_seconds)),
            force_refresh=force_refresh,
            sync_legacy_table=True,
        )
    except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        return {"total_new_indicators": 0, "feeds": {}, "notes": [str(exc)]}


def _run_delta_sync_cycle(
    db: ThreatIntelDB,
    console: Console,
    args: argparse.Namespace,
) -> Tuple[Any, Any, Any, int, int, int, List[str]]:
    """Execute standard delta-sync collectors, multi-source CTI graph sync, and correlation."""
    new_articles = 0
    new_cves = 0
    new_indicators = 0
    all_errors: List[str] = []

    now_ts = db._now_iso()
    summary = SyncRunSummary(run_timestamp=now_ts, start_time=now_ts)
    is_offline = bool(getattr(args, "offline", False))
    http_client = CachedHttpClient(db.conn)
    collector = ThreatCollector(db=db, console=console, http_client=http_client)
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=True,
    ) as progress:
        if not is_offline:
            t1 = progress.add_task(
                "[cyan]Fetching Cloud Threat Research RSS (Wiz, Unit 42, Datadog Labs)...",
                total=None,
            )
            a_cnt, a_err = collector.ingest_rss_feeds(summary=summary)
            new_articles += a_cnt
            all_errors.extend(a_err)
            progress.remove_task(t1)

            t2 = progress.add_task(
                "[cyan]Fetching CISA Known Exploited Vulnerabilities (Cloud/Container filter)...",
                total=None,
            )
            c_cnt, c_err = collector.ingest_cisa_kev(summary=summary)
            new_cves += c_cnt
            all_errors.extend(c_err)
            progress.remove_task(t2)

            t3 = progress.add_task(
                "[cyan]Querying URLhaus, FeodoTracker, SANS ISC & GreyNoise Community API...",
                total=None,
            )
            i_cnt, i_err = collector.ingest_urlhaus_and_greynoise(summary=summary)
            new_indicators += i_cnt
            all_errors.extend(i_err)
            progress.remove_task(t3)

        t4 = progress.add_task(
            "[cyan]Running Multi-Source CTI Graph Sync (Mandiant/Talos/MS, FIRST EPSS, ThreatFox) & Correlation Engine...",
            total=None,
        )
        graph_db, ms_collector, correlator, graph_info = _bootstrap_and_correlate_graph(
            db,
            console,
            run_online_collectors=not is_offline,
            http_client=http_client,
            summary=summary,
        )
        new_articles += int(graph_info["migration"].get("extended_reports", 0))
        new_indicators += int(graph_info["migration"].get("threatfox_iocs", 0))
        new_indicators += int(graph_info["migration"].get("agentic_ai_iocs", 0))
        progress.remove_task(t4)

        if not is_offline:
            from cti.domains import DOMAIN_ORDER, parse_domain_list, sync_domain_feeds

            req_domain = getattr(args, "domain", None)
            try:
                dom_targets = (
                    parse_domain_list(req_domain)
                    if req_domain and str(req_domain).strip().lower() != "all"
                    else list(DOMAIN_ORDER)
                )
            except ValueError:
                dom_targets = list(DOMAIN_ORDER)

            t5 = progress.add_task(
                "[cyan]Syncing All 7 Intelligence Domains (CVE, Cloud, Email, Phishing, Network, AI, Supply Chain)...",
                total=None,
            )
            dom_res = sync_domain_feeds(
                db,
                graph_db,
                http_client,
                domains=dom_targets,
                force_refresh=bool(getattr(args, "refresh_feeds", False)),
                ttl_seconds=int(getattr(args, "feed_ttl", 1800) or 1800),
            )
            by_dom = dom_res.get("by_domain") or {}
            cve_dom_cnt = int((by_dom.get("cve") or {}).get("ingested") or 0)
            other_dom_cnt = max(0, int(dom_res.get("total_ingested") or 0) - cve_dom_cnt)
            new_cves += cve_dom_cnt
            new_indicators += other_dom_cnt
            for dom_err in dom_res.get("errors") or []:
                all_errors.append(str(dom_err))
            correlator.run_all_correlations()
            progress.remove_task(t5)
        elif args.extended_feeds:
            from cti.collectors import MultiSourceCollector

            ext_res = MultiSourceCollector(graph_db, http_client).sync_extended_threat_feeds(
                categories=[c.strip() for c in args.feeds.split(",") if c.strip()],
                force_refresh=args.refresh_feeds,
            )
            new_indicators += int(ext_res.get("total_ingested", 0))

    summary.finalize(
        new_articles=new_articles,
        new_cves=new_cves,
        new_indicators=new_indicators,
        errors=all_errors,
    )

    db.record_sync_run(
        new_articles=new_articles,
        new_cves=new_cves,
        new_indicators=new_indicators,
        notes=json.dumps(summary.to_dict()),
    )

    console.print(
        f"[bold green]Delta-Sync & CTI Graph Correlation Complete:[/bold green] "
        f"[cyan]+{new_articles}[/cyan] new reports, "
        f"[red]+{new_cves}[/red] new CVEs, "
        f"[yellow]+{new_indicators}[/yellow] new indicators synced to [bold]{args.db}[/bold]."
    )
    if all_errors:
        for err in all_errors:
            console.print(f"  [dim yellow]⚠ Feed note: {err}[/dim yellow]")
        console.print()

    return graph_db, ms_collector, correlator, new_articles, new_cves, new_indicators, all_errors


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    console = Console()
    db = ThreatIntelDB(db_path=args.db)
    try:
        return _execute_main_action(args, console, db)
    finally:
        db.close()


def _execute_main_action(
    args: argparse.Namespace,
    console: Console,
    db: ThreatIntelDB,
) -> int:
    from cti.cli_handlers import dispatch_action

    return dispatch_action(sys.modules[__name__], args, console, db)

if __name__ == "__main__":
    sys.exit(main())
