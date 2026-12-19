"""
Adversary Knowledge Base (MITRE ATT&CK STIX 2.1 + MISP Galaxy + Curated Doctrine)
=================================================================================
Populates canonical Threat Actors, Malware families, Dual-Use Tools, Campaigns,
Attack Patterns (MITRE ATT&CK), Target Sectors/Regions, and their authoritative
CONFIRMED relationships and aliases. Also provides fast text entity matching.
"""

from __future__ import annotations

import json
import sqlite3
import requests
import re
from typing import Any, Dict, List, Optional, Tuple

from cti.database import CTIGraphDB
from cti.http_client import CachedHttpClient
from cti.models import is_generic_or_dictionary_term

MISP_GALAXY_THREAT_ACTOR_URL = (
    "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json"
)
MITRE_ATTACK_ENTERPRISE_STIX_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
MALPEDIA_GALAXY_URL = (
    "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/malpedia.json"
)
ETDA_THREAT_GROUPS_URL = "https://apt.etda.or.th/cgi-bin/getcard.cgi?g=all&o=j"

# Authoritative Doctrinal Knowledge Base (MITRE ATT&CK + MISP Galaxy Curated Core)
BASELINE_ATTACK_PATTERNS: List[Dict[str, Any]] = [
    {
        "mitre_id": "T1580",
        "name": "T1580 - Cloud Infrastructure Discovery",
        "tactic": "Discovery",
        "platforms": ["AWS", "Azure", "GCP", "Kubernetes"],
        "description": "Adversaries attempt to discover infrastructure resources, EC2/VM instances, VPCs, and Kubernetes cluster APIs.",
        "keywords": ["describeinstances", "listbuckets", "kube-apiserver", "kubelet", ":6443", ":10250", "getcalleridentity", "cloud infrastructure discovery", "cloud enumeration"],
    },
    {
        "mitre_id": "T1619",
        "name": "T1619 - Cloud Storage Object Discovery",
        "tactic": "Discovery",
        "platforms": ["AWS S3", "Azure Blob", "GCP Cloud Storage"],
        "description": "Adversaries enumerate objects inside cloud storage buckets, blobs, or exposed object stores.",
        "keywords": ["s3 bucket", "s3:listbucket", "amazonaws.com", "blob.core.windows.net", "storage.googleapis.com", "minio", "exposed bucket", "public bucket"],
    },
    {
        "mitre_id": "T1538",
        "name": "T1538 - Cloud Service Dashboard",
        "tactic": "Discovery",
        "platforms": ["AWS Console", "Azure Portal", "GCP Console", "Kubernetes Dashboard"],
        "description": "Adversaries use cloud management consoles, Kubernetes dashboards, or web portals to survey resources.",
        "keywords": ["kubernetes dashboard", "kubernetes-dashboard", "rancher", "portainer", "argocd", "traefik dashboard", "cloud console", "azure portal"],
    },
    {
        "mitre_id": "T1087.004",
        "name": "T1087.004 - Account Discovery: Cloud Account",
        "tactic": "Discovery",
        "platforms": ["AWS IAM", "Microsoft Entra ID", "GCP IAM"],
        "description": "Adversaries enumerate cloud accounts, service principals, IAM roles, and users.",
        "keywords": ["iam:listusers", "iam:listroles", "entra id", "azure ad", "service principal", "sts:assumerole", "iam enumeration", "workload identity"],
    },
    {
        "mitre_id": "T1526",
        "name": "T1526 - Cloud Service Discovery",
        "tactic": "Discovery",
        "platforms": ["AWS", "Azure", "GCP", "Multi-Cloud"],
        "description": "Adversaries enumerate enabled cloud services, serverless functions, secrets managers, and container registries.",
        "keywords": ["secretsmanager", "key vault", "keyvault", "cloud run", "bedrock", "vertex ai", "lambda", "container", "runc"],
    },
    {
        "mitre_id": "T1552.005",
        "name": "T1552.005 - Cloud Instance Metadata API",
        "tactic": "Credential Access",
        "platforms": ["AWS IMDS", "Azure IMDS", "GCP Metadata"],
        "description": "Adversaries abuse SSRF or local execution to query the instance metadata service (169.254.169.254) for temporary IAM credentials.",
        "keywords": ["169.254.169.254", "metadata.google.internal", "latest/meta-data", "imds", "imdsv1", "imdsv2", "instance metadata"],
    },
    {
        "mitre_id": "T1190",
        "name": "T1190 - Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "platforms": ["Cloud", "Linux", "Windows", "Network"],
        "description": "Adversaries exploit vulnerabilities in internet-facing web servers, VPN gateways, or cloud appliances.",
        "keywords": ["remote code execution", "rce", "unauthenticated", "sql injection", "command injection", "ssrf", "zero-day", "0-day"],
    },
    {
        "mitre_id": "T1078.004",
        "name": "T1078.004 - Valid Accounts: Cloud Accounts",
        "tactic": "Initial Access / Persistence",
        "platforms": ["AWS", "Azure", "GCP", "SaaS"],
        "description": "Adversaries obtain and abuse credentials of existing cloud accounts, OAuth tokens, or federated identities.",
        "keywords": ["oauth", "oidc", "saml", "golden saml", "token theft", "session hijacking", "stolen credentials", "mfa fatigue"],
    },
    {
        "mitre_id": "T1098.001",
        "name": "T1098.001 - Account Manipulation: Additional Cloud Credentials",
        "tactic": "Persistence",
        "platforms": ["AWS", "Azure", "GCP"],
        "description": "Adversaries add rogue service principal secrets, OAuth applications, or IAM access keys to maintain persistence.",
        "keywords": ["createaccesskey", "addpassword", "rogue oauth", "app registration", "federation backdoor"],
    },
    {
        "mitre_id": "T1567.002",
        "name": "T1567.002 - Exfiltration Over Web Service: Exfiltration to Cloud Storage",
        "tactic": "Exfiltration",
        "platforms": ["AWS", "Azure", "GCP", "Windows", "Linux"],
        "description": "Adversaries exfiltrate stolen data to attacker-controlled cloud storage buckets or object stores using tools like Rclone.",
        "keywords": ["rclone", "mega.nz", "s3 sync", "azcopy", "data exfiltration"],
    },
    {
        "mitre_id": "T1486",
        "name": "T1486 - Data Encrypted for Impact",
        "tactic": "Impact",
        "platforms": ["Windows", "Linux", "ESXi", "Cloud Storage"],
        "description": "Adversaries encrypt files on local, hypervisor (ESXi), or cloud storage systems to extort ransom.",
        "keywords": ["ransomware", "extortion", "encrypted", "esxi", "lockbit", "blackcat", "cl0p"],
    },
]

BASELINE_THREAT_ACTORS: List[Dict[str, Any]] = [
    {
        "name": "APT29",
        "mitre_group_id": "G0016",
        "aliases": ["Midnight Blizzard", "Cozy Bear", "NOBELIUM", "UNC2452", "The Dukes", " Cloaked Ursa"],
        "origin_country": "Russia (SVR)",
        "motivation": "Espionage",
        "description": "Russian Foreign Intelligence Service (SVR) cyber espionage group targeting government, diplomatic, think-tank, and cloud/IT service providers globally. Known for Golden SAML, OAuth app abuse, and stealthy Entra ID / cloud tenant reconnaissance.",
        "techniques": ["T1078.004", "T1087.004", "T1098.001", "T1580", "T1526"],
        "malware_and_tools": ["Cobalt Strike", "Sliver", "WellMess", "SUNBURST", "Mimikatz"],
        "targets": ["Government & Defense", "Cloud & SaaS Providers", "Think Tanks & NGOs", "North America", "Europe"],
    },
    {
        "name": "APT28",
        "mitre_group_id": "G0007",
        "aliases": ["Forest Blizzard", "Fancy Bear", "STRONTIUM", "Sofacy", "Pawn Storm", "Sednit", "Fighting Ursa"],
        "origin_country": "Russia (GRU Unit 26165)",
        "motivation": "Espionage / Military Intelligence",
        "description": "Russian General Staff Main Intelligence Directorate (GRU) threat group exploiting edge routers, webmail/Exchange servers, and cloud identity endpoints.",
        "techniques": ["T1190", "T1078.004", "T1087.004"],
        "malware_and_tools": ["X-Agent", "Headlace", "Impacket", "Mimikatz", "Cobalt Strike"],
        "targets": ["Government & Defense", "Aerospace", "Energy & Critical Infrastructure", "Europe", "North America"],
    },
    {
        "name": "Scattered Spider",
        "mitre_group_id": "G1015",
        "aliases": ["UNC3944", "Octo Tempest", "0ktapus", "Starfraud", "Muddled Libra"],
        "origin_country": "Financial Cybercrime Collective",
        "motivation": "Financial Gain / Extortion / Ransomware",
        "description": "Financially motivated threat group specializing in social engineering, SIM swapping, MFA fatigue, SSO/IdP compromise (Okta/Entra ID), AWS/Azure/GCP cloud infrastructure enumeration, and BlackCat/ALPHV ransomware deployment.",
        "techniques": ["T1078.004", "T1580", "T1619", "T1538", "T1087.004", "T1526", "T1567.002", "T1486"],
        "malware_and_tools": ["BlackCat", "Rclone", "Impacket", "Mimikatz", "ngrok"],
        "targets": ["Telecommunications", "Cloud & SaaS Providers", "Financial Services", "Retail & Hospitality", "North America"],
    },
    {
        "name": "Volt Typhoon",
        "mitre_group_id": "G1017",
        "aliases": ["Bronze Silhouette", "Vanguard Panda", "DEV-0391", "Insidious Taurus"],
        "origin_country": "China",
        "motivation": "Espionage / Pre-Positioning",
        "description": "State-sponsored actor focusing on living-off-the-land (LotL) techniques, SOHO router compromise, edge VPN/firewall zero-day exploitation (Palo Alto PAN-OS, Ivanti, Fortinet), and stealthy credential harvesting.",
        "techniques": ["T1190", "T1078.004", "T1087.004"],
        "malware_and_tools": ["Impacket", "FRP"],
        "targets": ["Energy & Critical Infrastructure", "Telecommunications", "Government & Defense", "North America"],
    },
    {
        "name": "Lazarus Group",
        "mitre_group_id": "G0032",
        "aliases": ["HIDDEN COBRA", "Diamond Sleet", "Jade Sleet", "ZINC", "Guardians of Peace", "Labyrinth Chollima"],
        "origin_country": "North Korea (RGB)",
        "motivation": "Financial Theft & Espionage",
        "description": "DPRK state-sponsored group conducting supply-chain attacks, cryptocurrency/financial heists, and exploitation of exposed enterprise/cloud services (Log4j, TeamCity, GitLab).",
        "techniques": ["T1190", "T1526", "T1078.004"],
        "malware_and_tools": ["Cobalt Strike", "DTrack", "BLINDINGCAN", "Mimikatz"],
        "targets": ["Financial Services", "Cryptocurrency & FinTech", "Software Supply Chain", "Global"],
    },
    {
        "name": "Cl0p",
        "mitre_group_id": "G0092",
        "aliases": ["TA505", "Lace Tempest", "FIN11", "Graceful Spider"],
        "origin_country": "Cybercrime Cartel",
        "motivation": "Financial Extortion",
        "description": "Extortion group known for mass zero-day exploitation of managed file transfer (MFT) and enterprise edge appliances (MOVEit Transfer, GoAnywhere, Accellion, Cleo) to exfiltrate cloud and enterprise data.",
        "techniques": ["T1190", "T1567.002", "T1486"],
        "malware_and_tools": ["Cl0p Ransomware", "FlawedAmmyy", "Cobalt Strike", "SDBbot"],
        "targets": ["Financial Services", "Healthcare", "Government & Defense", "Global"],
    },
]

BASELINE_MALWARE_AND_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "Cobalt Strike",
        "entity_type": "malware",
        "sub_type": "c2-framework",
        "aliases": ["CobaltStrike", "Beacon", "win.cobalt_strike"],
        "is_commodity": True,
        "description": "Commercial adversary simulation and post-exploitation C2 framework (Beacon) widely abused by both APTs and ransomware affiliates.",
        "techniques": ["T1078.004"],
    },
    {
        "name": "QakBot",
        "entity_type": "malware",
        "sub_type": "banking-trojan-loader",
        "aliases": ["Qbot", "QuakBot", "Pinkslipbot", "win.qakbot"],
        "is_commodity": True,
        "description": "Modular banking trojan and initial-access loader used to deploy Cobalt Strike and ransomware payloads; frequently hosts C2 proxies on cloud ASNs.",
        "techniques": ["T1078.004"],
    },
    {
        "name": "Emotet",
        "entity_type": "malware",
        "sub_type": "botnet-loader",
        "aliases": ["Heodo", "Geodo", "win.emotet"],
        "is_commodity": True,
        "description": "Botnet and modular malware loader distributing secondary payloads and operating C2 servers across VPS and cloud hosting providers.",
        "techniques": [],
    },
    {
        "name": "BlackCat",
        "entity_type": "malware",
        "sub_type": "ransomware",
        "aliases": ["ALPHV", "Noberus"],
        "is_commodity": False,
        "description": "Rust-based Ransomware-as-a-Service (RaaS) capable of targeting Windows, Linux, VMware ESXi, and cloud environments.",
        "techniques": ["T1486"],
    },
    {
        "name": "AsyncRAT",
        "entity_type": "malware",
        "sub_type": "rat",
        "aliases": ["AsyncClient", "win.asyncrat"],
        "is_commodity": True,
        "description": "Open-source .NET Remote Access Trojan frequently delivered via cloud storage links and phishing campaigns.",
        "techniques": ["T1619"],
    },
    {
        "name": "Sliver",
        "entity_type": "tool",
        "sub_type": "c2-framework",
        "aliases": ["Sliver C2", "BishopFox Sliver"],
        "is_commodity": True,
        "description": "Open-source cross-platform adversary emulation and C2 framework written in Go, increasingly adopted by APT29 and ransomware groups.",
        "techniques": [],
    },
    {
        "name": "Mimikatz",
        "entity_type": "tool",
        "sub_type": "credential-dumper",
        "aliases": ["sekurlsa"],
        "is_commodity": True,
        "description": "Credential harvesting utility capable of extracting plaintext passwords, hashes, PINs, and Kerberos tickets from memory.",
        "techniques": ["T1078.004"],
    },
    {
        "name": "Impacket",
        "entity_type": "tool",
        "sub_type": "network-protocol-toolkit",
        "aliases": ["secretsdump.py", "wmiexec.py", "psexec.py"],
        "is_commodity": True,
        "description": "Python collection of classes for working with network protocols, widely used for lateral movement and credential dumping.",
        "techniques": ["T1087.004"],
    },
    {
        "name": "Rclone",
        "entity_type": "tool",
        "sub_type": "cloud-storage-sync",
        "aliases": ["rclone.exe"],
        "is_commodity": True,
        "description": "Command-line utility for syncing files to and from cloud storage providers (S3, Azure Blob, GCS, Mega), heavily abused for data exfiltration.",
        "techniques": ["T1619", "T1567.002"],
    },
    {
        "name": "ARTEX",
        "entity_type": "tool",
        "sub_type": "ai-offensive-agent",
        "aliases": ["ARTEX AI", "ARTEX Offensive Agent", "threatbook-artex"],
        "is_commodity": True,
        "description": "Autonomous AI-assisted offensive red-teaming and exploitation agent tracked via real-time ThreatBook C2/scanner telemetry.",
        "techniques": ["T1190", "T1526"],
    },
    {
        "name": "Cyberstrike AI",
        "entity_type": "tool",
        "sub_type": "ai-offensive-agent",
        "aliases": ["Cyberstrike", "CyberStrike", "CyberStrikeAI", "CSAI", "threatbook-csai"],
        "is_commodity": True,
        "description": "Autonomous AI-driven offensive security & exploitation framework (Cyberstrike / CSAI) tracked via real-time ThreatBook C2/scanner telemetry.",
        "techniques": ["T1190", "T1526"],
    },
]

BASELINE_CAMPAIGNS: List[Dict[str, Any]] = [
    {
        "name": "SolarWinds Supply Chain Compromise",
        "aliases": ["SUNBURST Campaign", "Solorigate"],
        "actor": "APT29",
        "description": "Supply-chain compromise of SolarWinds Orion followed by stealthy cloud identity (Entra ID / OAuth / Golden SAML) pivoting.",
        "techniques": ["T1078.004", "T1087.004", "T1098.001", "T1580"],
        "malware": ["SUNBURST", "Cobalt Strike"],
    },
    {
        "name": "Operation MidnightEclipse",
        "aliases": ["PAN-OS GlobalProtect Zero-Day Campaign"],
        "actor": "Volt Typhoon",
        "description": "Mass exploitation of CVE-2024-3400 in Palo Alto Networks PAN-OS GlobalProtect gateways to deploy backdoors and harvest cloud/network credentials.",
        "techniques": ["T1190", "T1552.005"],
        "cves": ["CVE-2024-3400"],
    },
]

# Baseline Canonical Cloud Platforms (Phase 4B.1 P0: Correct cloud platform entity resolution)
# Explicit, correctly typed cloud platforms (identity: cloud-service-provider / container-platform)
BASELINE_CLOUD_PLATFORMS: List[Dict[str, Any]] = [
    {
        "name": "Amazon Web Services",
        "entity_type": "identity",
        "sub_type": "cloud-service-provider",
        "description": "Amazon Web Services (AWS) hyperscale cloud service provider and infrastructure platform.",
        "aliases": ["AWS", "Amazon Cloud", "Amazon Web Services"],
    },
    {
        "name": "Microsoft Azure",
        "entity_type": "identity",
        "sub_type": "cloud-service-provider",
        "description": "Microsoft Azure hyperscale cloud service provider and enterprise identity platform.",
        "aliases": ["Azure", "Microsoft Cloud", "MS Azure"],
    },
    {
        "name": "Google Cloud Platform",
        "entity_type": "identity",
        "sub_type": "cloud-service-provider",
        "description": "Google Cloud Platform (GCP) hyperscale cloud service provider and analytics infrastructure.",
        "aliases": ["GCP", "Google Cloud", "Google Cloud Platform"],
    },
    {
        "name": "Kubernetes",
        "entity_type": "identity",
        "sub_type": "container-platform",
        "description": "Kubernetes open-source container orchestration and workload execution platform.",
        "aliases": ["K8s", "Kubernetes Container Platform"],
    },
]


def seed_doctrinal_knowledge_base(db: CTIGraphDB) -> Dict[str, int]:
    """
    Populate the SQLite graph with canonical MITRE ATT&CK techniques, Threat Actors,
    Malware, Tools, Campaigns, Target Sectors/Regions, and their authoritative edges.
    """
    counts = {"techniques": 0, "actors": 0, "malware_tools": 0, "campaigns": 0, "relationships": 0}

    # 1. Seed Attack Patterns (MITRE ATT&CK)
    tech_id_map: Dict[str, str] = {}
    for tech in BASELINE_ATTACK_PATTERNS:
        eid, is_new = db.upsert_entity(
            entity_type="attack-pattern",
            canonical_name=tech["name"],
            source_id="mitre-attack",
            sub_type=tech["tactic"],
            description=tech["description"],
            attributes={
                "mitre_id": tech["mitre_id"],
                "tactic": tech["tactic"],
                "platforms": tech["platforms"],
                "keywords": tech["keywords"],
            },
            aliases=[tech["mitre_id"], tech["name"].split(" - ", 1)[-1]],
        )
        tech_id_map[tech["mitre_id"]] = eid
        if is_new:
            counts["techniques"] += 1

    # 2. Seed Malware & Tools
    mw_id_map: Dict[str, str] = {}
    for item in BASELINE_MALWARE_AND_TOOLS:
        eid, is_new = db.upsert_entity(
            entity_type=item["entity_type"],
            canonical_name=item["name"],
            source_id="mitre-attack",
            sub_type=item["sub_type"],
            description=item["description"],
            attributes={"is_commodity": item["is_commodity"]},
            aliases=item["aliases"],
        )
        mw_id_map[item["name"].lower()] = eid
        if is_new:
            counts["malware_tools"] += 1

        for tid in item.get("techniques", []):
            target_tech_id = tech_id_map.get(tid)
            if target_tech_id:
                _, r_new = db.upsert_relationship(
                    source_id=eid,
                    relationship_type="USES_TECHNIQUE",
                    target_id=target_tech_id,
                    evidence_source_id="mitre-attack",
                    epistemic_claim="CONFIRMED",
                    evidence_snippet=f"MITRE ATT&CK software mapping: {item['name']} implements technique {tid}.",
                    evidence_grade=5,
                )
                if r_new:
                    counts["relationships"] += 1

    # 3. Seed Threat Actors & Relationships
    actor_id_map: Dict[str, str] = {}
    for actor in BASELINE_THREAT_ACTORS:
        aid, is_new = db.upsert_entity(
            entity_type="threat-actor",
            canonical_name=actor["name"],
            source_id="mitre-attack",
            sub_type="intrusion-set",
            description=actor["description"],
            attributes={
                "mitre_group_id": actor["mitre_group_id"],
                "origin_country": actor["origin_country"],
                "motivation": actor["motivation"],
            },
            aliases=list(actor["aliases"]) + [actor["mitre_group_id"]],
        )
        actor_id_map[actor["name"]] = aid
        if is_new:
            counts["actors"] += 1

        # Link Actor -> USES_TECHNIQUE -> Attack Pattern
        for tid in actor.get("techniques", []):
            target_tech_id = tech_id_map.get(tid)
            if target_tech_id:
                _, r_new = db.upsert_relationship(
                    source_id=aid,
                    relationship_type="USES_TECHNIQUE",
                    target_id=target_tech_id,
                    evidence_source_id="mitre-attack",
                    epistemic_claim="CONFIRMED",
                    evidence_snippet=f"MITRE ATT&CK Group {actor['mitre_group_id']} ({actor['name']}) is documented using {tid}.",
                    evidence_grade=5,
                )
                if r_new:
                    counts["relationships"] += 1

        # Link Actor -> USES -> Malware / Tool
        for mw_name in actor.get("malware_and_tools", []):
            mw_eid = mw_id_map.get(mw_name.lower())
            if not mw_eid:
                mw_eid, _ = db.upsert_entity(
                    entity_type="malware",
                    canonical_name=mw_name,
                    source_id="mitre-attack",
                    sub_type="malware",
                    description=f"Malware family associated with {actor['name']}.",
                )
                mw_id_map[mw_name.lower()] = mw_eid

            _, r_new = db.upsert_relationship(
                source_id=aid,
                relationship_type="USES",
                target_id=mw_eid,
                evidence_source_id="mitre-attack",
                epistemic_claim="CONFIRMED",
                evidence_snippet=f"MITRE ATT&CK & MISP Galaxy document {actor['name']} using {mw_name}.",
                evidence_grade=5,
            )
            if r_new:
                counts["relationships"] += 1

        # Link Actor -> TARGETS -> Identity (Sector / Geography)
        for target_name in actor.get("targets", []):
            sub = "region" if target_name in ("North America", "Europe", "East Asia", "Middle East", "Global") else "sector"
            id_eid, _ = db.upsert_entity(
                entity_type="identity",
                canonical_name=target_name,
                source_id="misp-galaxy",
                sub_type=sub,
                description=f"Targeted {sub}: {target_name}",
            )
            _, r_new = db.upsert_relationship(
                source_id=aid,
                relationship_type="TARGETS",
                target_id=id_eid,
                evidence_source_id="misp-galaxy",
                epistemic_claim="CONFIRMED",
                evidence_snippet=f"Adversary profile for {actor['name']} lists {target_name} as a primary target {sub}.",
                evidence_grade=4,
            )
            if r_new:
                counts["relationships"] += 1

    # 4. Seed Named Campaigns
    for camp in BASELINE_CAMPAIGNS:
        cid, is_new = db.upsert_entity(
            entity_type="campaign",
            canonical_name=camp["name"],
            source_id="mitre-attack",
            sub_type="intrusion-campaign",
            description=camp["description"],
            aliases=camp.get("aliases", []),
        )
        if is_new:
            counts["campaigns"] += 1

        aid = actor_id_map.get(camp.get("actor", ""))
        if aid:
            db.upsert_relationship(
                source_id=cid,
                relationship_type="ATTRIBUTED_TO",
                target_id=aid,
                evidence_source_id="mitre-attack",
                epistemic_claim="CONFIRMED",
                evidence_snippet=f"Campaign '{camp['name']}' is attributed to {camp['actor']}.",
                evidence_grade=5,
            )
        for tid in camp.get("techniques", []):
            if tid in tech_id_map:
                db.upsert_relationship(
                    source_id=cid,
                    relationship_type="USES_TECHNIQUE",
                    target_id=tech_id_map[tid],
                    evidence_source_id="mitre-attack",
                    epistemic_claim="CONFIRMED",
                    evidence_snippet=f"Campaign '{camp['name']}' utilized technique {tid}.",
                    evidence_grade=5,
                )

    # 5. Seed Canonical Cloud Platforms (identity: cloud-service-provider / container-platform)
    db.register_source(
        source_id="cloud-knowledge-base",
        name="CloudSentinel Doctrinal Cloud Platform Catalog",
        admiralty_reliability="B",
        source_type="knowledge-base",
        url="",
        reliability_rationale="Curated reference definitions for AWS, Azure, GCP, and Kubernetes platform entities.",
    )
    for plat in BASELINE_CLOUD_PLATFORMS:
        db.upsert_entity(
            entity_type=plat["entity_type"],
            canonical_name=plat["name"],
            source_id="cloud-knowledge-base",
            sub_type=plat["sub_type"],
            description=plat["description"],
            aliases=plat["aliases"],
        )

    return counts


def sync_misp_galaxy_online(
    db: CTIGraphDB, http_client: CachedHttpClient, max_clusters: int = 120
) -> Tuple[int, Optional[str]]:
    """
    Optionally fetch the official MISP Galaxy Threat Actor JSON cluster to enrich
    actor synonyms and country/motivation metadata (cached for 14 days).
    """
    try:
        status, body, _ = http_client.get_cached_or_fetch(
            MISP_GALAXY_THREAT_ACTOR_URL, ttl_seconds=14 * 86400
        )
        if status != 200:
            return 0, f"MISP Galaxy HTTP {status}"
        data = json.loads(body)
        values = data.get("values", [])
        added = 0
        for item in values[:max_clusters]:
            val_name = str(item.get("value", "")).strip()
            if not val_name:
                continue
            desc = str(item.get("description", "")).strip()
            meta = item.get("meta") or {}
            synonyms = meta.get("synonyms") or []
            country = meta.get("country") or ""
            motivation = ", ".join(meta.get("cfr-suspected-victims") or [])

            _, is_new = db.upsert_entity(
                entity_type="threat-actor",
                canonical_name=val_name,
                source_id="misp-galaxy",
                sub_type="intrusion-set",
                description=desc[:600],
                attributes={"origin_country": country, "targeted_regions": motivation},
                aliases=synonyms,
            )
            if is_new:
                added += 1
        return added, None
    except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        return 0, f"MISP Galaxy sync note: {exc}"


def _extract_mitre_external_id(obj: Dict[str, Any]) -> str:
    """Return the first `mitre-attack` external_id from a STIX 2.1 SDO."""
    for ref in obj.get("external_references") or []:
        if not isinstance(ref, dict):
            continue
        if str(ref.get("source_name") or "").strip().lower() == "mitre-attack":
            eid = str(ref.get("external_id") or "").strip()
            if eid:
                return eid
    return ""


def _upsert_actor_tool_link(
    db: CTIGraphDB,
    *,
    actor_name: str,
    tool_name: str,
    source_id: str,
    snippet: str,
    tool_type: str = "malware",
    tool_aliases: Optional[List[str]] = None,
    tool_description: str = "",
    tool_attributes: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, bool]:
    """Upsert a malware/tool entity and link `threat-actor -[USES]-> malware/tool`."""
    actor_id, _ = db.upsert_entity(
        entity_type="threat-actor",
        canonical_name=actor_name,
        source_id=source_id,
        sub_type="intrusion-set",
    )
    tool_id, tool_is_new = db.upsert_entity(
        entity_type=tool_type,
        canonical_name=tool_name,
        source_id=source_id,
        sub_type=tool_type,
        description=tool_description[:600],
        attributes=tool_attributes or {},
        aliases=tool_aliases or [],
    )
    _, rel_is_new = db.upsert_relationship(
        source_id=actor_id,
        relationship_type="USES",
        target_id=tool_id,
        evidence_source_id=source_id,
        epistemic_claim="REPORTED",
        evidence_snippet=snippet,
        evidence_grade=4,
    )
    return bool(tool_is_new), bool(rel_is_new)


def sync_mitre_attack_stix_online(
    db: CTIGraphDB,
    http_client: CachedHttpClient,
    *,
    max_objects: int = 4000,
    ttl_seconds: int = 14 * 86400,
) -> Tuple[Dict[str, int], Optional[str]]:
    """
    Synchronize official MITRE ATT&CK Enterprise STIX 2.1 objects (actors, software,
    attack-patterns, campaigns, and authoritative USES/ATTRIBUTED_TO edges).
    """
    counts: Dict[str, int] = {
        "actors": 0,
        "software": 0,
        "techniques": 0,
        "campaigns": 0,
        "relationships": 0,
    }
    try:
        try:
            status, body, _ = http_client.get_cached_or_fetch(
                MITRE_ATTACK_ENTERPRISE_STIX_URL,
                headers={"Accept": "application/json"},
                ttl_seconds=ttl_seconds,
                source_id="mitre-attack",
                max_response_bytes=80 * 1024 * 1024,
            )
        except TypeError:
            status, body, _ = http_client.get_cached_or_fetch(
                MITRE_ATTACK_ENTERPRISE_STIX_URL,
                headers={"Accept": "application/json"},
                ttl_seconds=ttl_seconds,
                source_id="mitre-attack",
            )
        if status != 200 or not body:
            return counts, f"MITRE ATT&CK STIX HTTP {status}"
        bundle = json.loads(body)
        raw_objects = bundle.get("objects") or []
        stix_to_entity: Dict[str, Tuple[str, str]] = {}
        relationships: List[Dict[str, Any]] = []

        processed = 0
        for obj in raw_objects:
            if not isinstance(obj, dict):
                continue
            if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue
            otype = str(obj.get("type") or "").strip().lower()
            stix_id = str(obj.get("id") or "").strip()
            if otype == "relationship":
                relationships.append(obj)
                continue
            if processed >= max_objects:
                continue
            name = str(obj.get("name") or "").strip()
            if not name or not stix_id:
                continue

            desc = str(obj.get("description") or "").strip()[:600]
            ext_id = _extract_mitre_external_id(obj)

            if otype == "intrusion-set":
                eid, is_new = db.upsert_entity(
                    entity_type="threat-actor",
                    canonical_name=name,
                    source_id="mitre-attack",
                    sub_type="intrusion-set",
                    description=desc,
                    aliases=list(obj.get("aliases") or []),
                    attributes={"mitre_group_id": ext_id} if ext_id else {},
                )
                stix_to_entity[stix_id] = (eid, "threat-actor")
                if is_new:
                    counts["actors"] += 1
                processed += 1

            elif otype in ("malware", "tool"):
                eid, is_new = db.upsert_entity(
                    entity_type=otype,
                    canonical_name=name,
                    source_id="mitre-attack",
                    sub_type=otype,
                    description=desc,
                    aliases=list(obj.get("x_mitre_aliases") or obj.get("aliases") or []),
                    attributes={"mitre_software_id": ext_id} if ext_id else {},
                )
                stix_to_entity[stix_id] = (eid, otype)
                if is_new:
                    counts["software"] += 1
                processed += 1

            elif otype == "attack-pattern":
                tactics = [
                    str(p.get("phase_name") or "").strip()
                    for p in (obj.get("kill_chain_phases") or [])
                    if isinstance(p, dict) and p.get("phase_name")
                ]
                cname = f"{ext_id} - {name}" if ext_id else name
                eid, is_new = db.upsert_entity(
                    entity_type="attack-pattern",
                    canonical_name=cname,
                    source_id="mitre-attack",
                    sub_type=tactics[0] if tactics else "attack-pattern",
                    description=desc,
                    attributes={
                        "mitre_id": ext_id,
                        "tactics": tactics,
                        "platforms": list(obj.get("x_mitre_platforms") or []),
                    },
                )
                stix_to_entity[stix_id] = (eid, "attack-pattern")
                if is_new:
                    counts["techniques"] += 1
                processed += 1

            elif otype == "campaign":
                eid, is_new = db.upsert_entity(
                    entity_type="campaign",
                    canonical_name=name,
                    source_id="mitre-attack",
                    sub_type="campaign",
                    description=desc,
                    aliases=list(obj.get("aliases") or []),
                    attributes={
                        "mitre_campaign_id": ext_id,
                        "first_seen": obj.get("first_seen"),
                        "last_seen": obj.get("last_seen"),
                    },
                )
                stix_to_entity[stix_id] = (eid, "campaign")
                if is_new:
                    counts["campaigns"] += 1
                processed += 1

        for rel in relationships:
            src_ref = str(rel.get("source_ref") or "").strip()
            tgt_ref = str(rel.get("target_ref") or "").strip()
            if src_ref not in stix_to_entity or tgt_ref not in stix_to_entity:
                continue
            src_id, _ = stix_to_entity[src_ref]
            tgt_id, tgt_type = stix_to_entity[tgt_ref]
            rtype_raw = str(rel.get("relationship_type") or "").strip().lower()
            if rtype_raw == "uses":
                edge_type = "USES_TECHNIQUE" if tgt_type == "attack-pattern" else "USES"
            elif rtype_raw == "attributed-to":
                edge_type = "ATTRIBUTED_TO"
            else:
                continue
            snippet = str(rel.get("description") or f"MITRE ATT&CK STIX {rtype_raw} relationship.").strip()[:400]
            _, rel_new = db.upsert_relationship(
                source_id=src_id,
                relationship_type=edge_type,
                target_id=tgt_id,
                evidence_source_id="mitre-attack",
                epistemic_claim="CONFIRMED",
                evidence_snippet=snippet,
                evidence_grade=5,
            )
            if rel_new:
                counts["relationships"] += 1

        return counts, None
    except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        return counts, f"MITRE ATT&CK STIX sync note: {exc}"


def sync_malpedia_online(
    db: CTIGraphDB,
    http_client: CachedHttpClient,
    *,
    max_families: int = 400,
    ttl_seconds: int = 14 * 86400,
) -> Tuple[Dict[str, int], Optional[str]]:
    """
    Sync Fraunhofer FKIE Malpedia cluster (malware families, aliases, and actor attribution).
    Lazily registers `malpedia` source to preserve `DEFAULT_SOURCES == 24`.
    """
    counts: Dict[str, int] = {"families": 0, "actors": 0, "relationships": 0}
    try:
        status, body, _ = http_client.get_cached_or_fetch(
            MALPEDIA_GALAXY_URL,
            headers={"Accept": "application/json"},
            ttl_seconds=ttl_seconds,
            source_id="malpedia",
        )
        if status != 200 or not body:
            return counts, f"Malpedia Galaxy HTTP {status}"

        sid = db.register_source(
            source_id="malpedia",
            name="Fraunhofer FKIE Malpedia (MISP Galaxy)",
            admiralty_reliability="A",
            source_type="knowledge-base",
            url="https://malpedia.caad.fkie.fraunhofer.de",
            reliability_rationale=(
                "Curated malware family encyclopedia mapping canonical names, aliases, "
                "threat actor attributions, and technical references."
            ),
        )
        data = json.loads(body)
        seen_actors: set[str] = set()
        for item in (data.get("values") or [])[:max_families]:
            if not isinstance(item, dict):
                continue
            fam_name = str(item.get("value") or "").strip()
            if not fam_name:
                continue
            desc = str(item.get("description") or "").strip()[:600]
            meta = item.get("meta") or {}
            synonyms = [str(s).strip() for s in (meta.get("synonyms") or []) if str(s).strip()]
            refs = [str(r).strip() for r in (meta.get("refs") or []) if str(r).strip()][:5]
            mw_id, mw_new = db.upsert_entity(
                entity_type="malware",
                canonical_name=fam_name,
                source_id=sid,
                sub_type="malware",
                description=desc or f"Malpedia tracked malware family: {fam_name}",
                aliases=synonyms,
                attributes={"malpedia_refs": refs, "intel_domains": ["network"]},
            )
            if mw_new:
                counts["families"] += 1

            for raw_actor in meta.get("attribution") or []:
                actor_name = str(raw_actor or "").strip()
                if not actor_name:
                    continue
                act_id, act_new = db.upsert_entity(
                    entity_type="threat-actor",
                    canonical_name=actor_name,
                    source_id=sid,
                    sub_type="intrusion-set",
                )
                if act_new or actor_name not in seen_actors:
                    if act_new:
                        counts["actors"] += 1
                    seen_actors.add(actor_name)
                _, rel_new = db.upsert_relationship(
                    source_id=act_id,
                    relationship_type="USES",
                    target_id=mw_id,
                    evidence_source_id=sid,
                    epistemic_claim="REPORTED",
                    evidence_snippet=f"Malpedia attributes malware family '{fam_name}' to {actor_name}.",
                    evidence_grade=4,
                )
                if rel_new:
                    counts["relationships"] += 1

        return counts, None
    except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        return counts, f"Malpedia sync note: {exc}"


def sync_etda_threat_groups_online(
    db: CTIGraphDB,
    http_client: CachedHttpClient,
    *,
    max_groups: int = 300,
    ttl_seconds: int = 14 * 86400,
) -> Tuple[Dict[str, int], Optional[str]]:
    """
    Sync ETDA / ThaiCERT Threat Group Cards for canonical actor aliases, sectors,
    country origins, and actor -> malware tool relationships.
    """
    counts: Dict[str, int] = {"actors": 0, "tools": 0, "relationships": 0}
    try:
        status, body, _ = http_client.get_cached_or_fetch(
            ETDA_THREAT_GROUPS_URL,
            headers={"Accept": "application/json"},
            ttl_seconds=ttl_seconds,
            source_id="etda-threat-groups",
        )
        if status != 200 or not body:
            return counts, f"ETDA Threat Groups HTTP {status}"

        sid = db.register_source(
            source_id="etda-threat-groups",
            name="ETDA / ThaiCERT Threat Group Cards",
            admiralty_reliability="B",
            source_type="knowledge-base",
            url="https://apt.etda.or.th",
            reliability_rationale=(
                "Comprehensive threat actor encyclopedia normalizing cross-vendor APT aliases, "
                "motivation, targeted sectors, and malware tooling."
            ),
        )
        parsed = json.loads(body)
        cards = parsed.get("values") if isinstance(parsed, dict) else parsed
        if not isinstance(cards, list):
            return counts, "ETDA Threat Groups: unexpected JSON schema"

        for card in cards[:max_groups]:
            if not isinstance(card, dict):
                continue
            actor_name = str(card.get("actor") or card.get("value") or "").strip()
            if not actor_name:
                continue
            aliases: List[str] = []
            for entry in card.get("names") or []:
                if isinstance(entry, dict) and entry.get("name"):
                    aliases.append(str(entry["name"]).strip())
                elif isinstance(entry, str) and entry.strip():
                    aliases.append(entry.strip())

            countries = card.get("country") or []
            if isinstance(countries, str):
                countries = [countries]
            sectors = card.get("sectors") or []
            motivations = card.get("motivation") or []
            desc = str(card.get("description") or "").strip()[:600]

            _, act_new = db.upsert_entity(
                entity_type="threat-actor",
                canonical_name=actor_name,
                source_id=sid,
                sub_type="intrusion-set",
                description=desc,
                aliases=aliases,
                attributes={
                    "origin_country": ", ".join(str(c) for c in countries if c),
                    "motivation": motivations,
                    "targeted_sectors": sectors,
                    "intel_domains": ["network"],
                },
            )
            if act_new:
                counts["actors"] += 1

            for raw_tool in (card.get("tools") or [])[:15]:
                t_name = str(raw_tool or "").strip()
                if not t_name:
                    continue
                tool_new, rel_new = _upsert_actor_tool_link(
                    db,
                    actor_name=actor_name,
                    tool_name=t_name,
                    source_id=sid,
                    snippet=f"ETDA Threat Group Card documents '{actor_name}' using '{t_name}'.",
                    tool_type="malware",
                    tool_description=f"Malware/tool linked to {actor_name} in ETDA Threat Group Cards.",
                    tool_attributes={"intel_domains": ["network"]},
                )
                if tool_new:
                    counts["tools"] += 1
                if rel_new:
                    counts["relationships"] += 1

        return counts, None
    except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        return counts, f"ETDA Threat Groups sync note: {exc}"


def match_known_entities_in_text(
    db: CTIGraphDB, text: str
) -> List[Dict[str, str]]:
    """
    Scan text for known Threat Actors, Malware families, Tools, Campaigns,
    and Target Sectors registered in `entity_aliases`.
    Phase 2B.1 Guardrail:
      - Ignore auto-registered legacy aliases (`is_auto_registered = 1`).
      - Ignore ambiguous aliases (`is_ambiguous = 1` or any `alias_norm` mapping to
        multiple distinct `entity_id`s) so ambiguous aliases never produce arbitrary
        entity matches.
    Returns list of matched entity dicts `{entity_id, entity_type, canonical_name, matched_alias}`.
    """
    if not text:
        return []
    lowered = text.lower()
    rows = db.conn.execute(
        """
        SELECT
            a.alias_norm,
            a.alias_display,
            a.is_ambiguous,
            a.is_auto_registered,
            e.id AS entity_id,
            e.entity_type,
            e.canonical_name
        FROM entity_aliases a
        JOIN entities e ON a.entity_id = e.id
        WHERE e.entity_type IN ('threat-actor', 'malware', 'tool', 'campaign', 'identity')
          AND LENGTH(a.alias_norm) >= 4
          AND COALESCE(a.is_auto_registered, 0) = 0
        """
    ).fetchall()

    # Group by alias_norm to guarantee any alias shared across >1 entity_id is skipped
    alias_to_entities: Dict[str, set[str]] = {}
    for r in rows:
        anorm = str(r["alias_norm"])
        alias_to_entities.setdefault(anorm, set()).add(str(r["entity_id"]))

    matched: Dict[str, Dict[str, str]] = {}
    for r in rows:
        alias_norm = str(r["alias_norm"])
        if int(r["is_ambiguous"] or 0) == 1 or len(alias_to_entities.get(alias_norm, set())) > 1:
            continue
        if alias_norm not in lowered:
            continue
        # Ensure word-boundary match so short aliases don't match inside words
        pattern = r"(?<![a-z0-9])" + re.escape(alias_norm) + r"(?![a-z0-9])"
        if not re.search(pattern, lowered):
            continue

        # Phase 4B.1.2 Guardrail: Generic dictionary words / technical terms (beacon, zinc)
        # must not match in free-form text without proximate contextual domain indicators
        # within a local token window (+/- 120 chars) around an occurrence of the alias.
        if is_generic_or_dictionary_term(alias_norm):
            etype = str(r["entity_type"])
            has_local_context = False
            for m in re.finditer(pattern, lowered):
                w_start = max(0, m.start() - 120)
                w_end = min(len(lowered), m.end() + 120)
                local_window = lowered[w_start:w_end]

                # Benign qualifier negation (e.g. "iot status beacon", "web beacon", "bluetooth beacon", "monitoring agent")
                if any(
                    b in local_window
                    for b in (
                        "iot",
                        "status beacon",
                        "bluetooth",
                        "web beacon",
                        "monitoring agent",
                        "sensor beacon",
                        "telemetry beacon",
                    )
                ):
                    continue

                if etype == "threat-actor" and any(
                    k in local_window
                    for k in (
                        "threat actor",
                        "intrusion set",
                        "apt",
                        "lazarus",
                        "espionage",
                        "dprk",
                    )
                ):
                    has_local_context = True
                    break
                elif etype in ("malware", "tool") and any(
                    k in local_window
                    for k in (
                        "cobalt strike",
                        "c2",
                        "c&c",
                        "command and control",
                        "command-and-control",
                        "malware implant",
                        "c2 beacon",
                        "payload delivery",
                    )
                ):
                    has_local_context = True
                    break

            if not has_local_context:
                continue

        eid = str(r["entity_id"])
        if eid not in matched:
            matched[eid] = {
                "entity_id": eid,
                "entity_type": str(r["entity_type"]),
                "canonical_name": str(r["canonical_name"]),
                "matched_alias": str(r["alias_display"]),
            }
    return list(matched.values())
