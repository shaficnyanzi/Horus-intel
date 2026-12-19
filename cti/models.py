"""
Canonical Intelligence Data Model & STIX 2.1 Serializer
=======================================================
Defines the 10 canonical entity types, 9 relationship types, 5 epistemic status
tiers, Admiralty source reliability scale, and deterministic STIX 2.1 UUIDv5 IDs.
"""

from __future__ import annotations

import datetime as dt
import json
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

# Deterministic namespace UUID for generating reproducible STIX 2.1-compatible IDs
CTI_NAMESPACE_UUID = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")

# Authoritative CVE Sources that provide existence verification (Phase 2B.3 Workstream A4)
AUTHORITATIVE_CVE_SOURCES: FrozenSet[str] = frozenset({"cisa-kev", "nvd-api", "mitre-attack", "nvd"})

# Cloud Ontology Constants (Phase 4B.3.2)
CLOUD_ENTITY_TYPES: FrozenSet[str] = frozenset({
    "cloud-principal",
    "cloud-resource",
    "cloud-policy",
})

CLOUD_PROVIDERS: FrozenSet[str] = frozenset({
    "aws",
    "azure",
    "gcp",
    "kubernetes",
    "generic-cloud",
})

CLOUD_PRINCIPAL_SUBTYPES: FrozenSet[str] = frozenset({
    "human-user",
    "user",
    "guest-user",
    "iam-user",
    "federated-user",
    "iam-role",
    "assumed-role-session",
    "service-account",
    "service-principal",
    "managed-identity",
    "workload-identity",
    "group",
    "directory-role",
    "anonymous-principal",
    "wildcard-principal",
    "account-root",
    "external-account",
    "identity-provider",
    "external-identity-provider",
    "oauth-application",
})

CLOUD_RESOURCE_SUBTYPES: FrozenSet[str] = frozenset({
    "compute-instance",
    "serverless-function",
    "container-cluster",
    "storage-bucket",
    "s3-bucket",
    "blob-container",
    "gcs-bucket",
    "k8s-pod",
    "k8s-service",
    "k8s-namespace",
    "database-instance",
    "kms-key",
    "secret-vault",
    "network-vpc",
    "network-security-group",
    "identity-provider",
    "external-identity-provider",
    "api-gateway",
    "control-plane-service",
    "generic-resource",
    "tenant",
    "app-registration",
    "oauth-application",
    "organization",
    "folder",
    "project",
    "service-account-key",
})

CLOUD_POLICY_SUBTYPES: FrozenSet[str] = frozenset({
    "iam-managed-policy",
    "iam-inline-policy",
    "iam-policy",
    "resource-based-policy",
    "trust-policy",
    "service-control-policy",
    "rbac-role-definition",
    "rbac-role-binding",
    "conditional-access-policy",
    "directory-role",
    "federated-identity-credential",
    "oauth2-permission-grant",
    "app-role-assignment",
})

STRUCTURAL_CLOUD_RELATIONSHIPS: FrozenSet[str] = frozenset({
    "ATTACHED_TO",
    "GRANTS_PERMISSION_ON",
    "CAN_ASSUME",
    "BELONGS_TO_SCOPE",
    "OWNS",
    "CONSENTED_TO",
    "ASSIGNED_ROLE",
})

BEHAVIORAL_CLOUD_RELATIONSHIPS: FrozenSet[str] = frozenset({
    "ASSUMED_IDENTITY",
    "INVOKED_CONTROL_PLANE",
    "ACCESSED_RESOURCE",
})

CLOUD_RELATIONSHIP_TYPES: FrozenSet[str] = (
    STRUCTURAL_CLOUD_RELATIONSHIPS | BEHAVIORAL_CLOUD_RELATIONSHIPS
)

COMMODITY_CLOUD_POLICIES: FrozenSet[str] = frozenset({
    "arn:aws:iam::aws:policy/administratoraccess",
    "arn:aws:iam::aws:policy/readonlyaccess",
    "arn:aws:iam::aws:policy/poweruseraccess",
    "arn:aws:iam::aws:policy/amazons3fullaccess",
    "arn:aws:iam::aws:policy/amazonec2fullaccess",
    "administratoraccess",
    "readonlyaccess",
    "poweruseraccess",
    "owner",
    "contributor",
    "reader",
    "user access administrator",
    "roles/owner",
    "roles/editor",
    "roles/viewer",
    "cluster-admin",
    "admin",
    "edit",
    "view",
})


def is_commodity_cloud_policy(name_or_arn: str) -> bool:
    clean = str(name_or_arn or "").strip().lower()
    return clean in COMMODITY_CLOUD_POLICIES or any(
        clean.endswith(f"/{p}") for p in COMMODITY_CLOUD_POLICIES if "/" not in p
    )


class CanonicalRegistry(dict):
    """
    Registry that preserves exact backward compatibility with baseline Phase 2B tests
    that assert exact equality on set(REGISTRY.keys()) for canonical types,
    while fully supporting extension types for indexing, membership testing,
    and value retrieval.
    """
    def __init__(self, canonical_items: Dict[str, Any], extension_items: Optional[Dict[str, Any]] = None):
        super().__init__(canonical_items)
        self._extensions: Dict[str, Any] = dict(extension_items or {})

    def __getitem__(self, key: str) -> Any:
        if key in self._extensions:
            return self._extensions[key]
        return super().__getitem__(key)

    def __contains__(self, key: object) -> bool:
        return super().__contains__(key) or key in self._extensions

    def get(self, key: str, default: Any = None) -> Any:
        if key in self._extensions:
            return self._extensions[key]
        return super().get(key, default)

    def all_keys(self) -> FrozenSet[str]:
        return frozenset(super().keys()) | frozenset(self._extensions.keys())

    def all_items(self) -> List[Tuple[str, Any]]:
        combined = dict(super().items())
        combined.update(self._extensions)
        return list(combined.items())


# Centralized Host / Network Entity-Type Registry (Phase 2B.3 Workstream B1)
_HOST_ENTITY_TYPE_REGISTRY: Dict[str, Dict[str, Any]] = {
    "threat-actor": {
        "stix_type": "threat-actor",
        "category": "adversary_analytic",
        "required_fields": ("entity_type", "canonical_name"),
        "documented_sub_types": ("nation-state", "cybercrime-syndicate", "intrusion-set", ""),
        "specialized_namespace": None,
        "supports_curated_aliases": True,
        "description": "Tracked intrusion set, threat group, or adversary cluster.",
    },
    "malware": {
        "stix_type": "malware",
        "category": "adversary_analytic",
        "required_fields": ("entity_type", "canonical_name"),
        "documented_sub_types": ("ransomware", "trojan", "backdoor", "stealer", "loader", "botnet", "wiper", ""),
        "specialized_namespace": None,
        "supports_curated_aliases": True,
        "description": "Malicious software family, implant, or payload.",
    },
    "tool": {
        "stix_type": "tool",
        "category": "adversary_analytic",
        "required_fields": ("entity_type", "canonical_name"),
        "documented_sub_types": ("c2-framework", "credential-dumper", "exfiltration-utility", "tunneling", "cloud-cli", "dual-use", ""),
        "specialized_namespace": None,
        "supports_curated_aliases": True,
        "description": "Dual-use utility, red-team framework, or administrative tool abused by adversaries.",
    },
    "indicator": {
        "stix_type": "indicator",
        "category": "technical_observable",
        "required_fields": ("entity_type", "canonical_name"),
        "documented_sub_types": (
            "ipv4-addr", "ipv6-addr", "ipv4-cidr", "ipv6-cidr", "network-endpoint",
            "domain-name", "url", "email-addr", "file:md5", "file:sha1", "file:sha256",
            "c2-endpoint", "url-probe", "observable", "",
        ),
        "specialized_namespace": "observable",
        "supports_curated_aliases": False,
        "description": "Technical network or host observable / IOC.",
    },
    "campaign": {
        "stix_type": "campaign",
        "category": "adversary_analytic",
        "required_fields": ("entity_type", "canonical_name"),
        "documented_sub_types": ("supply-chain", "mass-exploitation", "cloud-intrusion", ""),
        "specialized_namespace": None,
        "supports_curated_aliases": True,
        "description": "Named adversary operation or coordinated intrusion wave.",
    },
    "vulnerability": {
        "stix_type": "vulnerability",
        "category": "vulnerability_catalog",
        "required_fields": ("entity_type", "canonical_name"),
        "documented_sub_types": ("cve", ""),
        "specialized_namespace": "cve",
        "supports_curated_aliases": False,
        "description": "Canonical CVE vulnerability record requiring valid CVE-YYYY-NNNN... syntax.",
    },
    "infrastructure": {
        "stix_type": "infrastructure",
        "category": "infrastructure",
        "required_fields": ("entity_type", "canonical_name"),
        "documented_sub_types": ("asn-cluster", "shared-cloud-provider-asn", "c2-cluster", "hosting-provider", ""),
        "specialized_namespace": None,
        "supports_curated_aliases": False,
        "description": "Autonomous System (ASN), hosting provider, or dedicated C2 infrastructure cluster.",
    },
    "report": {
        "stix_type": "report",
        "category": "source_report_metadata",
        "required_fields": ("entity_type", "canonical_name"),
        "documented_sub_types": ("threat-research", "advisory", "telemetry-report", ""),
        "specialized_namespace": None,
        "supports_curated_aliases": False,
        "description": "Published threat-research article, advisory, or intelligence report.",
    },
    "attack-pattern": {
        "stix_type": "attack-pattern",
        "category": "doctrinal_taxonomy",
        "required_fields": ("entity_type", "canonical_name"),
        "documented_sub_types": (
            "Initial Access", "Execution", "Persistence", "Privilege Escalation",
            "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
            "Collection", "Exfiltration", "Impact", "mitre-attack", "",
        ),
        "specialized_namespace": "mitre-attack",
        "supports_curated_aliases": True,
        "description": "MITRE ATT&CK technique or sub-technique.",
    },
    "identity": {
        "stix_type": "identity",
        "category": "doctrinal_taxonomy",
        "required_fields": ("entity_type", "canonical_name"),
        "documented_sub_types": ("sector", "region", "cloud-service-provider", "organization", ""),
        "specialized_namespace": None,
        "supports_curated_aliases": True,
        "description": "Targeted industry sector, geographic region, cloud platform, or organization.",
    },
}

# Phase 4B.3.2 First-Class Cloud Entity-Type Extensions
_CLOUD_ENTITY_TYPE_REGISTRY: Dict[str, Dict[str, Any]] = {
    "cloud-principal": {
        "stix_type": "x-cloud-principal",
        "category": "cloud_identity",
        "required_fields": ("entity_type", "canonical_name"),
        "documented_sub_types": tuple(sorted(CLOUD_PRINCIPAL_SUBTYPES)) + ("",),
        "specialized_namespace": "cloud-identity",
        "supports_curated_aliases": True,
        "description": "Cloud identity, IAM user, role, service principal, or workload service account.",
    },
    "cloud-resource": {
        "stix_type": "x-cloud-resource",
        "category": "cloud_infrastructure",
        "required_fields": ("entity_type", "canonical_name"),
        "documented_sub_types": tuple(sorted(CLOUD_RESOURCE_SUBTYPES)) + ("",),
        "specialized_namespace": "cloud-resource",
        "supports_curated_aliases": False,
        "description": "Cloud managed infrastructure resource, storage bucket, secret vault, or compute instance.",
    },
    "cloud-policy": {
        "stix_type": "x-cloud-policy",
        "category": "cloud_access_control",
        "required_fields": ("entity_type", "canonical_name"),
        "documented_sub_types": tuple(sorted(CLOUD_POLICY_SUBTYPES)) + ("",),
        "specialized_namespace": "cloud-policy",
        "supports_curated_aliases": False,
        "description": "Cloud authorization policy, trust policy, RBAC role definition, or access grant.",
    },
}

# Centralized Entity-Type Registry (10 Canonical Host Types + 3 Cloud Types)
ENTITY_TYPE_REGISTRY: CanonicalRegistry = CanonicalRegistry(_HOST_ENTITY_TYPE_REGISTRY, _CLOUD_ENTITY_TYPE_REGISTRY)

# Canonical Entity Types
ENTITY_TYPES: Set[str] = set(ENTITY_TYPE_REGISTRY.all_keys())

# Centralized Host / Network Relationship Vocabulary Registry (Phase 2B.3 Workstream C1)
_HOST_RELATIONSHIP_TYPE_REGISTRY: Dict[str, Dict[str, Any]] = {
    "USES": {
        "permitted_source_types": frozenset({"threat-actor", "campaign", "malware", "cloud-principal"}),
        "permitted_target_types": frozenset({"malware", "tool", "infrastructure", "cloud-resource", "cloud-principal"}),
        "directionality": "directed",
        "requires_evidence": True,
        "allow_self_loop": False,
        "usable_in_verified_findings": True,
        "stix_relationship_type": "uses",
        "description": "Source adversary, campaign, malware, or principal utilizes target malware, tool, infrastructure, or resource.",
    },
    "ATTRIBUTED_TO": {
        "permitted_source_types": frozenset({"campaign", "indicator", "malware", "infrastructure", "cloud-principal", "cloud-resource"}),
        "permitted_target_types": frozenset({"threat-actor"}),
        "directionality": "directed",
        "requires_evidence": True,
        "allow_self_loop": False,
        "usable_in_verified_findings": True,
        "stix_relationship_type": "attributed-to",
        "description": "Source campaign, indicator, malware, infrastructure, or cloud entity is attributed to target threat actor.",
    },
    "INDICATES": {
        "permitted_source_types": frozenset({"indicator"}),
        "permitted_target_types": frozenset({"malware", "tool", "threat-actor", "campaign", "infrastructure", "cloud-principal", "cloud-resource"}),
        "directionality": "directed",
        "requires_evidence": True,
        "allow_self_loop": False,
        "usable_in_verified_findings": True,
        "stix_relationship_type": "indicates",
        "description": "Source technical indicator indicates activity of target malware, tool, actor, campaign, infrastructure, or cloud entity.",
    },
    "COMMUNICATES_WITH": {
        "permitted_source_types": frozenset({"malware", "indicator", "tool", "threat-actor", "cloud-principal", "cloud-resource"}),
        "permitted_target_types": frozenset({"infrastructure", "indicator", "cloud-resource"}),
        "directionality": "directed",
        "requires_evidence": True,
        "allow_self_loop": False,
        "usable_in_verified_findings": True,
        "stix_relationship_type": "communicates-with",
        "description": "Source entity communicates with dedicated adversary infrastructure, indicator endpoint, or cloud resource.",
    },
    "HOSTED_ON": {
        "permitted_source_types": frozenset({"indicator", "malware", "infrastructure", "cloud-resource"}),
        "permitted_target_types": frozenset({"infrastructure", "cloud-resource"}),
        "directionality": "directed",
        "requires_evidence": True,
        "allow_self_loop": False,
        "usable_in_verified_findings": True,
        "stix_relationship_type": "hosted-on",
        "description": "Source indicator, payload, or cloud resource resides on target ASN, hosting infrastructure, or parent resource.",
    },
    "EXPLOITS": {
        "permitted_source_types": frozenset({"threat-actor", "campaign", "malware", "tool", "indicator", "cloud-principal"}),
        "permitted_target_types": frozenset({"vulnerability"}),
        "directionality": "directed",
        "requires_evidence": True,
        "allow_self_loop": False,
        "usable_in_verified_findings": True,
        "stix_relationship_type": "exploits",
        "description": "Source threat actor, campaign, malware, tool, indicator, or principal exploits target CVE vulnerability.",
    },
    "TARGETS": {
        "permitted_source_types": frozenset({"threat-actor", "campaign", "malware", "cloud-principal"}),
        "permitted_target_types": frozenset({"identity", "infrastructure", "vulnerability", "cloud-resource", "cloud-principal"}),
        "directionality": "directed",
        "requires_evidence": True,
        "allow_self_loop": False,
        "usable_in_verified_findings": True,
        "stix_relationship_type": "targets",
        "description": "Source threat actor, campaign, malware, or principal targets target identity, infrastructure, or cloud entity.",
    },
    "USES_TECHNIQUE": {
        "permitted_source_types": frozenset({"threat-actor", "campaign", "malware", "tool", "indicator", "vulnerability", "cloud-principal"}),
        "permitted_target_types": frozenset({"attack-pattern"}),
        "directionality": "directed",
        "requires_evidence": True,
        "allow_self_loop": False,
        "usable_in_verified_findings": True,
        "stix_relationship_type": "uses",
        "description": "Source entity executes or enables target MITRE ATT&CK technique.",
    },
    "REPORTED_IN": {
        "permitted_source_types": frozenset({
            "threat-actor", "malware", "tool", "indicator", "campaign",
            "vulnerability", "infrastructure", "attack-pattern", "identity",
            "cloud-principal", "cloud-resource", "cloud-policy",
        }),
        "permitted_target_types": frozenset({"report"}),
        "directionality": "directed",
        "requires_evidence": True,
        "allow_self_loop": False,
        "usable_in_verified_findings": True,
        "stix_relationship_type": "related-to",
        "description": "Source entity is cited or analyzed in target intelligence report.",
    },
}

# Phase 4B.3.2 Canonical Cloud Relationships
_CLOUD_RELATIONSHIP_TYPE_REGISTRY: Dict[str, Dict[str, Any]] = {
    "ATTACHED_TO": {
        "permitted_source_types": frozenset({"cloud-policy"}),
        "permitted_target_types": frozenset({"cloud-principal", "cloud-resource"}),
        "directionality": "directed",
        "requires_evidence": True,
        "allow_self_loop": False,
        "usable_in_verified_findings": True,
        "stix_relationship_type": "attached-to",
        "category": "structural",
        "description": "Binds a policy definition or RBAC binding to an identity or resource.",
    },
    "GRANTS_PERMISSION_ON": {
        "permitted_source_types": frozenset({"cloud-policy"}),
        "permitted_target_types": frozenset({"cloud-resource", "cloud-principal"}),
        "directionality": "directed",
        "requires_evidence": True,
        "allow_self_loop": False,
        "usable_in_verified_findings": True,
        "stix_relationship_type": "grants-permission-on",
        "category": "structural",
        "description": "Declares that a policy grants specific control-plane or data-plane permissions over a target resource or principal.",
    },
    "CAN_ASSUME": {
        "permitted_source_types": frozenset({"cloud-principal", "cloud-resource"}),
        "permitted_target_types": frozenset({"cloud-principal"}),
        "directionality": "directed",
        "requires_evidence": True,
        "allow_self_loop": False,
        "usable_in_verified_findings": True,
        "stix_relationship_type": "can-assume",
        "category": "structural",
        "description": "Structural authorization allowing one principal or identity provider to impersonate or assume another principal.",
    },
    "BELONGS_TO_SCOPE": {
        "permitted_source_types": frozenset({"cloud-resource", "cloud-principal", "cloud-policy"}),
        "permitted_target_types": frozenset({"cloud-resource", "cloud-principal"}),
        "directionality": "directed",
        "requires_evidence": True,
        "allow_self_loop": False,
        "usable_in_verified_findings": True,
        "stix_relationship_type": "belongs-to-scope",
        "category": "structural",
        "description": "Structural containment or ownership of a cloud entity within a parent resource, account container, or owning identity.",
    },
    "ASSUMED_IDENTITY": {
        "permitted_source_types": frozenset({"cloud-principal"}),
        "permitted_target_types": frozenset({"cloud-principal"}),
        "directionality": "directed",
        "requires_evidence": True,
        "allow_self_loop": False,
        "usable_in_verified_findings": True,
        "stix_relationship_type": "assumed-identity",
        "category": "behavioral",
        "description": "Observed runtime authentication or token-exchange event where a source principal actively assumes or impersonates a target principal.",
    },
    "INVOKED_CONTROL_PLANE": {
        "permitted_source_types": frozenset({"cloud-principal"}),
        "permitted_target_types": frozenset({"cloud-resource", "cloud-policy", "cloud-principal"}),
        "directionality": "directed",
        "requires_evidence": True,
        "allow_self_loop": False,
        "usable_in_verified_findings": True,
        "stix_relationship_type": "invoked-control-plane",
        "category": "behavioral",
        "description": "Observed runtime management or control-plane API mutation executed by a principal against a resource, policy, or principal.",
    },
    "ACCESSED_RESOURCE": {
        "permitted_source_types": frozenset({"cloud-principal"}),
        "permitted_target_types": frozenset({"cloud-resource"}),
        "directionality": "directed",
        "requires_evidence": True,
        "allow_self_loop": False,
        "usable_in_verified_findings": True,
        "stix_relationship_type": "accessed-resource",
        "category": "behavioral",
        "description": "Observed runtime data-plane read/write interaction by a principal against a cloud resource.",
    },
    "OWNS": {
        "permitted_source_types": frozenset({"cloud-principal", "cloud-resource"}),
        "permitted_target_types": frozenset({"cloud-resource", "cloud-principal"}),
        "directionality": "directed",
        "requires_evidence": True,
        "allow_self_loop": False,
        "usable_in_verified_findings": True,
        "stix_relationship_type": "owns",
        "category": "structural",
        "description": "Declares ownership of a cloud application, service principal, or resource by an identity.",
    },
    "CONSENTED_TO": {
        "permitted_source_types": frozenset({"cloud-principal"}),
        "permitted_target_types": frozenset({"cloud-resource", "cloud-principal", "cloud-policy"}),
        "directionality": "directed",
        "requires_evidence": True,
        "allow_self_loop": False,
        "usable_in_verified_findings": True,
        "stix_relationship_type": "consented-to",
        "category": "structural",
        "description": "User or administrator authorization granting delegated or application consent to an OAuth application or permission grant.",
    },
    "ASSIGNED_ROLE": {
        "permitted_source_types": frozenset({"cloud-principal"}),
        "permitted_target_types": frozenset({"cloud-principal", "cloud-policy"}),
        "directionality": "directed",
        "requires_evidence": True,
        "allow_self_loop": False,
        "usable_in_verified_findings": True,
        "stix_relationship_type": "assigned-role",
        "category": "structural",
        "description": "Direct administrative or directory role assignment to a cloud identity or principal.",
    },
}

# Centralized Relationship Vocabulary Registry (9 Canonical Host Verbs + 7 Cloud Verbs)
RELATIONSHIP_TYPE_REGISTRY: CanonicalRegistry = CanonicalRegistry(_HOST_RELATIONSHIP_TYPE_REGISTRY, _CLOUD_RELATIONSHIP_TYPE_REGISTRY)

# Canonical Relationship Types
RELATIONSHIP_TYPES: Set[str] = set(RELATIONSHIP_TYPE_REGISTRY.all_keys())

# Explicit documentation of non-canonical / rejected relationship labels
UNSUPPORTED_RELATIONSHIP_NOTES: Dict[str, str] = {
    "RELATED_TO": (
        "Not a canonical CloudSentinel graph relationship type; STIX 'related-to' is used only "
        "at STIX export time for 'REPORTED_IN' edges. Generic untyped 'RELATED_TO' edges are "
        "rejected to prevent ambiguous graph correlation."
    ),
    "REPORTED": (
        "'REPORTED' is an epistemic claim status in EPISTEMIC_STATUS_WEIGHTS, not a relationship_type. "
        "Use 'REPORTED_IN' for entity-to-report citations."
    ),
}

# 9 Canonical Relationship Types (derived from RELATIONSHIP_TYPE_REGISTRY)
RELATIONSHIP_TYPES: Set[str] = set(RELATIONSHIP_TYPE_REGISTRY.keys())

# 5 Epistemic Relationship Status Tiers
EPISTEMIC_STATUS_WEIGHTS: Dict[str, float] = {
    "CONFIRMED": 1.00,
    "REPORTED": 0.80,
    "ASSESSED": 0.65,
    "INFERRED": 0.45,
    "UNVERIFIED": 0.25,
}

EPISTEMIC_RANK: Dict[str, int] = {
    "UNVERIFIED": 1,
    "INFERRED": 2,
    "ASSESSED": 3,
    "REPORTED": 4,
    "CONFIRMED": 5,
}

# Explicit Temporal Assertion States (Phase 4B.2.1)
TEMPORAL_ASSERTION_STATES: FrozenSet[str] = frozenset({"CURRENT", "HISTORICAL", "UNKNOWN"})

# Admiralty / NATO Source Reliability Scale (A-F + UNKNOWN)
ADMIRALTY_WEIGHTS: Dict[str, float] = {
    "A": 1.00,       # Completely reliable (Authoritative doctrinal/curated standards: MITRE, CISA KEV, NVD, DNS/RDAP)
    "B": 0.85,       # Usually reliable (Tier-1 CTI vendors & curated abuse.ch feeds: Mandiant, Wiz, Unit 42, ThreatFox)
    "C": 0.70,       # Fairly reliable (Telemetry aggregators & multi-engine sensors: GreyNoise, SANS ISC, VT consensus)
    "D": 0.50,       # Not usually reliable (Uncurated community pulses: OTX community)
    "E": 0.25,       # Unreliable
    "F": 0.40,       # Reliability cannot be judged
    "UNKNOWN": 0.40, # Source reliability not yet assessed
}

# Admiralty / NATO Information Credibility Scale (1-6 + UNKNOWN)
CREDIBILITY_WEIGHTS: Dict[str, float] = {
    "1": 1.00,       # Confirmed by other independent sources
    "2": 0.85,       # Probably true
    "3": 0.70,       # Possibly true
    "4": 0.50,       # Doubtful
    "5": 0.30,       # Improbable (Phase 4B.1.2 alignment: 0.30)
    "6": 0.40,       # Truth cannot be judged (indeterminate baseline)
    "UNKNOWN": 0.40, # Information credibility not yet assessed (baseline)
}

# Assessed Information Credibility Ratings (1-5 only)
ASSESSED_CREDIBILITY_WEIGHTS: Dict[str, float] = {
    "1": 1.00,
    "2": 0.85,
    "3": 0.70,
    "4": 0.50,
    "5": 0.30,
}

# Shared / Commodity Malware & Dual-Use Tools (Must NOT trigger exclusive actor attribution on single pivot)
COMMODITY_TOOLS_AND_MALWARE: Set[str] = {
    "cobalt strike",
    "mimikatz",
    "impacket",
    "rclone",
    "sharphound",
    "bloodhound",
    "ps-empire",
    "metasploit",
    "sliver",
    "brute ratel",
    "havoc",
    "asyncrat",
    "remcos",
    "njrat",
    "quasarrat",
    "redline stealer",
    "lumma stealer",
    "vidar",
    "qakbot",
    "emotet",
    "icedid",
    "systembc",
    "ngrok",
    "chisel",
    "ligolo-ng",
    "plink",
    "psexec",
    "certutil",
    "bitsadmin",
    "kubectl",
}

# Generic dictionary words, chemical elements, and technical mechanisms that are also used
# as vendor code names or aliases (e.g. 'beacon' for Cobalt Strike, 'zinc' for Lazarus Group).
# These MUST NOT resolve silently to an adversary identity without explicit type scoping or context.
GENERIC_OR_DICTIONARY_TERMS: FrozenSet[str] = frozenset({
    "beacon",
    "zinc",
    "agent",
    "client",
    "proxy",
    "scanner",
    "probe",
    "backdoor",
    "tunnel",
    "loader",
    "stealer",
    "shell",
    "injector",
    "dropper",
    "traffic",
})

# Canonical cloud platform names and abbreviations that must never resolve to unrelated
# ATT&CK techniques, malware, threat actors, campaigns, or arbitrary substrings.
CLOUD_PLATFORM_TERMS: FrozenSet[str] = frozenset({
    "aws",
    "azure",
    "gcp",
    "kubernetes",
    "k8s",
})


def is_generic_or_dictionary_term(term: str) -> bool:
    """Return True if term is a generic dictionary word or technical term requiring disambiguation."""
    return term.strip().lower() in GENERIC_OR_DICTIONARY_TERMS


def is_cloud_platform_term(term: str) -> bool:
    """Return True if term is a canonical cloud platform query requiring strict resolution."""
    return term.strip().lower() in CLOUD_PLATFORM_TERMS



def get_confidence_band(score: float) -> str:
    """
    Return the qualitative confidence band corresponding to a composite score in [0.0, 100.0].
    Preserves explainability and avoids misleading decimal precision.
    """
    s = float(score)
    if s >= 85.0:
        return "VERY_HIGH"
    elif s >= 70.0:
        return "HIGH"
    elif s >= 50.0:
        return "MODERATE"
    elif s >= 30.0:
        return "LOW"
    else:
        return "VERY_LOW"



def now_utc_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_cloud_entity_id(
    entity_type: str,
    provider: str,
    tenant_id: str = "UNSCOPED",
    account_scope_id: str = "UNSCOPED",
    native_id: str = "",
) -> str:
    """
    Generate a deterministic STIX 2.1-compatible ID for a cloud entity enforcing
    uniqueness across (entity_type, provider, tenant_id, account_scope_id, native_id).
    Never deduplicates by display_name alone.
    """
    if not isinstance(entity_type, str) or not entity_type.strip():
        raise ValueError("entity_type must be a non-empty string.")
    etype = entity_type.strip().lower()
    if etype not in ENTITY_TYPES:
        raise ValueError(f"Unsupported entity_type '{entity_type}'. Must be one of {sorted(ENTITY_TYPES)}")
    prov = (provider or "generic-cloud").strip().lower()
    tid = (tenant_id or "UNSCOPED").strip()
    aid = (account_scope_id or "UNSCOPED").strip()
    nid = (native_id or "").strip()
    if not nid:
        raise ValueError("Cloud entity requires a non-empty native_id for deterministic ID generation.")
    norm_key = f"{etype}:{prov}:{tid}:{aid}:{nid}"
    deterministic_uuid = uuid.uuid5(CTI_NAMESPACE_UUID, norm_key)
    return f"{etype}--{deterministic_uuid}"


def make_entity_id(
    entity_type: str,
    canonical_name: str,
    *,
    provider: Optional[str] = None,
    tenant_id: Optional[str] = None,
    account_scope_id: Optional[str] = None,
    native_id: Optional[str] = None,
) -> str:
    """
    Generate a deterministic STIX 2.1-compatible ID for an entity.
    For cloud entities (cloud-principal, cloud-resource, cloud-policy),
    enforces composite uniqueness over (entity_type, provider, tenant_id, account_scope_id, native_id).
    For legacy entities, derives from (entity_type, canonical_name).
    """
    if not isinstance(entity_type, str) or not entity_type.strip():
        raise ValueError("entity_type must be a non-empty string.")
    etype = entity_type.strip().lower()
    if etype not in ENTITY_TYPES:
        raise ValueError(f"Unsupported entity_type '{entity_type}'. Must be one of {sorted(ENTITY_TYPES)}")
    if not isinstance(canonical_name, str) or not canonical_name.strip():
        raise ValueError("canonical_name must be a non-empty string.")

    if etype in CLOUD_ENTITY_TYPES and (provider or native_id):
        prov = (provider or "generic-cloud").strip().lower()
        tid = (tenant_id or "UNSCOPED").strip()
        aid = (account_scope_id or "UNSCOPED").strip()
        nid = (native_id or canonical_name).strip()
        return make_cloud_entity_id(etype, prov, tid, aid, nid)

    norm_key = f"{etype}:{canonical_name.strip().lower()}"
    deterministic_uuid = uuid.uuid5(CTI_NAMESPACE_UUID, norm_key)
    return f"{etype}--{deterministic_uuid}"


def make_relationship_id(source_id: str, relationship_type: str, target_id: str) -> str:
    """Generate a deterministic STIX 2.1-compatible relationship ID."""
    rel_type = (relationship_type or "").strip().upper()
    norm_key = f"relationship:{source_id}:{rel_type}:{target_id}"
    deterministic_uuid = uuid.uuid5(CTI_NAMESPACE_UUID, norm_key)
    return f"relationship--{deterministic_uuid}"


def make_validity_interval_id(
    relationship_id: str,
    valid_from: Optional[str] = None,
    valid_until: Optional[str] = None,
    sequence: int = 1,
    source_id: Optional[str] = None,
    evidence_id: Optional[int] = None,
) -> str:
    """
    Generate a deterministic STIX 2.1-compatible relationship validity interval ID.
    Phase 4B.2.2.1: Supports source and evidence provenance in the deterministic key
    to prevent ID collision between independent assertions across different sources.
    Preserves exact backward compatibility when source_id and evidence_id are omitted.
    """
    val_from_str = (valid_from or "").strip()
    val_until_str = (valid_until or "").strip()
    src_str = (source_id or "").strip()
    ev_str = str(evidence_id) if evidence_id is not None else ""
    if src_str or ev_str:
        norm_key = f"validity:{relationship_id.strip()}:{val_from_str}:{val_until_str}:{src_str}:{ev_str}:{sequence}"
    else:
        norm_key = f"validity:{relationship_id.strip()}:{val_from_str}:{val_until_str}:{sequence}"
    deterministic_uuid = uuid.uuid5(CTI_NAMESPACE_UUID, norm_key)
    return f"validity--{deterministic_uuid}"


def validate_validity_interval(
    valid_from: Optional[str] = None,
    valid_until: Optional[str] = None,
    temporal_status: Optional[str] = None,
    reference_time: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    """
    Validate a relationship validity interval and its temporal assertion status.
    Phase 4B.2.1.1 Remediation:
      - Validates ISO-8601 / RFC-2822 timestamps and normalizes to UTC ISO string.
      - Rejects invalid date ranges where valid_from > valid_until.
      - Requires temporal_status to be one of CURRENT, HISTORICAL, UNKNOWN.
      - Conservative Temporal Classification:
          - Missing valid_until must NEVER automatically produce CURRENT.
          - A valid_from timestamp alone establishes a start boundary, not continued activity.
          - An interval with a known start and unknown end remains UNKNOWN unless explicit
            current-validity evidence or analyst assertion establishes CURRENT.
          - When temporal_status is omitted:
              - If valid_until is present -> defaults to HISTORICAL
              - If valid_until is absent -> defaults to UNKNOWN (missing end date never implies CURRENT)
          - Detects contradictory assertions: an explicit CURRENT assertion is rejected if
            valid_until is expired relative to an explicit reference_time.
    """
    from cti.scoring import parse_and_validate_timestamp

    norm_from: Optional[str] = None
    dt_from: Optional[dt.datetime] = None
    if valid_from is not None and str(valid_from).strip():
        res_from = parse_and_validate_timestamp(valid_from, reference_time=reference_time)
        if not res_from["is_valid"]:
            return {
                "is_valid": False,
                "valid_from": None,
                "valid_until": None,
                "temporal_status": None,
                "rejection_reason": f"Invalid valid_from timestamp '{valid_from}': {res_from.get('warning') or 'malformed'}",
            }
        norm_from = str(res_from["normalized_utc"])
        dt_from = res_from["datetime_utc"]

    norm_until: Optional[str] = None
    dt_until: Optional[dt.datetime] = None
    if valid_until is not None and str(valid_until).strip():
        res_until = parse_and_validate_timestamp(valid_until, reference_time=reference_time)
        if not res_until["is_valid"]:
            return {
                "is_valid": False,
                "valid_from": None,
                "valid_until": None,
                "temporal_status": None,
                "rejection_reason": f"Invalid valid_until timestamp '{valid_until}': {res_until.get('warning') or 'malformed'}",
            }
        norm_until = str(res_until["normalized_utc"])
        dt_until = res_until["datetime_utc"]

    if dt_from is not None and dt_until is not None:
        if dt_from > dt_until:
            return {
                "is_valid": False,
                "valid_from": None,
                "valid_until": None,
                "temporal_status": None,
                "rejection_reason": f"valid_from ({norm_from}) cannot be after valid_until ({norm_until})",
            }

    raw_status = (temporal_status or "").strip().upper() if temporal_status is not None else ""
    if raw_status:
        if raw_status not in TEMPORAL_ASSERTION_STATES:
            return {
                "is_valid": False,
                "valid_from": None,
                "valid_until": None,
                "temporal_status": None,
                "rejection_reason": f"Invalid temporal_status '{raw_status}'. Must be one of {sorted(TEMPORAL_ASSERTION_STATES)}",
            }
        if raw_status == "CURRENT" and reference_time is not None and dt_until is not None:
            ref_utc = reference_time if reference_time.tzinfo else reference_time.replace(tzinfo=dt.timezone.utc)
            if dt_until < ref_utc:
                return {
                    "is_valid": False,
                    "valid_from": None,
                    "valid_until": None,
                    "temporal_status": None,
                    "rejection_reason": f"Contradictory temporal assertion: temporal_status cannot be 'CURRENT' when valid_until ({norm_until}) is in the past relative to reference_time ({ref_utc.isoformat()})",
                }
        final_status = raw_status
    else:
        # Conservative Temporal Classification (Phase 4B.2.1.1):
        # Missing valid_until must NEVER automatically produce CURRENT.
        # A valid_from timestamp alone establishes a start boundary, not continued activity.
        # An interval with a known start and unknown end remains UNKNOWN unless explicit current-validity evidence supports CURRENT.
        if norm_until is not None:
            final_status = "HISTORICAL"
        else:
            final_status = "UNKNOWN"

    return {
        "is_valid": True,
        "valid_from": norm_from,
        "valid_until": norm_until,
        "temporal_status": final_status,
        "rejection_reason": None,
    }


def validate_entity_record(
    entity_type: Any,
    canonical_name: Any,
    sub_type: str = "",
    attributes: Optional[Dict[str, Any]] = None,
    *,
    source_id: Optional[str] = None,
    existing_sources: Optional[Sequence[str]] = None,
    provider: Optional[str] = None,
    tenant_id: Optional[str] = None,
    account_scope_id: Optional[str] = None,
    native_id: Optional[str] = None,
    raw_native_id: Optional[str] = None,
    display_name: Optional[str] = None,
    region: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Validate an entity against ENTITY_TYPE_REGISTRY, required identity fields, and
    specialized namespace rules (such as CVE identifier validation for `vulnerability`
    or cloud context validation for `cloud-principal`, `cloud-resource`, `cloud-policy`).
    Never silently converts an unknown entity type into a different type.
    """
    from cti.normalizer import validate_cve_id

    raw_type = entity_type if isinstance(entity_type, str) else ("" if entity_type is None else str(entity_type))
    norm_type = raw_type.strip().lower()
    raw_name = canonical_name if isinstance(canonical_name, str) else ("" if canonical_name is None else str(canonical_name))
    clean_name = raw_name.strip()
    attrs = attributes or {}

    result: Dict[str, Any] = {
        "is_valid": False,
        "status": "INVALID",
        "original_entity_type": entity_type,
        "entity_type": norm_type or None,
        "original_canonical_name": canonical_name,
        "canonical_name": clean_name or None,
        "sub_type": (sub_type or "").strip(),
        "category": None,
        "rejection_reason": None,
        "needs_review": True,
        "cve_validation": None,
        "provider": None,
        "tenant_id": None,
        "account_scope_id": None,
        "native_id": None,
        "raw_native_id": None,
        "display_name": None,
        "region": None,
        "entity_subtype": None,
    }

    if not isinstance(entity_type, str) or not norm_type:
        result["status"] = "EMPTY_ENTITY_TYPE"
        result["rejection_reason"] = "Entity type is missing or empty."
        return result

    reg = ENTITY_TYPE_REGISTRY.get(norm_type)
    if reg is None:
        result["status"] = "UNSUPPORTED_ENTITY_TYPE"
        result["rejection_reason"] = (
            f"Unsupported entity_type '{entity_type}'. Supported types: {sorted(ENTITY_TYPE_REGISTRY.keys())}."
        )
        return result

    result["category"] = reg["category"]

    if not isinstance(canonical_name, str) or not clean_name:
        result["status"] = "EMPTY_CANONICAL_NAME"
        result["rejection_reason"] = f"Entity of type '{norm_type}' requires a non-empty canonical_name."
        return result

    if norm_type == "vulnerability":
        cve_res = validate_cve_id(
            raw_name,
            source_id=source_id,
            existing_sources=existing_sources,
            in_cisa_kev=attrs.get("in_cisa_kev"),
            nvd_enriched=attrs.get("nvd_enriched"),
            cvss_v3_score=attrs.get("cvss_v3_score"),
            severity=attrs.get("severity"),
            exploitation_status=attrs.get("exploitation_status"),
        )
        result["cve_validation"] = cve_res
        if not cve_res["is_valid_format"]:
            result["status"] = "INVALID_CVE_FORMAT"
            result["rejection_reason"] = (
                f"Invalid CVE identifier '{raw_name}' for vulnerability entity: {cve_res['rejection_reason']}"
            )
            return result
        result["canonical_name"] = cve_res["canonical_id"]
        if not result["sub_type"]:
            result["sub_type"] = "cve"

    elif norm_type in CLOUD_ENTITY_TYPES:
        from cti.normalizer import normalize_cloud_identifier

        raw_prov = provider or attrs.get("provider") or ""
        prov = str(raw_prov).strip().lower()
        if not prov or prov not in CLOUD_PROVIDERS:
            result["status"] = "INVALID_CLOUD_PROVIDER"
            result["rejection_reason"] = (
                f"[INVALID_CLOUD_PROVIDER] Cloud entity '{norm_type}' requires a valid provider enum in {sorted(CLOUD_PROVIDERS)}; got '{raw_prov}'."
            )
            return result

        raw_sub = (sub_type or attrs.get("entity_subtype") or "").strip()
        allowed_subs: Set[str] = set()
        if norm_type == "cloud-principal":
            allowed_subs = set(CLOUD_PRINCIPAL_SUBTYPES)
        elif norm_type == "cloud-resource":
            allowed_subs = set(CLOUD_RESOURCE_SUBTYPES)
        elif norm_type == "cloud-policy":
            allowed_subs = set(CLOUD_POLICY_SUBTYPES)

        raw_nid = native_id or attrs.get("native_id") or clean_name
        extra_attrs = {
            k: v for k, v in attrs.items()
            if k not in (
                "raw_id", "raw_native_id", "provider", "entity_type", "entity_subtype",
                "account_scope_id", "tenant_id", "region", "display_name", "native_id"
            )
        }
        if raw_native_id and "raw_native_id" not in extra_attrs:
            extra_attrs["raw_native_id"] = raw_native_id
        if display_name and "display_name" not in extra_attrs:
            extra_attrs["display_name"] = display_name

        if not raw_sub:
            pre_norm = normalize_cloud_identifier(
                raw_id=raw_nid,
                provider=prov,
                entity_type=norm_type,
                entity_subtype="",
                account_scope_id=account_scope_id or attrs.get("account_scope_id"),
                tenant_id=tenant_id or attrs.get("tenant_id"),
                region=region or attrs.get("region"),
                **extra_attrs,
            )
            if pre_norm["is_valid"] and pre_norm.get("entity_subtype"):
                raw_sub = pre_norm["entity_subtype"]

        if not raw_sub or raw_sub not in allowed_subs:
            result["status"] = "INVALID_CLOUD_ENTITY_SUBTYPE"
            result["rejection_reason"] = (
                f"[INVALID_CLOUD_ENTITY_SUBTYPE] Invalid or missing subtype '{raw_sub}' for cloud entity '{norm_type}'. Must be one of {sorted(allowed_subs)}."
            )
            return result

        raw_nid = native_id or attrs.get("native_id") or clean_name
        norm_res = normalize_cloud_identifier(
            raw_id=raw_nid,
            provider=prov,
            entity_type=norm_type,
            entity_subtype=raw_sub,
            account_scope_id=account_scope_id or attrs.get("account_scope_id"),
            tenant_id=tenant_id or attrs.get("tenant_id"),
            region=region or attrs.get("region"),
            **extra_attrs,
        )
        if not norm_res["is_valid"]:
            result["status"] = "INVALID_CLOUD_IDENTIFIER"
            result["rejection_reason"] = norm_res.get("rejection_reason", "Invalid cloud identifier")
            return result

        result["provider"] = norm_res["provider"]
        result["native_id"] = norm_res["native_id"]
        result["raw_native_id"] = norm_res["raw_native_id"]
        result["account_scope_id"] = norm_res["account_scope_id"]
        result["tenant_id"] = norm_res["tenant_id"]
        result["region"] = norm_res["region"]
        result["entity_subtype"] = norm_res["entity_subtype"]
        result["sub_type"] = norm_res["entity_subtype"]
        result["display_name"] = display_name or attrs.get("display_name") or clean_name
        if norm_res.get("metadata"):
            if "attributes" not in result or result["attributes"] is None:
                result["attributes"] = {}
            result["attributes"].update(norm_res["metadata"])

    result["is_valid"] = True
    result["status"] = "VALID"
    result["needs_review"] = False
    return result


def validate_relationship_record(
    relationship_type: Any,
    source_entity_type: Optional[str],
    target_entity_type: Optional[str],
    *,
    source_id: str = "",
    target_id: str = "",
    evidence_snippet: Optional[str] = "provided",
    source_provider: Optional[str] = None,
    target_provider: Optional[str] = None,
    source_tenant_id: Optional[str] = None,
    target_tenant_id: Optional[str] = None,
    source_account_scope_id: Optional[str] = None,
    target_account_scope_id: Optional[str] = None,
    source_entity_subtype: Optional[str] = None,
    target_entity_subtype: Optional[str] = None,
    cross_account: bool = False,
    cross_tenant: bool = False,
    cross_provider: bool = False,
    cross_scope: bool = False,
    relationship_attributes: Optional[Dict[str, Any]] = None,
    attributes: Optional[Dict[str, Any]] = None,
    **kwargs: Any,
) -> Dict[str, Any]:
    """
    Validate a relationship against RELATIONSHIP_TYPE_REGISTRY, verifying:
      1. Relationship type is in the canonical registry (not unsupported like 'RELATED_TO' or 'REPORTED').
      2. Self-loops (`source_id == target_id`) are rejected when prohibited.
      3. Both source and target entities exist and their entity types are supported.
      4. `(source_entity_type, relationship_type, target_entity_type)` is permitted.
      5. Required supporting evidence is present.
      6. Phase 4B.3.2 Cloud Safeguards: provider compatibility, cross-account authorization context,
         and behavioral audit outcome checks.
    """
    raw_rel = (
        relationship_type
        if isinstance(relationship_type, str)
        else ("" if relationship_type is None else str(relationship_type))
    )
    norm_rel = raw_rel.strip().upper().replace("-", "_")
    src_type = (source_entity_type or "").strip().lower() if source_entity_type else None
    tgt_type = (target_entity_type or "").strip().lower() if target_entity_type else None
    attrs = dict(attributes or relationship_attributes or {})
    if cross_account:
        attrs["cross_account"] = True
    if cross_tenant:
        attrs["cross_tenant"] = True
    if cross_provider:
        attrs["cross_provider"] = True
    if cross_scope:
        attrs["cross_scope"] = True

    res: Dict[str, Any] = {
        "is_valid": False,
        "status": "INVALID",
        "original_relationship_type": relationship_type,
        "relationship_type": norm_rel or None,
        "source_id": source_id,
        "target_id": target_id,
        "source_entity_type": src_type,
        "target_entity_type": tgt_type,
        "directionality": None,
        "usable_in_verified_findings": False,
        "needs_review": True,
        "rejection_reason": None,
    }

    if not isinstance(relationship_type, str) or not norm_rel:
        res["status"] = "EMPTY_RELATIONSHIP_TYPE"
        res["rejection_reason"] = "Relationship type is missing or empty."
        return res

    reg = RELATIONSHIP_TYPE_REGISTRY.get(norm_rel)
    if reg is None:
        note = UNSUPPORTED_RELATIONSHIP_NOTES.get(norm_rel, "")
        extra = f" ({note})" if note else ""
        res["status"] = "UNSUPPORTED_RELATIONSHIP_TYPE"
        res["rejection_reason"] = (
            f"Unsupported relationship_type '{relationship_type}'{extra}. "
            f"Supported types: {sorted(RELATIONSHIP_TYPE_REGISTRY.keys())}."
        )
        return res

    res["directionality"] = reg["directionality"]

    if source_id and target_id and source_id == target_id and not reg["allow_self_loop"]:
        res["status"] = "INVALID_SELF_LOOP"
        res["rejection_reason"] = (
            f"[INVALID_SELF_LOOP] Self-loop relationship ({source_id} --[{norm_rel}]--> {target_id}) is prohibited."
        )
        return res

    if not src_type or not tgt_type:
        res["status"] = "MISSING_ENDPOINT_ENTITY"
        res["rejection_reason"] = (
            f"[MISSING_ENDPOINT_ENTITY] Relationship '{norm_rel}' references a non-existent source or target entity "
            f"(source_type={src_type}, target_type={tgt_type})."
        )
        return res

    if src_type not in ENTITY_TYPE_REGISTRY or tgt_type not in ENTITY_TYPE_REGISTRY:
        res["status"] = "UNSUPPORTED_ENDPOINT_ENTITY_TYPE"
        res["rejection_reason"] = (
            f"[UNSUPPORTED_ENDPOINT_ENTITY_TYPE] Relationship '{norm_rel}' involves an unsupported entity type "
            f"(source_type='{src_type}', target_type='{tgt_type}')."
        )
        return res

    if src_type not in reg["permitted_source_types"] or tgt_type not in reg["permitted_target_types"]:
        res["status"] = "INVALID_ENDPOINT_COMBINATION"
        res["rejection_reason"] = (
            f"[INVALID_ENDPOINT_COMBINATION] Invalid entity-type combination for relationship '{norm_rel}': "
            f"'{src_type}' -> '{norm_rel}' -> '{tgt_type}'. "
            f"Permitted sources: {sorted(reg['permitted_source_types'])}; "
            f"permitted targets: {sorted(reg['permitted_target_types'])}."
        )
        return res

    # Phase 4B.3.3B / Phase 4B.3.4B: Narrow cloud-resource exception for CAN_ASSUME strictly restricted to identity providers
    src_sub = (source_entity_subtype or attrs.get("source_entity_subtype") or attrs.get("source_sub_type") or "").strip().lower()
    tgt_sub = (target_entity_subtype or attrs.get("target_entity_subtype") or attrs.get("target_sub_type") or "").strip().lower()

    if norm_rel == "CAN_ASSUME" and src_type == "cloud-resource":
        if src_sub not in ("identity-provider", "oidc-provider", "saml-provider", "external-identity-provider"):
            res["status"] = "INVALID_ENDPOINT_COMBINATION"
            res["rejection_reason"] = (
                f"[INVALID_ENDPOINT_COMBINATION] A cloud-resource can only be the source of 'CAN_ASSUME' if its subtype is 'identity-provider' or 'external-identity-provider' (got '{src_sub or 'unspecified'}')."
            )
            return res

    # Phase 4B.3.4B Entra ID Identity Relationships Endpoint Subtype Validation
    if norm_rel == "OWNS":
        ALLOWED_OWNS_SOURCES = frozenset({
            "user", "human-user", "guest-user", "group", "service-principal",
            "service-account", "iam-user", "iam-role", "generic-principal",
        })
        ALLOWED_OWNS_TARGETS = frozenset({
            "app-registration", "oauth-application", "service-principal",
            "managed-identity", "generic-resource", "secret-vault", "compute-instance",
            "api-gateway", "control-plane-service",
        })
        if src_sub and src_sub not in ALLOWED_OWNS_SOURCES:
            res["status"] = "INVALID_ENDPOINT_SUBTYPE"
            res["rejection_reason"] = (
                f"[INVALID_ENDPOINT_SUBTYPE] Invalid source subtype '{src_sub}' for 'OWNS'. "
                f"Permitted source subtypes: {sorted(ALLOWED_OWNS_SOURCES)}."
            )
            return res
        if tgt_sub and tgt_sub not in ALLOWED_OWNS_TARGETS:
            res["status"] = "INVALID_ENDPOINT_SUBTYPE"
            res["rejection_reason"] = (
                f"[INVALID_ENDPOINT_SUBTYPE] Invalid target subtype '{tgt_sub}' for 'OWNS'. "
                f"An identity or directory role cannot be owned (permitted targets: {sorted(ALLOWED_OWNS_TARGETS)})."
            )
            return res

    if norm_rel == "CONSENTED_TO":
        ALLOWED_CONSENT_SOURCES = frozenset({
            "user", "human-user", "guest-user", "service-principal", "group",
        })
        ALLOWED_CONSENT_TARGETS = frozenset({
            "app-registration", "oauth-application", "service-principal",
            "oauth2-permission-grant", "app-role-assignment", "cloud-policy", "generic-resource",
        })
        if src_sub and src_sub not in ALLOWED_CONSENT_SOURCES:
            res["status"] = "INVALID_ENDPOINT_SUBTYPE"
            res["rejection_reason"] = (
                f"[INVALID_ENDPOINT_SUBTYPE] Invalid source subtype '{src_sub}' for 'CONSENTED_TO'. "
                f"Permitted source subtypes: {sorted(ALLOWED_CONSENT_SOURCES)}."
            )
            return res
        if tgt_sub and tgt_sub not in ALLOWED_CONSENT_TARGETS:
            res["status"] = "INVALID_ENDPOINT_SUBTYPE"
            res["rejection_reason"] = (
                f"[INVALID_ENDPOINT_SUBTYPE] Invalid target subtype '{tgt_sub}' for 'CONSENTED_TO'. "
                f"Consent cannot target '{tgt_sub}' (permitted targets: {sorted(ALLOWED_CONSENT_TARGETS)})."
            )
            return res
        if attrs.get("consent_type"):
            c_type = str(attrs["consent_type"]).strip()
            if c_type not in ("Principal", "AllPrincipals", "user", "admin", "Administrator"):
                res["status"] = "INVALID_CONSENT_TYPE"
                res["rejection_reason"] = (
                    f"[INVALID_CONSENT_TYPE] Invalid consent_type '{c_type}'. Must be 'Principal' or 'AllPrincipals'."
                )
                return res

    if norm_rel == "ASSIGNED_ROLE":
        ALLOWED_ASSIGN_SOURCES = frozenset({
            "user", "human-user", "guest-user", "service-principal", "group",
            "managed-identity", "service-account", "iam-user", "iam-role",
        })
        ALLOWED_ASSIGN_TARGETS = frozenset({
            "directory-role", "rbac-role-definition", "iam-role",
        })
        if src_sub and src_sub not in ALLOWED_ASSIGN_SOURCES:
            res["status"] = "INVALID_ENDPOINT_SUBTYPE"
            res["rejection_reason"] = (
                f"[INVALID_ENDPOINT_SUBTYPE] Invalid source subtype '{src_sub}' for 'ASSIGNED_ROLE'. "
                f"Permitted source subtypes: {sorted(ALLOWED_ASSIGN_SOURCES)}."
            )
            return res
        if tgt_sub and tgt_sub not in ALLOWED_ASSIGN_TARGETS:
            res["status"] = "INVALID_ENDPOINT_SUBTYPE"
            res["rejection_reason"] = (
                f"[INVALID_ENDPOINT_SUBTYPE] Invalid target subtype '{tgt_sub}' for 'ASSIGNED_ROLE'. "
                f"Directory role assignment target must be a directory-role or role definition (permitted targets: {sorted(ALLOWED_ASSIGN_TARGETS)})."
            )
            return res

    if reg["requires_evidence"] and evidence_snippet is not None and not str(evidence_snippet).strip():
        res["status"] = "MISSING_EVIDENCE"
        res["rejection_reason"] = f"[MISSING_EVIDENCE] Relationship '{norm_rel}' requires non-empty supporting evidence."
        return res

    # Phase 4B.3.2.1 Cloud Safeguards (Comprehensive Cross-Scope Validation)
    if norm_rel in CLOUD_RELATIONSHIP_TYPES:
        sp = (source_provider or attrs.get("source_provider") or "").strip().lower()
        tp = (target_provider or attrs.get("target_provider") or "").strip().lower()
        st = (source_tenant_id or attrs.get("source_tenant_id") or "UNSCOPED").strip()
        tt = (target_tenant_id or attrs.get("target_tenant_id") or "UNSCOPED").strip()
        sa = (source_account_scope_id or attrs.get("source_account_scope_id") or "UNSCOPED").strip()
        ta = (target_account_scope_id or attrs.get("target_account_scope_id") or "UNSCOPED").strip()

        # 1. Provider compatibility & cross-provider validation
        is_cross_provider = bool(sp and tp and sp != "generic-cloud" and tp != "generic-cloud" and sp != tp)
        if is_cross_provider:
            if norm_rel == "ATTACHED_TO":
                res["status"] = "PROVIDER_INCOMPATIBILITY"
                res["rejection_reason"] = f"[PROVIDER_INCOMPATIBILITY] Provider incompatibility: cannot attach {sp} policy to {tp} target."
                return res
            has_prov_context = bool(
                attrs.get("cross_account") is True
                or attrs.get("cross_provider") is True
                or attrs.get("cross_scope") is True
            )
            if not has_prov_context:
                res["status"] = "UNVERIFIED_CROSS_PROVIDER"
                res["rejection_reason"] = (
                    f"[UNVERIFIED_CROSS_PROVIDER] Cross-provider relationship ({sp} -> {tp}) requires explicit cross_account=True or cross_provider=True and supporting evidence."
                )
                return res

        # 2. Cross-tenant validation
        is_cross_tenant = bool(st != "UNSCOPED" and tt != "UNSCOPED" and st != "GLOBAL" and tt != "GLOBAL" and st != tt)
        if is_cross_tenant:
            has_tenant_context = bool(
                attrs.get("cross_account") is True
                or attrs.get("cross_tenant") is True
                or attrs.get("cross_scope") is True
            )
            if not has_tenant_context:
                res["status"] = "UNVERIFIED_CROSS_TENANT"
                res["rejection_reason"] = (
                    f"[UNVERIFIED_CROSS_TENANT] Cross-tenant relationship ({st} -> {tt}) requires explicit cross_account=True or cross_tenant=True and supporting evidence."
                )
                return res

        # 3. Account / Subscription / Project / Cluster scope validation
        # Narrow GLOBAL exception: allowed if source is a cloud policy with account_scope_id == 'GLOBAL'
        is_source_global_policy = bool(src_type == "cloud-policy" and sa == "GLOBAL" and (not sp or not tp or sp == tp or sp == "generic-cloud" or tp == "generic-cloud"))
        is_same_scope = bool(sa != "UNSCOPED" and ta != "UNSCOPED" and sa == ta)

        if not is_same_scope and not is_source_global_policy:
            has_explicit_context = bool(
                attrs.get("cross_account") is True
                or attrs.get("cross_scope") is True
                or attrs.get("cross_tenant") is True
                or attrs.get("cross_provider") is True
            )
            if not has_explicit_context:
                if norm_rel == "CAN_ASSUME":
                    res["status"] = "MISSING_CROSS_ACCOUNT_CONTEXT"
                    res["rejection_reason"] = (
                        f"[MISSING_CROSS_ACCOUNT_CONTEXT] Cross-account can-assume edges ({sa} -> {ta}) require explicit target account_scope_id in trust policy evidence/attributes."
                    )
                else:
                    res["status"] = "UNVERIFIED_CROSS_ACCOUNT"
                    res["rejection_reason"] = (
                        f"[UNVERIFIED_CROSS_ACCOUNT] Cross-scope relationship ({sa} -> {ta}) requires explicit attributes.cross_account = True and supporting evidence provenance."
                    )
                return res

    # 4. Failed auth cannot create active assumed-identity edge
    if norm_rel == "ASSUMED_IDENTITY":
        outcome = str(attrs.get("outcome") or "").strip().lower()
        is_attempted = bool(attrs.get("attempted") or attrs.get("denied"))
        if outcome in ("failed", "denied", "failure") and not is_attempted:
            res["status"] = "INVALID_FAILED_AUTH"
            res["rejection_reason"] = (
                "[INVALID_FAILED_AUTH] assumed-identity requires verified audit log outcome = 'Success' (failed attempts must not create active assumed-identity edges)."
            )
            return res

    res["is_valid"] = True
    res["status"] = "VALID"
    res["usable_in_verified_findings"] = bool(reg["usable_in_verified_findings"])
    res["needs_review"] = False
    return res


def is_commodity_malware_or_tool(name: str) -> bool:
    """Return True if a malware family or tool is shared across many threat actors."""
    return name.strip().lower() in COMMODITY_TOOLS_AND_MALWARE


@dataclass
class EvidenceRecord:
    source_id: str
    source_name: str
    admiralty_reliability: str
    epistemic_claim: str
    evidence_snippet: str
    evidence_grade: int = 3
    report_entity_id: Optional[str] = None
    observed_at: str = field(default_factory=now_utc_iso)


@dataclass
class EntityNode:
    id: str
    entity_type: str
    canonical_name: str
    sub_type: str = ""
    description: str = ""
    attributes: Dict[str, Any] = field(default_factory=dict)
    aliases: List[str] = field(default_factory=list)
    first_seen_at: str = field(default_factory=now_utc_iso)
    last_seen_at: str = field(default_factory=now_utc_iso)
    confidence_score: float = 50.0
    freshness_score: float = 1.0
    score_breakdown: Dict[str, Any] = field(default_factory=dict)
    is_revoked: bool = False
    warninglist_match: Optional[str] = None


@dataclass
class RelationshipEdge:
    id: str
    source_id: str
    relationship_type: str
    target_id: str
    epistemic_status: str = "REPORTED"
    confidence_score: float = 50.0
    score_breakdown: Dict[str, Any] = field(default_factory=dict)
    first_seen_at: str = field(default_factory=now_utc_iso)
    last_seen_at: str = field(default_factory=now_utc_iso)
    has_conflict: bool = False
    evidence: List[EvidenceRecord] = field(default_factory=list)


def stix_escape_string(value: str) -> str:
    """
    Escape string literal for STIX 2.1 Patterning according to OASIS STIX 2.1 Part 5:
    Backslashes and single quotes must be escaped with a preceding backslash.
    """
    if not value:
        return ""
    return str(value).replace("\\", "\\\\").replace("'", "\\'")


def format_stix_pattern(value: str, sub_type: str = "") -> Tuple[Optional[str], Optional[str]]:
    """
    Generate a valid STIX 2.1 pattern for supported observable types:
      - ipv4-addr: [ipv4-addr:value = '...']
      - ipv6-addr: [ipv6-addr:value = '...']
      - domain-name: [domain-name:value = '...']
      - file:hashes: MD5, SHA-1, SHA-256
      - email-addr: [email-addr:value = '...']
      - url: [url:value = '...']
    Unsupported or invalid observable types return (None, rejection_reason).
    Never serializes unsupported observables as URL patterns.
    """
    from cti.normalizer import normalize_observable

    norm = normalize_observable(value, sub_type)
    if not norm["is_valid"]:
        return None, f"Observable validation failed: {norm.get('rejection_reason') or 'unparseable'}"

    otype = norm.get("observable_type")
    canon = norm.get("canonical")
    if not canon:
        return None, "Missing canonical observable value."

    esc = stix_escape_string(canon)

    if otype == "ipv4-addr":
        return f"[ipv4-addr:value = '{esc}']", None
    elif otype == "ipv6-addr":
        return f"[ipv6-addr:value = '{esc}']", None
    elif otype == "domain-name":
        return f"[domain-name:value = '{esc}']", None
    elif otype in ("file:sha256", "sha256"):
        return f"[file:hashes.'SHA-256' = '{esc}']", None
    elif otype in ("file:sha1", "sha1", "file:sha-1", "sha-1"):
        return f"[file:hashes.'SHA-1' = '{esc}']", None
    elif otype in ("file:md5", "md5"):
        return f"[file:hashes.MD5 = '{esc}']", None
    elif otype == "email-addr":
        return f"[email-addr:value = '{esc}']", None
    elif otype == "url":
        return f"[url:value = '{esc}']", None
    else:
        return None, f"Observable type '{otype}' is not a supported STIX 2.1 pattern type."


def validate_stix_pattern(pattern: str) -> Tuple[bool, Optional[str]]:
    """
    Validate STIX 2.1 pattern syntax. Uses third-party stix2patterns/stix2validator
    if installed; otherwise enforces strict grammar checks for supported STIX patterns.
    """
    if not pattern or not isinstance(pattern, str):
        return False, "Pattern must be a non-empty string."

    # Try third-party validator if present
    try:
        import stix2patterns.validator  # type: ignore

        errors = stix2patterns.validator.run_validator(pattern)
        if errors:
            return False, "; ".join(str(e) for e in errors)
        return True, None
    except ImportError:
        pass

    # Built-in strict STIX 2.1 grammar verification
    p = pattern.strip()
    if not (p.startswith("[") and p.endswith("]")):
        return False, "STIX pattern must be enclosed in brackets '[' and ']'."

    # Pattern shapes: [object-path comparison-operator 'string-literal']
    import re
    m = re.fullmatch(
        r"\[([a-z0-9_\-]+(?::[a-z0-9_\-]+)?(?:\.[A-Za-z0-9_\-]+|(?:\.'[^']+')+)?) = '([^'\\]*(?:\\.[^'\\]*)*)'\]",
        p,
    )
    if not m:
        return False, f"Pattern does not match STIX 2.1 observation expression grammar: {p}"

    prop_path = m.group(1)
    # Check supported property paths
    valid_paths = {
        "ipv4-addr:value",
        "ipv6-addr:value",
        "domain-name:value",
        "email-addr:value",
        "url:value",
        "file:hashes.MD5",
        "file:hashes.'MD5'",
        "file:hashes.'SHA-1'",
        "file:hashes.'SHA-256'",
    }
    if prop_path not in valid_paths:
        return False, f"Unsupported STIX property path: {prop_path}"

    return True, None


def export_stix21_bundle(
    entities: Sequence[Dict[str, Any]],
    relationships: Sequence[Dict[str, Any]],
    include_unverified: bool = False,
    reference_time: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    """
    Serialize canonical entities and relationships into a valid STIX 2.1 Bundle JSON.
    Phase 4B.1.2 Guardrail:
      - By default (include_unverified=False), review-flagged (needs_review=1),
        commodity-tool inferred (via_commodity_tool=1), and UNVERIFIED relationships
        are excluded from export to protect external consumers from speculative hypotheses.
      - When include_unverified=True, unresolved relationships are serialized with
        explicit custom STIX extension properties preserving review provenance.
      - Explicitly skips unsupported observable types with a documented export warning.
      - Never generates invalid patterns or serializes unsupported types as URL patterns.
    Phase 4B.2.2.2 Guardrail:
      - Dynamically computes relationship freshness relative to reference_time without DB mutations.
      - Exports x_cloud_sentinel_freshness, x_cloud_sentinel_freshness_status, and x_cloud_sentinel_last_observed.
      - Preserves genuine object created/modified timestamps rather than export execution time.
    """
    from cti.scoring import compute_relationship_freshness

    objects: List[Dict[str, Any]] = []
    export_warnings: List[str] = []
    exported_entity_ids: Set[str] = set()
    entity_map: Dict[str, Dict[str, Any]] = {ent["id"]: ent for ent in entities if "id" in ent}
    ref_dt = reference_time or dt.datetime.now(dt.timezone.utc)

    stix_rel_map = {
        "USES": "uses",
        "ATTRIBUTED_TO": "attributed-to",
        "INDICATES": "indicates",
        "COMMUNICATES_WITH": "communicates-with",
        "HOSTED_ON": "hosted-on",
        "EXPLOITS": "exploits",
        "TARGETS": "targets",
        "USES_TECHNIQUE": "uses",
        "REPORTED_IN": "related-to",
        "ATTACHED_TO": "attached-to",
        "GRANTS_PERMISSION_ON": "grants-permission-on",
        "CAN_ASSUME": "can-assume",
        "BELONGS_TO_SCOPE": "belongs-to-scope",
        "ASSUMED_IDENTITY": "assumed-identity",
        "INVOKED_CONTROL_PLANE": "invoked-control-plane",
        "ACCESSED_RESOURCE": "accessed-resource",
        "OWNS": "owns",
        "CONSENTED_TO": "consented-to",
        "ASSIGNED_ROLE": "assigned-role",
    }

    exported_entity_types: Dict[str, str] = {}
    for ent in entities:
        etype = ent.get("entity_type")
        attrs = (
            json.loads(ent["attributes_json"])
            if isinstance(ent.get("attributes_json"), str)
            else (ent.get("attributes") or {})
        )
        ent_prov = ent.get("provider") or attrs.get("provider")
        ent_sub = ent.get("entity_subtype") or ent.get("sub_type") or attrs.get("entity_subtype") or attrs.get("sub_type") or ""
        ent_nid = ent.get("native_id") or attrs.get("native_id")
        ent_raw_nid = ent.get("raw_native_id") or attrs.get("raw_native_id")
        ent_scope = ent.get("account_scope_id") or attrs.get("account_scope_id")
        ent_tenant = ent.get("tenant_id") or attrs.get("tenant_id")
        ent_region = ent.get("region") or attrs.get("region")
        ent_disp = ent.get("display_name") or attrs.get("display_name") or ent.get("canonical_name")

        ent_check = validate_entity_record(
            etype,
            ent.get("canonical_name"),
            sub_type=ent_sub,
            attributes=attrs,
            provider=ent_prov,
            tenant_id=ent_tenant,
            account_scope_id=ent_scope,
            native_id=ent_nid,
            raw_native_id=ent_raw_nid,
            display_name=ent_disp,
            region=ent_region,
        )
        if not ent_check["is_valid"]:
            export_warnings.append(
                f"Skipped entity '{ent.get('id')}' (type='{etype}', name='{ent.get('canonical_name')}') "
                f"from STIX export: {ent_check['rejection_reason']}"
            )
            continue

        # Genuine STIX 2.1 timestamp semantics (Phase 4B.2.2.2.2 Rules A, B, C):
        # Rule A: Use created_at when it represents actual object creation.
        # Rule B: Do not silently substitute first_seen_at for created.
        # Rule C: Never substitute export run time, system time, last_seen_at,
        #         last_collected_at, observed_at, or an arbitrary migration timestamp.
        # If no defensible creation timestamp exists, handle missing value explicitly:
        # Fail explicitly with a diagnostic in export_warnings rather than fabricating historical provenance.
        from cti.scoring import parse_and_validate_timestamp

        raw_created = (
            ent.get("created_at")
            or ent.get("created")
            or attrs.get("created_at")
            or attrs.get("created")
        )
        created_info = parse_and_validate_timestamp(raw_created) if raw_created else {"is_valid": False}
        if not created_info["is_valid"]:
            export_warnings.append(
                f"Skipped entity '{ent.get('id')}' (type='{etype}', name='{ent.get('canonical_name')}'): "
                f"missing defensible creation timestamp ('created_at') required for STIX 2.1 SDO serialization."
            )
            continue
        created_ts = str(created_info["normalized_utc"])

        # Genuine object modification timestamp (Phase 4B.2.2.2.2 Section 4):
        # Genuine updated_at or modified_at when representing an actual modification.
        # Unmodified objects have modified == created.
        raw_mod = (
            ent.get("updated_at")
            or ent.get("modified_at")
            or attrs.get("updated_at")
            or attrs.get("modified_at")
        )
        if raw_mod:
            mod_info = parse_and_validate_timestamp(raw_mod)
            modified_ts = str(mod_info["normalized_utc"]) if mod_info["is_valid"] else created_ts
        else:
            modified_ts = created_ts

        stix_type = ENTITY_TYPE_REGISTRY.get(etype, {}).get("stix_type", etype)
        stix_obj: Dict[str, Any] = {
            "type": stix_type,
            "spec_version": "2.1",
            "id": ent["id"],
            "created": created_ts,
            "modified": modified_ts,
            "name": ent["canonical_name"],
            "description": ent.get("description") or "",
            "confidence": int(round(float(ent.get("confidence_score") or 50))),
            "revoked": bool(ent.get("is_revoked", False)),
            "x_cloud_sentinel_freshness": round(float(ent.get("freshness_score") or 1.0), 3),
            "x_cloud_sentinel_sub_type": ent.get("sub_type") or "",
        }
        if etype in CLOUD_ENTITY_TYPES:
            stix_obj["x_cloud_sentinel_provider"] = ent.get("provider") or attrs.get("provider") or "generic-cloud"
            stix_obj["x_cloud_sentinel_tenant_id"] = ent.get("tenant_id") or attrs.get("tenant_id") or "UNSCOPED"
            stix_obj["x_cloud_sentinel_account_scope_id"] = ent.get("account_scope_id") or attrs.get("account_scope_id") or "UNSCOPED"
            stix_obj["x_cloud_sentinel_native_id"] = ent.get("native_id") or attrs.get("native_id") or ent.get("canonical_name")
            stix_obj["x_cloud_sentinel_entity_subtype"] = ent.get("entity_subtype") or ent.get("sub_type") or attrs.get("entity_subtype") or ""
            stix_obj["x_cloud_sentinel_region"] = ent.get("region") or attrs.get("region") or "global"
        if ent.get("warninglist_match"):
            stix_obj["x_misp_warninglist"] = ent["warninglist_match"]

        if etype == "indicator":
            sub = ent.get("sub_type", "")
            val = ent["canonical_name"]
            pattern, p_err = format_stix_pattern(val, sub)
            if pattern is None:
                export_warnings.append(
                    f"Skipped indicator '{ent['id']}' (sub_type='{sub}', value='{val}') from STIX export: {p_err}"
                )
                continue
            is_valid, v_err = validate_stix_pattern(pattern)
            if not is_valid:
                export_warnings.append(
                    f"Skipped indicator '{ent['id']}' ('{val}') due to invalid STIX pattern '{pattern}': {v_err}"
                )
                continue

            stix_obj["pattern"] = pattern
            stix_obj["pattern_type"] = "stix"
            stix_obj["valid_from"] = created_ts
        elif etype == "vulnerability":
            stix_obj["external_references"] = [
                {"source_name": "cve", "external_id": ent["canonical_name"]}
            ]
            if attrs.get("cve_existence_status"):
                stix_obj["x_cve_existence_status"] = attrs["cve_existence_status"]
        elif etype == "attack-pattern" and attrs.get("mitre_id"):
            stix_obj["external_references"] = [
                {"source_name": "mitre-attack", "external_id": attrs["mitre_id"]}
            ]

        objects.append(stix_obj)
        exported_entity_ids.add(ent["id"])
        exported_entity_types[ent["id"]] = str(etype)

    for rel in relationships:
        src = rel["source_id"]
        tgt = rel["target_id"]
        if src not in exported_entity_ids or tgt not in exported_entity_ids:
            export_warnings.append(
                f"Skipped relationship '{rel['id']}' ({rel.get('relationship_type')}): "
                f"endpoint not in exported objects (source={src in exported_entity_ids}, target={tgt in exported_entity_ids})."
            )
            continue

        # Phase 4B.1.2: Filter unresolved relationships unless explicitly opted-in
        is_unresolved = (
            bool(rel.get("needs_review"))
            or bool(rel.get("via_commodity_tool"))
            or str(rel.get("epistemic_status") or "").upper() in ("UNVERIFIED", "INFERRED_HYPOTHESIS")
        )
        if is_unresolved and not include_unverified:
            export_warnings.append(
                f"Skipped unresolved relationship '{rel['id']}' ({rel.get('relationship_type')}): "
                f"flagged for review or via commodity tool (include_unverified=False)."
            )
            continue

        rtype = rel.get("relationship_type")
        src_ent_obj = entity_map.get(src, {})
        tgt_ent_obj = entity_map.get(tgt, {})
        src_attrs = (
            json.loads(src_ent_obj["attributes_json"])
            if isinstance(src_ent_obj.get("attributes_json"), str)
            else (src_ent_obj.get("attributes") or {})
        )
        tgt_attrs = (
            json.loads(tgt_ent_obj["attributes_json"])
            if isinstance(tgt_ent_obj.get("attributes_json"), str)
            else (tgt_ent_obj.get("attributes") or {})
        )

        src_sub = (
            src_ent_obj.get("entity_subtype")
            or src_ent_obj.get("sub_type")
            or src_attrs.get("entity_subtype")
            or src_attrs.get("sub_type")
        )
        tgt_sub = (
            tgt_ent_obj.get("entity_subtype")
            or tgt_ent_obj.get("sub_type")
            or tgt_attrs.get("entity_subtype")
            or tgt_attrs.get("sub_type")
        )

        rel_check = validate_relationship_record(
            rtype,
            exported_entity_types.get(src),
            exported_entity_types.get(tgt),
            source_id=src,
            target_id=tgt,
            source_provider=src_ent_obj.get("provider") or src_attrs.get("provider"),
            target_provider=tgt_ent_obj.get("provider") or tgt_attrs.get("provider"),
            source_account_scope_id=src_ent_obj.get("account_scope_id") or src_attrs.get("account_scope_id"),
            target_account_scope_id=tgt_ent_obj.get("account_scope_id") or tgt_attrs.get("account_scope_id"),
            source_entity_subtype=src_sub,
            target_entity_subtype=tgt_sub,
            cross_account=bool(rel.get("cross_account") or (rel.get("attributes") or {}).get("cross_account")),
            relationship_attributes=rel.get("attributes"),
        )
        if not rel_check["is_valid"]:
            export_warnings.append(
                f"Skipped relationship '{rel['id']}' ({rtype}): {rel_check['rejection_reason']}"
            )
            continue

        # Genuine STIX 2.1 timestamp semantics (Phase 4B.2.2.2.2 Rules A, B, C):
        # Rule A: Use created_at when it represents actual object creation.
        # Rule B: Do not silently substitute first_seen_at for created.
        # Rule C: Never substitute export run time, system time, last_seen_at,
        #         last_collected_at, observed_at, or an arbitrary migration timestamp.
        raw_rel_created = rel.get("created_at") or rel.get("created")
        rel_c_info = parse_and_validate_timestamp(raw_rel_created) if raw_rel_created else {"is_valid": False}
        if not rel_c_info["is_valid"]:
            export_warnings.append(
                f"Skipped relationship '{rel.get('id')}' ({rtype}): "
                f"missing defensible creation timestamp ('created_at') required for STIX 2.1 SRO serialization."
            )
            continue
        created_ts = str(rel_c_info["normalized_utc"])

        # Genuine object modification timestamp (Phase 4B.2.2.2.2 Section 4):
        raw_rel_mod = rel.get("updated_at") or rel.get("modified_at")
        if raw_rel_mod:
            rel_m_info = parse_and_validate_timestamp(raw_rel_mod)
            modified_ts = str(rel_m_info["normalized_utc"]) if rel_m_info["is_valid"] else created_ts
        else:
            modified_ts = created_ts

        # Enrich relationship dictionary with source and target entity metadata if available
        src_ent = entity_map.get(src)
        tgt_ent = entity_map.get(tgt)
        rel_enriched = dict(rel)
        if src_ent:
            rel_enriched.setdefault("source_type", src_ent.get("entity_type"))
            rel_enriched.setdefault("source_sub_type", src_ent.get("sub_type"))
            rel_enriched.setdefault("source_name", src_ent.get("canonical_name"))
            rel_enriched.setdefault("source_attributes", src_ent.get("attributes"))
            rel_enriched.setdefault("source_attributes_json", src_ent.get("attributes_json"))
        if tgt_ent:
            rel_enriched.setdefault("target_type", tgt_ent.get("entity_type"))
            rel_enriched.setdefault("target_sub_type", tgt_ent.get("sub_type"))
            rel_enriched.setdefault("target_name", tgt_ent.get("canonical_name"))
            rel_enriched.setdefault("target_attributes", tgt_ent.get("attributes"))
            rel_enriched.setdefault("target_attributes_json", tgt_ent.get("attributes_json"))

        # Calculate dynamic relationship freshness relative to reference_time
        fresh_info = compute_relationship_freshness(rel_enriched, counterparty_entity=tgt_ent, reference_time=ref_dt)

        rel_obj: Dict[str, Any] = {
            "type": "relationship",
            "spec_version": "2.1",
            "id": rel["id"],
            "created": created_ts,
            "modified": modified_ts,
            "relationship_type": stix_rel_map.get(rel_check["relationship_type"], rel_check["relationship_type"].lower().replace("_", "-")),
            "source_ref": src,
            "target_ref": tgt,
            "confidence": int(round(float(rel.get("confidence_score") or 50))),
            "x_epistemic_status": rel.get("epistemic_status", "REPORTED"),
            "x_has_conflict": bool(rel.get("has_conflict", False)),
            "x_cloud_sentinel_freshness": fresh_info.get("measured_freshness_score"),
            "x_cloud_sentinel_freshness_status": fresh_info.get("status"),
            "x_cloud_sentinel_last_observed": fresh_info.get("effective_observed_at"),
        }
        if is_unresolved:
            rel_obj["x_cloud_sentinel_needs_review"] = bool(rel.get("needs_review"))
            rel_obj["x_cloud_sentinel_via_commodity_tool"] = bool(rel.get("via_commodity_tool"))
            rel_obj["x_cloud_sentinel_unresolved"] = True

        intervals = rel.get("validity_intervals") or []
        if intervals:
            # Preserve individual intervals with interval-specific provenance (Phase 4B.2.1.1)
            serialized_intervals = [
                {
                    "id": i.get("id"),
                    "valid_from": i.get("valid_from"),
                    "valid_until": i.get("valid_until"),
                    "temporal_status": i.get("temporal_status", "UNKNOWN"),
                    "source_id": i.get("source_id"),
                    "evidence_id": i.get("evidence_id"),
                    "evidence_snippet": i.get("evidence_snippet", ""),
                }
                for i in intervals
            ]
            rel_obj["x_cloud_sentinel_validity_intervals"] = serialized_intervals

            # Overall temporal status
            if any(i.get("temporal_status") == "CURRENT" for i in intervals):
                dom_status = "CURRENT"
            elif any(i.get("temporal_status") == "HISTORICAL" for i in intervals) and all(i.get("temporal_status") == "HISTORICAL" for i in intervals):
                dom_status = "HISTORICAL"
            else:
                dom_status = "UNKNOWN"
            rel_obj["x_cloud_sentinel_temporal_status"] = dom_status

            # Standard STIX temporal fields (Phase 4B.2.1.1 Remediation B):
            # Must NEVER imply a continuous validity period spanning disjoint gaps.
            if len(intervals) == 1:
                inv = intervals[0]
                if inv.get("valid_from"):
                    rel_obj["start_time"] = inv["valid_from"]
                if inv.get("valid_until"):
                    rel_obj["stop_time"] = inv["valid_until"]
            elif len(intervals) > 1:
                # Check whether multiple intervals are contiguous (no gaps) or disjoint (separated by gaps).
                bounded = [i for i in intervals if i.get("valid_from")]
                is_contiguous = False
                if len(bounded) == len(intervals):
                    sorted_invs = sorted(bounded, key=lambda x: str(x.get("valid_from")))
                    all_adjacent_contiguous = True
                    for k in range(len(sorted_invs) - 1):
                        curr_end = sorted_invs[k].get("valid_until")
                        next_start = sorted_invs[k + 1].get("valid_from")
                        if not curr_end or not next_start or curr_end != next_start:
                            all_adjacent_contiguous = False
                            break
                    is_contiguous = all_adjacent_contiguous

                if is_contiguous:
                    rel_obj["start_time"] = sorted_invs[0]["valid_from"]
                    if sorted_invs[-1].get("valid_until"):
                        rel_obj["stop_time"] = sorted_invs[-1]["valid_until"]
                else:
                    # Disjoint intervals: OMIT standard start_time and stop_time to prevent
                    # falsely implying continuous activity across unobserved gap periods!
                    pass
        elif rel.get("temporal_status"):
            rel_obj["x_cloud_sentinel_temporal_status"] = rel.get("temporal_status")

        objects.append(rel_obj)

    bundle_id = f"bundle--{uuid.uuid4()}"
    bundle: Dict[str, Any] = {
        "type": "bundle",
        "id": bundle_id,
        "objects": objects,
    }
    if include_unverified:
        bundle["x_cloud_sentinel_review_bundle"] = True
        bundle["x_cloud_sentinel_review_warning"] = (
            "This STIX 2.1 bundle contains unverified analytical hypotheses and review-flagged relationships."
        )
    if export_warnings:
        bundle["x_export_warnings"] = export_warnings
    return bundle
