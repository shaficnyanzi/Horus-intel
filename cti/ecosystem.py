"""
Universal Live Ingestion, Cloud Snapshot Bridge & Ecosystem Integration
=======================================================================
Provides deterministic, auto-detecting ingestion across external CTI feeds and
multi-cloud security telemetry:
  - STIX 2.1 Bundles (full round-trip import of objects & relationships)
  - AWS IAM Account Authorization Details & Trust Policies
  - AWS CloudTrail Event Streams / Log Exports
  - Microsoft Entra ID OAuth Grants, App Role Assignments, Federated Credentials
  - Microsoft Entra ID AuditLogs & SignInLogs (User / SP / Managed Identity)
  - GCP IAM Policy Bindings (v1 / v3)
  - Safe Read-Only Live Cloud CLI Snapshot Collection (`aws`, `az`, `gcloud`)
  - Markdown Investigation Briefing Exporter
"""

from __future__ import annotations

import json
import sqlite3
import requests
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from cti.normalizer import canonicalize_observable

ECOSYSTEM_SOURCES: Dict[str, Tuple[str, str, str, str, str]] = {
    "stix-import": (
        "STIX 2.1 Bundle Importer",
        "B",
        "import",
        "local://stix-import",
        "Imported STIX 2.1 Threat Intelligence Bundle.",
    ),
    "aws-iam-cli": (
        "AWS IAM Authorization Snapshot",
        "A",
        "cloud-snapshot",
        "https://iam.amazonaws.com",
        "Direct AWS IAM control-plane role and trust policy snapshot.",
    ),
    "aws-cloudtrail": (
        "AWS CloudTrail Runtime Telemetry",
        "A",
        "telemetry",
        "https://cloudtrail.amazonaws.com",
        "Authoritative AWS API and STS runtime audit trail.",
    ),
    "entra-oauth": (
        "Microsoft Entra OAuth Directory Snapshot",
        "A",
        "cloud-snapshot",
        "https://graph.microsoft.com",
        "Authoritative Microsoft Graph OAuth permission and role snapshot.",
    ),
    "entra-audit": (
        "Microsoft Entra Audit Logs",
        "A",
        "telemetry",
        "https://graph.microsoft.com",
        "Authoritative Microsoft Entra directory audit telemetry.",
    ),
    "entra-signin": (
        "Microsoft Entra Sign-In Logs",
        "A",
        "telemetry",
        "https://graph.microsoft.com",
        "Authoritative Microsoft Entra authentication telemetry.",
    ),
    "gcp-iam-cli": (
        "GCP IAM Policy Snapshot",
        "A",
        "cloud-snapshot",
        "https://cloudresourcemanager.googleapis.com",
        "Authoritative GCP Resource Manager IAM policy snapshot.",
    ),
    "gcp-audit": (
        "Google Cloud Audit Logs",
        "B",
        "telemetry",
        "https://cloud.google.com/logging/docs/audit",
        "First-party Google Cloud Admin Activity, Data Access, and IAM Credentials audit telemetry.",
    ),
    "k8s-audit": (
        "Kubernetes Security & Audit Telemetry",
        "B",
        "telemetry",
        "https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/",
        "Kubernetes RBAC, Workload Identity, and API Server audit telemetry.",
    ),
    "ox-radar": (
        "OX Security OX.Radar Supply-Chain Intelligence",
        "B",
        "supply-chain-intel",
        "https://www.ox.security/ox-radar/npm/",
        "OX Security OX.Radar npm/PyPI package risk, malware findings, and vulnerability advisories imported from authorized exports.",
    ),
}

_STIX_PATTERN_VALUE_RE = re.compile(
    r"\[\s*(ipv4-addr|ipv6-addr|domain-name|url|email-addr|autonomous-system|mutex|windows-registry-key|file:hashes\.[^\s:=]+)(?::(?:value|number|name|key))?\s*=\s*'([^']+)'\s*\]",
    re.IGNORECASE,
)

_STIX_REL_REVERSE_MAP: Dict[str, str] = {
    "uses": "USES",
    "attributed-to": "ATTRIBUTED_TO",
    "indicates": "INDICATES",
    "communicates-with": "COMMUNICATES_WITH",
    "beacons-to": "COMMUNICATES_WITH",
    "exfiltrates-to": "COMMUNICATES_WITH",
    "downloads": "COMMUNICATES_WITH",
    "hosted-on": "HOSTED_ON",
    "originates-from": "HOSTED_ON",
    "exploits": "EXPLOITS",
    "targets": "TARGETS",
    "compromises": "TARGETS",
    "located-at": "TARGETS",
    "delivers": "USES",
    "drops": "USES",
    "mitigates": "REPORTED_IN",
    "related-to": "REPORTED_IN",
    "attached-to": "ATTACHED_TO",
    "grants-permission-on": "GRANTS_PERMISSION_ON",
    "can-assume": "CAN_ASSUME",
    "impersonates": "CAN_ASSUME",
    "belongs-to-scope": "BELONGS_TO_SCOPE",
    "assumed-identity": "ASSUMED_IDENTITY",
    "invoked-control-plane": "INVOKED_CONTROL_PLANE",
    "accessed-resource": "ACCESSED_RESOURCE",
    "owns": "OWNS",
    "consented-to": "CONSENTED_TO",
    "assigned-role": "ASSIGNED_ROLE",
}


def _ensure_ecosystem_source(db: Any, source_id: str) -> str:
    """Register ecosystem source metadata lazily if not already present."""
    meta = ECOSYSTEM_SOURCES.get(source_id)
    if not meta:
        return db.register_source(
            source_id=source_id,
            name=source_id,
            admiralty_reliability="B",
            source_type="import",
        )
    name, rating, stype, url, rationale = meta
    return db.register_source(
        source_id=source_id,
        name=name,
        admiralty_reliability=rating,
        source_type=stype,
        url=url,
        reliability_rationale=rationale,
    )


_OX_RADAR_INDICATOR_KEYS = (
    "riskScore",
    "risk_score",
    "oxRadarUrl",
    "ox_radar_url",
    "malicious",
    "isMalicious",
    "is_malicious",
    "verdict",
    "findings",
)


def _looks_like_ox_radar_item(item: Any) -> bool:
    if not isinstance(item, dict):
        return False
    has_pkg = bool(
        item.get("package")
        or item.get("packageName")
        or item.get("package_name")
        or (item.get("name") and str(item.get("ecosystem") or "").strip().lower() in ("npm", "pypi", "go", "maven"))
    )
    return has_pkg and any(k in item for k in _OX_RADAR_INDICATOR_KEYS)


def detect_payload_format(data: Any) -> str:
    """Deterministically inspect a JSON object/list and return its CloudSentinel payload format."""
    if isinstance(data, dict):
        src_hint = str(data.get("source") or data.get("provider") or "").strip().lower()
        if any(tok in src_hint for tok in ("ox-radar", "ox.radar", "ox_radar")):
            return "ox-radar"
        for wrap_key in ("packages", "findings"):
            wrapped = data.get(wrap_key)
            if isinstance(wrapped, list) and wrapped and _looks_like_ox_radar_item(wrapped[0]):
                return "ox-radar"
        if _looks_like_ox_radar_item(data):
            return "ox-radar"
        if data.get("type") == "bundle" and isinstance(data.get("objects"), list):
            return "stix-bundle"
        if isinstance(data.get("RoleDetailList"), list) or (
            isinstance(data.get("UserDetailList"), list) and isinstance(data.get("Policies"), list)
        ):
            return "aws-iam-auth-details"
        if isinstance(data.get("Statement"), list):
            return "aws-iam-trust-policy"
        if isinstance(data.get("Records"), list) and (
            not data["Records"] or isinstance(data["Records"][0], dict) and (
                "eventName" in data["Records"][0] or "eventSource" in data["Records"][0]
            )
        ):
            return "aws-cloudtrail"
        if "eventName" in data and "eventSource" in data:
            return "aws-cloudtrail"
        if isinstance(data.get("bindings"), list):
            return "gcp-iam-policy"
        if isinstance(data.get("value"), list):
            return detect_payload_format(data["value"])
        if "consentType" in data or ("clientId" in data and "resourceId" in data and "scope" in data):
            return "entra-oauth-grant"
        if "appRoleId" in data and "principalId" in data and "resourceId" in data:
            return "entra-app-role"
        if "issuer" in data and "subject" in data and ("audiences" in data or "app_id" in data):
            return "entra-federated-cred"
        if "activityDisplayName" in data and ("targetResources" in data or "category" in data):
            return "entra-audit-logs"
        if "userPrincipalName" in data or "servicePrincipalId" in data or "managedIdentityType" in data or "appDisplayName" in data:
            if "status" in data or "ipAddress" in data or "createdDateTime" in data:
                return "entra-signin-logs"
        if "role" in data and "members" in data:
            return "gcp-iam-policy"
        if "protoPayload" in data or "auditLog" in data or "cloudaudit.googleapis.com" in str(data.get("logName") or ""):
            return "gcp-audit-logs"
        if isinstance(data.get("entries"), list) and (
            not data["entries"] or (
                isinstance(data["entries"][0], dict)
                and ("protoPayload" in data["entries"][0] or "auditLog" in data["entries"][0])
            )
        ):
            return "gcp-audit-logs"
        if str(data.get("apiVersion") or "").startswith("audit.k8s.io/") or (
            "verb" in data and "objectRef" in data and "user" in data
        ):
            return "k8s-audit-logs"
        if data.get("kind") in (
            "ServiceAccount",
            "Role",
            "ClusterRole",
            "RoleBinding",
            "ClusterRoleBinding",
            "Pod",
            "Secret",
            "Node",
        ) or (
            data.get("kind") == "List"
            and isinstance(data.get("items"), list)
            and any(isinstance(i, dict) and i.get("kind") in ("ServiceAccount", "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding", "Pod", "Secret") for i in data["items"])
        ) or any(
            isinstance(data.get(k), list)
            for k in ("serviceAccounts", "roles", "clusterRoles", "roleBindings", "clusterRoleBindings", "pods")
        ):
            return "k8s-resources"
    elif isinstance(data, list):
        if not data:
            return "empty-list"
        first = data[0]
        if isinstance(first, dict):
            sub_fmt = detect_payload_format(first)
            if sub_fmt != "unknown":
                return sub_fmt
    return "unknown"


def _normalize_stix_clause(kind_raw: str, val_raw: str) -> Tuple[str, str]:
    kind = kind_raw.strip().lower()
    val = val_raw.strip()
    if "sha-256" in kind or "sha256" in kind:
        return val.lower(), "file:sha256"
    if "md5" in kind:
        return val.lower(), "file:md5"
    if "sha-1" in kind or "sha1" in kind:
        return val.lower(), "file:sha1"
    if kind == "autonomous-system":
        asn = val.upper() if val.upper().startswith("AS") else f"AS{val}"
        return asn, "asn"
    if kind in ("email-addr", "mutex", "windows-registry-key"):
        return val, kind
    norm = canonicalize_observable(val, kind)
    if isinstance(norm, tuple):
        canon_val, norm_sub = norm
        return (canon_val or val), (norm_sub or kind)
    if isinstance(norm, dict) and norm.get("is_valid"):
        return norm["canonical"], kind
    return val, kind


def _extract_stix_indicator_values(obj: Dict[str, Any]) -> List[Tuple[str, str]]:
    """Extract ALL observable `(canonical_value, sub_type)` clauses from a STIX 2.1 indicator pattern."""
    pattern = str(obj.get("pattern") or "").strip()
    clauses: List[Tuple[str, str]] = []
    for m in _STIX_PATTERN_VALUE_RE.finditer(pattern):
        pair = _normalize_stix_clause(m.group(1), m.group(2))
        if pair not in clauses:
            clauses.append(pair)
    if clauses:
        return clauses
    name = str(obj.get("name") or obj.get("id") or "unknown-indicator").strip()
    return [(name, "indicator")]


def _extract_stix_indicator_value(obj: Dict[str, Any]) -> Tuple[str, str]:
    """Extract primary canonical observable value & sub_type from a STIX 2.1 indicator pattern."""
    return _extract_stix_indicator_values(obj)[0]


_STIX_SDO_TYPE_ALIAS: Dict[str, Tuple[str, str]] = {
    "intrusion-set": ("threat-actor", "intrusion-set"),
    "location": ("identity", "location"),
    "course-of-action": ("report", "course-of-action"),
    "note": ("report", "analyst-note"),
    "opinion": ("report", "analyst-opinion"),
}


def _ingest_stix_bundle(db: Any, bundle: Dict[str, Any], source_id: str) -> Dict[str, Any]:
    """Ingest a STIX 2.1 JSON bundle into CTIGraphDB entities & relationships with TLP & intrusion-set support."""
    from cti.governance import TLP_RANK, normalize_tlp

    sid = _ensure_ecosystem_source(db, source_id or "stix-import")
    objs = bundle.get("objects") or []
    stix_id_to_db_id: Dict[str, str] = {}
    marking_map: Dict[str, str] = {}
    pending_rels: List[Dict[str, Any]] = []
    pending_sightings: List[Dict[str, Any]] = []
    entities_count = 0
    rels_count = 0
    skipped = 0
    errors: List[str] = []

    for m_obj in objs:
        if isinstance(m_obj, dict) and str(m_obj.get("type") or "").lower() == "marking-definition":
            mid = str(m_obj.get("id") or "").strip().lower()
            defn = m_obj.get("definition") if isinstance(m_obj.get("definition"), dict) else {}
            raw_tlp = defn.get("tlp") or m_obj.get("name") or mid
            if mid:
                marking_map[mid] = normalize_tlp(raw_tlp)

    supported_sdo = {
        "threat-actor",
        "intrusion-set",
        "malware",
        "tool",
        "indicator",
        "campaign",
        "vulnerability",
        "attack-pattern",
        "infrastructure",
        "identity",
        "location",
        "report",
        "course-of-action",
        "note",
        "opinion",
        "cloud-principal",
        "cloud-resource",
        "cloud-policy",
    }

    for obj in objs:
        if not isinstance(obj, dict):
            skipped += 1
            continue
        otype = str(obj.get("type") or "").strip().lower()
        if otype == "marking-definition":
            continue
        if otype == "relationship":
            pending_rels.append(obj)
            continue
        if otype == "sighting":
            pending_sightings.append(obj)
            continue
        if otype not in supported_sdo:
            skipped += 1
            continue

        orig_stix_id = str(obj.get("id") or "")
        mapped_type, default_sub = _STIX_SDO_TYPE_ALIAS.get(otype, (otype, ""))
        try:
            sub_type = str(obj.get("x_cloud_sentinel_subtype") or default_sub or "").strip()
            extra_clauses: List[Tuple[str, str]] = []
            if otype == "indicator":
                all_clauses = _extract_stix_indicator_values(obj)
                cname, parsed_sub = all_clauses[0]
                sub_type = sub_type or parsed_sub
                extra_clauses = all_clauses[1:]
            elif otype == "attack-pattern":
                ext_id = ""
                for ref in obj.get("external_references") or []:
                    if isinstance(ref, dict) and ref.get("external_id"):
                        cand_ext = str(ref["external_id"]).upper()
                        if cand_ext.startswith(("T", "AML.")):
                            ext_id = cand_ext
                            break
                raw_name = str(obj.get("name") or "").strip()
                cname = f"{ext_id} - {raw_name}" if (ext_id and ext_id not in raw_name.upper()) else (raw_name or ext_id or orig_stix_id)
            else:
                cname = str(obj.get("name") or obj.get("title") or obj.get("abstract") or orig_stix_id).strip()

            obs_ts = obj.get("modified") or obj.get("created") or obj.get("valid_from")
            pub_ts = obj.get("published") or obj.get("created")
            attrs = dict(obj.get("x_cloud_sentinel_attributes") or {})
            if orig_stix_id:
                attrs.setdefault("stix_id", orig_stix_id)
            if otype != mapped_type:
                attrs["stix_original_type"] = otype
            if obj.get("aliases"):
                attrs["aliases"] = obj["aliases"]
            if obj.get("labels"):
                attrs["stix_labels"] = obj["labels"]
            if obj.get("valid_until"):
                attrs["valid_until"] = obj["valid_until"]
            is_revoked = bool(obj.get("revoked"))
            if is_revoked:
                attrs["revoked"] = True

            mark_refs = obj.get("object_marking_refs")
            if isinstance(mark_refs, list) and mark_refs:
                best_tlp = "TLP:CLEAR"
                for mref in mark_refs:
                    mkey = str(mref or "").strip().lower()
                    resolved_tlp = marking_map.get(mkey) or normalize_tlp(mkey)
                    if TLP_RANK.get(resolved_tlp, 0) > TLP_RANK.get(best_tlp, 0):
                        best_tlp = resolved_tlp
                attrs["tlp"] = best_tlp
                attrs["marking_refs"] = [str(x) for x in mark_refs if x]

            db_eid, _ = db.upsert_entity(
                entity_type=mapped_type,
                canonical_name=cname,
                sub_type=sub_type,
                description=str(obj.get("description") or obj.get("content") or "").strip(),
                source_id=sid,
                observed_at=obs_ts,
                published_at=pub_ts,
                aliases=obj.get("aliases") or [],
                attributes=attrs,
                is_revoked=is_revoked,
                provider=obj.get("x_cloud_sentinel_provider"),
                tenant_id=obj.get("x_cloud_sentinel_tenant_id"),
                account_scope_id=obj.get("x_cloud_sentinel_account_scope_id"),
                entity_subtype=obj.get("x_cloud_sentinel_entity_subtype"),
                native_id=obj.get("x_cloud_sentinel_native_id"),
            )
            if orig_stix_id:
                stix_id_to_db_id[orig_stix_id] = db_eid
            entities_count += 1

            for extra_val, extra_sub in extra_clauses[:20]:
                db.upsert_entity(
                    entity_type="indicator",
                    canonical_name=extra_val,
                    sub_type=extra_sub,
                    description=str(obj.get("description") or "").strip(),
                    source_id=sid,
                    observed_at=obs_ts,
                    published_at=pub_ts,
                    attributes=dict(attrs),
                    is_revoked=is_revoked,
                )
                entities_count += 1
        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            errors.append(f"STIX object {orig_stix_id or otype}: {exc}")

    for s_obj in pending_sightings:
        sighted_ref = str(s_obj.get("sighting_of_ref") or "")
        sighted_db = stix_id_to_db_id.get(sighted_ref)
        if not sighted_db:
            skipped += 1
            continue
        count_val = int(s_obj.get("count") or 1)
        s_obs = s_obj.get("last_seen") or s_obj.get("first_seen") or s_obj.get("modified") or s_obj.get("created")
        where_refs = s_obj.get("where_sighted_refs") if isinstance(s_obj.get("where_sighted_refs"), list) else []
        for wref in where_refs:
            w_db = stix_id_to_db_id.get(str(wref or ""))
            if w_db:
                try:
                    db.upsert_relationship(
                        source_id=sighted_db,
                        relationship_type="TARGETS",
                        target_id=w_db,
                        evidence_source_id=sid,
                        epistemic_claim="CONFIRMED",
                        evidence_snippet=f"STIX 2.1 sighting (count={count_val}) observed against target identity.",
                        evidence_grade=5,
                        observed_at=s_obs,
                    )
                    rels_count += 1
                except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError, LookupError) as exc:
                    errors.append(f"STIX sighting {s_obj.get('id', '?')}: {exc}")

    for rel in pending_rels:
        sref = str(rel.get("source_ref") or "")
        tref = str(rel.get("target_ref") or "")
        raw_rtype = str(rel.get("relationship_type") or "").strip().lower()
        canon_rtype = _STIX_REL_REVERSE_MAP.get(raw_rtype)
        if not canon_rtype:
            if raw_rtype.upper() in _STIX_REL_REVERSE_MAP.values():
                canon_rtype = raw_rtype.upper()
        src_found = None if sref in stix_id_to_db_id else db.find_entity(sref)
        tgt_found = None if tref in stix_id_to_db_id else db.find_entity(tref)
        src_db = stix_id_to_db_id.get(sref) or (str(src_found["id"]) if src_found and src_found.get("id") else None)
        tgt_db = stix_id_to_db_id.get(tref) or (str(tgt_found["id"]) if tgt_found and tgt_found.get("id") else None)
        if not canon_rtype or not src_db or not tgt_db:
            skipped += 1
            continue
        try:
            claim = str(rel.get("x_cloud_sentinel_epistemic_status") or "REPORTED").upper()
            if claim not in ("CONFIRMED", "REPORTED", "ASSESSED", "INFERRED", "UNVERIFIED"):
                claim = "REPORTED"
            db.upsert_relationship(
                source_id=src_db,
                relationship_type=canon_rtype,
                target_id=tgt_db,
                evidence_source_id=sid,
                epistemic_claim=claim,
                evidence_snippet=str(rel.get("description") or f"Imported STIX 2.1 relationship '{raw_rtype}'."),
                evidence_grade=4 if claim in ("CONFIRMED", "REPORTED") else 3,
                observed_at=rel.get("start_time") or rel.get("modified") or rel.get("created"),
                published_at=rel.get("created"),
            )
            rels_count += 1
        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            errors.append(f"STIX relationship {rel.get('id', raw_rtype)}: {exc}")

    return {
        "detected_format": "stix-bundle",
        "source_id": sid,
        "records_processed": len(objs),
        "entities_upserted": entities_count,
        "relationships_synced": rels_count,
        "skipped": skipped,
        "errors": errors,
    }


def _ensure_cloud_v10_tables(db: Any) -> None:
    """Ensure Phase 4B.3.2 & 4B.3.4 cloud tables exist if ingesting into a fresh DB."""
    has_oauth = db.conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='oauth_permission_grants'"
    ).fetchone()
    if has_oauth:
        return
    db_row = db.conn.execute("PRAGMA database_list").fetchone()
    db_file = db_row[2] if db_row else None
    if db_file:
        from cti.database import run_phase4b3_2_migration, run_phase4b3_4_migration

        p = Path(db_file)
        run_phase4b3_2_migration(p, backup_dir=p.parent / "backups")
        run_phase4b3_4_migration(p, backup_dir=p.parent / "backups")


def _ingest_ox_radar_export(
    db: Any,
    data: Any,
    source_id: str = "ox-radar",
) -> Dict[str, Any]:
    """Ingest authorized OX Security OX.Radar package supply-chain JSON exports."""
    from cti.normalizer import validate_cve_id

    sid = _ensure_ecosystem_source(db, source_id)
    if isinstance(data, list):
        records = [r for r in data if isinstance(r, dict)]
    elif isinstance(data, dict):
        wrapped = data.get("packages") or data.get("items") or data.get("findings")
        records = [r for r in wrapped if isinstance(r, dict)] if isinstance(wrapped, list) else [data]
    else:
        records = []

    processed = 0
    entities_upserted = 0
    rels_synced = 0
    skipped = 0
    errors: List[str] = []

    for rec in records:
        raw_name = str(rec.get("package") or rec.get("packageName") or rec.get("package_name") or rec.get("name") or "").strip()
        if not raw_name:
            skipped += 1
            continue
        eco = str(rec.get("ecosystem") or (data.get("ecosystem") if isinstance(data, dict) else "") or "npm").strip().lower() or "npm"
        canon_pkg = raw_name if raw_name.lower().startswith(f"{eco}:") else f"{eco}:{raw_name}"

        raw_score = rec.get("riskScore") if rec.get("riskScore") is not None else rec.get("risk_score")
        try:
            risk_score = float(raw_score) if raw_score is not None else 0.0
        except (TypeError, ValueError):
            risk_score = 0.0
        severity = str(rec.get("severity") or "").strip().lower()
        verdict = str(rec.get("verdict") or "").strip().lower()
        is_malicious = bool(
            rec.get("is_malicious")
            or rec.get("isMalicious")
            or rec.get("malicious")
            or verdict == "malicious"
            or risk_score >= 75
            or severity in ("critical", "malicious")
        )
        etype = "malware" if is_malicious else "tool"
        sub_type = "trojan" if is_malicious else "dual-use"
        ox_url = str(rec.get("oxRadarUrl") or rec.get("ox_radar_url") or rec.get("url") or f"https://www.ox.security/ox-radar/{eco}/").strip()
        versions = [str(v) for v in (rec.get("versions") or rec.get("affected_versions") or []) if str(v).strip()][:20]
        findings_list = rec.get("findings") if isinstance(rec.get("findings"), list) else []
        pub_ts = str(rec.get("published_at") or rec.get("publishedAt") or "").strip() or None

        try:
            pkg_id, _ = db.upsert_entity(
                entity_type=etype,
                canonical_name=canon_pkg,
                sub_type=sub_type,
                source_id=sid,
                description=str(rec.get("description") or f"OX.Radar {eco} package intelligence for {raw_name}."),
                tags=["supply-chain", f"ecosystem-{eco}", "ox-radar"] + (["oss-malware"] if is_malicious else []),
                observed_at=pub_ts,
                published_at=pub_ts,
                evidence_reference=ox_url,
                attributes={
                    "ecosystem": eco,
                    "package_name": raw_name,
                    "risk_score": risk_score,
                    "severity": severity or ("critical" if is_malicious else "medium"),
                    "affected_versions": versions,
                    "ox_findings": findings_list[:15],
                    "ox_radar_url": ox_url,
                    "ox_malicious": is_malicious,
                },
            )
            entities_upserted += 1

            rep_name = f"OX.Radar Advisory: {canon_pkg}"
            rep_id, _ = db.upsert_entity(
                entity_type="report",
                canonical_name=rep_name,
                sub_type="advisory",
                source_id=sid,
                description=f"OX.Radar supply-chain risk report for {canon_pkg} (score={risk_score}, verdict={verdict or severity or etype}).",
                tags=["supply-chain", "ox-radar", f"ecosystem-{eco}"],
                observed_at=pub_ts,
                published_at=pub_ts,
                evidence_reference=ox_url,
                attributes={"ox_radar_url": ox_url, "risk_score": risk_score, "findings_count": len(findings_list)},
            )
            entities_upserted += 1

            db.upsert_relationship(
                source_id=pkg_id,
                relationship_type="REPORTED_IN",
                target_id=rep_id,
                evidence_source_id=sid,
                report_entity_id=rep_id,
                epistemic_claim="REPORTED",
                evidence_snippet=f"OX.Radar classified {canon_pkg} (risk_score={risk_score}, malicious={is_malicious}).",
                evidence_grade=4,
                observed_at=pub_ts,
                published_at=pub_ts,
                source_reference=ox_url,
            )
            rels_synced += 1

            raw_cves = list(rec.get("cves") or []) + list(rec.get("vulnerabilities") or [])
            seen_cves = set()
            for item in raw_cves:
                cand = str(item.get("cve") or item.get("id") or "") if isinstance(item, dict) else str(item or "")
                vcheck = validate_cve_id(cand.strip(), source_id=sid)
                if not vcheck.get("is_valid_format"):
                    continue
                canon_cve = str(vcheck["canonical_id"])
                if canon_cve in seen_cves:
                    continue
                seen_cves.add(canon_cve)
                vid, _ = db.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name=canon_cve,
                    sub_type="cve",
                    source_id=sid,
                    observed_at=pub_ts,
                    evidence_reference=ox_url,
                )
                entities_upserted += 1
                db.upsert_relationship(
                    source_id=pkg_id,
                    relationship_type="EXPLOITS",
                    target_id=vid,
                    evidence_source_id=sid,
                    report_entity_id=rep_id,
                    epistemic_claim="REPORTED",
                    evidence_snippet=f"OX.Radar linked package {canon_pkg} to vulnerability {canon_cve}.",
                    evidence_grade=4,
                    observed_at=pub_ts,
                    published_at=pub_ts,
                    source_reference=ox_url,
                )
                rels_synced += 1
                db.upsert_relationship(
                    source_id=vid,
                    relationship_type="REPORTED_IN",
                    target_id=rep_id,
                    evidence_source_id=sid,
                    report_entity_id=rep_id,
                    epistemic_claim="REPORTED",
                    evidence_snippet=f"Vulnerability {canon_cve} documented in OX.Radar advisory for {canon_pkg}.",
                    evidence_grade=4,
                    observed_at=pub_ts,
                    published_at=pub_ts,
                    source_reference=ox_url,
                )
                rels_synced += 1

            processed += 1
        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            errors.append(f"{canon_pkg}: {exc}")

    return {
        "detected_format": "ox-radar",
        "source_id": sid,
        "records_processed": processed,
        "entities_upserted": entities_upserted,
        "relationships_synced": rels_synced,
        "skipped": skipped,
        "errors": errors,
    }


def ingest_payload(
    db: Any,
    data: Any,
    *,
    source_id: Optional[str] = None,
    default_scope: Optional[str] = None,
    tenant_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Auto-detect and ingest any supported CTI or multi-cloud security payload into CTIGraphDB.
    """
    fmt = detect_payload_format(data)
    if fmt == "empty-list":
        return {
            "detected_format": fmt,
            "source_id": source_id or "",
            "records_processed": 0,
            "entities_upserted": 0,
            "relationships_synced": 0,
            "skipped": 0,
            "errors": [],
        }

    if fmt == "stix-bundle":
        return _ingest_stix_bundle(db, data, source_id or "stix-import")

    if fmt == "ox-radar":
        return _ingest_ox_radar_export(db, data, source_id or "ox-radar")

    if fmt == "aws-iam-auth-details":
        from cti.trust_analyzer import sync_role_trust_policy

        sid = _ensure_ecosystem_source(db, source_id or "aws-iam-cli")
        roles = data.get("RoleDetailList") or []
        processed = 0
        rels = 0
        errors: List[str] = []
        for role in roles:
            arn = role.get("Arn")
            doc = role.get("AssumeRolePolicyDocument")
            if not arn or not doc:
                continue
            try:
                res = sync_role_trust_policy(
                    db,
                    arn,
                    doc,
                    role_canonical_name=role.get("RoleName"),
                    source_id=sid,
                    observed_at=role.get("CreateDate"),
                )
                processed += 1
                rels += int(res.get("total_trusts") or len(res.get("synced_relationships") or []))
            except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                errors.append(f"Role {arn}: {exc}")
        return {
            "detected_format": fmt,
            "source_id": sid,
            "records_processed": processed,
            "entities_upserted": processed,
            "relationships_synced": rels,
            "skipped": 0,
            "errors": errors,
        }

    if fmt == "aws-iam-trust-policy":
        from cti.trust_analyzer import sync_role_trust_policy

        if not default_scope:
            raise ValueError("AWS trust policy JSON requires --scope <role_arn>.")
        sid = _ensure_ecosystem_source(db, source_id or "aws-iam-cli")
        res = sync_role_trust_policy(db, default_scope, data, source_id=sid)
        return {
            "detected_format": fmt,
            "source_id": sid,
            "records_processed": 1,
            "entities_upserted": 1,
            "relationships_synced": int(res.get("total_trusts") or len(res.get("synced_relationships") or [])),
            "skipped": 0,
            "errors": [],
        }

    if fmt == "aws-cloudtrail":
        from cti.cloudtrail import ingest_cloudtrail_record

        sid = _ensure_ecosystem_source(db, source_id or "aws-cloudtrail")
        records = data.get("Records") if isinstance(data, dict) and "Records" in data else (data if isinstance(data, list) else [data])
        processed = 0
        rels = 0
        errors = []
        for rec in records:
            try:
                res = ingest_cloudtrail_record(db, rec, source_id=sid)
                processed += 1
                rels += 1 if res.get("relationship_created") else int(res.get("relationships_created") or 0)
            except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                errors.append(f"CloudTrail event {rec.get('eventID', '?')}: {exc}")
        return {
            "detected_format": fmt,
            "source_id": sid,
            "records_processed": processed,
            "entities_upserted": processed,
            "relationships_synced": rels,
            "skipped": 0,
            "errors": errors,
        }

    if fmt in ("entra-oauth-grant", "entra-app-role", "entra-federated-cred"):
        from cti.entra_oauth import (
            sync_app_role_assignment,
            sync_federated_identity_credential,
            sync_oauth_permission_grant,
        )

        _ensure_cloud_v10_tables(db)
        _ensure_ecosystem_source(db, source_id or "entra-oauth")
        items = data.get("value") if isinstance(data, dict) and "value" in data else (data if isinstance(data, list) else [data])
        processed = 0
        errors = []
        for item in items:
            sub_fmt = detect_payload_format(item)
            try:
                if sub_fmt == "entra-oauth-grant":
                    sync_oauth_permission_grant(db, item, tenant_id=tenant_id)
                elif sub_fmt == "entra-app-role":
                    sync_app_role_assignment(db, item, tenant_id=tenant_id)
                elif sub_fmt == "entra-federated-cred":
                    sync_federated_identity_credential(db, item, tenant_id=tenant_id)
                processed += 1
            except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError, LookupError) as exc:
                errors.append(f"Entra OAuth record {item.get('id', '?')}: {exc}")
        return {
            "detected_format": fmt,
            "source_id": source_id or "entra-oauth",
            "records_processed": processed,
            "entities_upserted": processed,
            "relationships_synced": processed,
            "skipped": 0,
            "errors": errors,
        }

    if fmt in ("entra-audit-logs", "entra-signin-logs"):
        from cti.entra_telemetry import ingest_entra_telemetry_record

        _ensure_cloud_v10_tables(db)
        sid = _ensure_ecosystem_source(db, source_id or ("entra-audit" if fmt == "entra-audit-logs" else "entra-signin"))
        items = data.get("value") if isinstance(data, dict) and "value" in data else (data if isinstance(data, list) else [data])
        processed = 0
        rels = 0
        errors = []
        for item in items:
            try:
                res = ingest_entra_telemetry_record(db, item, source_id=sid, tenant_id=tenant_id)
                processed += 1
                rels += 1 if res.get("relationship_created") else len(res.get("synced_relationships") or [])
            except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                errors.append(f"Entra telemetry record: {exc}")
        return {
            "detected_format": fmt,
            "source_id": sid,
            "records_processed": processed,
            "entities_upserted": processed,
            "relationships_synced": rels,
            "skipped": 0,
            "errors": errors,
        }

    if fmt == "gcp-iam-policy":
        from cti.gcp_iam import sync_gcp_iam_policy

        sid = _ensure_ecosystem_source(db, source_id or "gcp-iam-cli")
        resource_id = default_scope or (data.get("resource") if isinstance(data, dict) else None)
        if not resource_id:
            raise ValueError("GCP IAM policy JSON requires --scope <projects/project-id or organizations/org-id>.")
        res = sync_gcp_iam_policy(db, resource_id, data, source_id=sid)
        synced = int(res.get("total_synced_relationships") or len(res.get("synced_relationships") or []))
        return {
            "detected_format": fmt,
            "source_id": sid,
            "records_processed": len(data.get("bindings") or []),
            "entities_upserted": max(1, synced),
            "relationships_synced": synced,
            "skipped": 0,
            "errors": [],
        }

    if fmt == "gcp-audit-logs":
        from cti.gcp_audit import ingest_gcp_audit_batch

        sid = _ensure_ecosystem_source(db, source_id or "gcp-audit")
        res = ingest_gcp_audit_batch(db, data, source_id=sid)
        return {
            "detected_format": fmt,
            "source_id": sid,
            "records_processed": res["total"],
            "entities_upserted": res["total"],
            "relationships_synced": res["created"],
            "linked_source_ips": res["linked_source_ips"],
            "skipped": res["duplicates"] + res["failed_operations"],
            "errors": [r["error"] for r in res["results"] if r.get("status") == "ERROR"],
        }

    if fmt == "k8s-audit-logs":
        from cti.kubernetes import ingest_k8s_audit_batch

        sid = _ensure_ecosystem_source(db, source_id or "k8s-audit")
        res = ingest_k8s_audit_batch(db, data, cluster_name=default_scope or "default-cluster", source_id=sid)
        return {
            "detected_format": fmt,
            "source_id": sid,
            "records_processed": res["total"],
            "entities_upserted": res["total"],
            "relationships_synced": res["created"],
            "linked_source_ips": res["linked_source_ips"],
            "skipped": res["duplicates"] + res["failed_operations"],
            "errors": [],
        }

    if fmt == "k8s-resources":
        from cti.kubernetes import ingest_k8s_resources

        sid = _ensure_ecosystem_source(db, source_id or "k8s-audit")
        res = ingest_k8s_resources(
            db,
            data,
            cluster_name=default_scope or "default-cluster",
            source_id=sid,
        )
        return {
            "detected_format": fmt,
            "source_id": sid,
            "records_processed": res["processed_objects"],
            "entities_upserted": len(set(res["entity_ids"])),
            "relationships_synced": len(res["workload_identity_bridges"]) + len(res["privileged_roles"]),
            "workload_identity_bridges": res["workload_identity_bridges"],
            "privileged_roles": res["privileged_roles"],
            "escape_capable_pods": res["escape_capable_pods"],
            "skipped": 0,
            "errors": [],
        }

    raise ValueError(f"Unsupported or unrecognized payload format '{fmt}'.")


def ingest_path(
    db: Any,
    target_path: Path,
    *,
    source_id: Optional[str] = None,
    default_scope: Optional[str] = None,
    tenant_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Ingest a single JSON file or recursively ingest all `.json` files in a directory."""
    p = Path(target_path)
    if not p.exists():
        raise FileNotFoundError(f"Ingestion path does not exist: {p}")

    files = [p] if p.is_file() else sorted(p.rglob("*.json"))
    totals: Dict[str, Any] = {
        "files_processed": 0,
        "formats": [],
        "records_processed": 0,
        "entities_upserted": 0,
        "relationships_synced": 0,
        "skipped": 0,
        "errors": [],
    }
    for fpath in files:
        try:
            payload = json.loads(fpath.read_text(encoding="utf-8"))
            res = ingest_payload(
                db,
                payload,
                source_id=source_id,
                default_scope=default_scope,
                tenant_id=tenant_id,
            )
            totals["files_processed"] += 1
            if res["detected_format"] not in totals["formats"]:
                totals["formats"].append(res["detected_format"])
            totals["records_processed"] += res["records_processed"]
            totals["entities_upserted"] += res["entities_upserted"]
            totals["relationships_synced"] += res["relationships_synced"]
            totals["skipped"] += res["skipped"]
            totals["errors"].extend(res["errors"])
        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError, LookupError) as exc:
            totals["errors"].append(f"{fpath.name}: {exc}")
    return totals


def collect_live_cloud_snapshot(
    db: Any,
    provider: str,
    *,
    scope_id: Optional[str] = None,
    tenant_id: Optional[str] = None,
    timeout_sec: int = 30,
) -> Dict[str, Any]:
    """
    Invoke local read-only cloud CLI (`aws`, `az`, or `gcloud`) in a strict non-shell
    subprocess to pull active IAM policies / OAuth grants directly into CTIGraphDB.
    """
    prov = provider.strip().lower()
    if prov == "aws":
        if not shutil.which("aws"):
            return {"status": "CLI_NOT_FOUND", "provider": "aws", "error": "AWS CLI (`aws`) not installed on PATH."}
        cmd = ["aws", "iam", "get-account-authorization-details", "--output", "json"]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec, check=False)
        if proc.returncode != 0:
            return {"status": "CLI_ERROR", "provider": "aws", "error": proc.stderr.strip() or f"Exit code {proc.returncode}"}
        res = ingest_payload(db, json.loads(proc.stdout), source_id="aws-iam-cli")
        res["status"] = "OK"
        res["provider"] = "aws"
        return res

    if prov in ("azure", "entra"):
        if not shutil.which("az"):
            return {"status": "CLI_NOT_FOUND", "provider": "azure", "error": "Azure CLI (`az`) not installed on PATH."}
        cmd = ["az", "rest", "--method", "get", "--url", "https://graph.microsoft.com/v1.0/oauth2PermissionGrants"]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec, check=False)
        if proc.returncode != 0:
            return {"status": "CLI_ERROR", "provider": "azure", "error": proc.stderr.strip() or f"Exit code {proc.returncode}"}
        res = ingest_payload(db, json.loads(proc.stdout), source_id="entra-oauth", tenant_id=tenant_id)
        res["status"] = "OK"
        res["provider"] = "azure"
        return res

    if prov == "gcp":
        if not scope_id:
            return {"status": "MISSING_SCOPE", "provider": "gcp", "error": "GCP live scan requires --scope <project_id>."}
        proj = scope_id.replace("projects/", "").strip()
        if not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", proj):
            return {"status": "INVALID_SCOPE", "provider": "gcp", "error": f"Invalid GCP project ID '{proj}'."}
        if not shutil.which("gcloud"):
            return {"status": "CLI_NOT_FOUND", "provider": "gcp", "error": "Google Cloud CLI (`gcloud`) not installed on PATH."}
        cmd = ["gcloud", "projects", "get-iam-policy", proj, "--format=json"]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec, check=False)
        if proc.returncode != 0:
            return {"status": "CLI_ERROR", "provider": "gcp", "error": proc.stderr.strip() or f"Exit code {proc.returncode}"}
        res = ingest_payload(db, json.loads(proc.stdout), source_id="gcp-iam-cli", default_scope=f"projects/{proj}")
        # Best-effort read-only Cloud Audit Log pull for the same project
        audit_cmd = [
            "gcloud", "logging", "read",
            'logName:"cloudaudit.googleapis.com"',
            f"--project={proj}",
            "--limit=200",
            "--format=json",
        ]
        audit_proc = subprocess.run(audit_cmd, capture_output=True, text=True, timeout=timeout_sec, check=False)
        if audit_proc.returncode == 0 and audit_proc.stdout.strip():
            try:
                audit_items = json.loads(audit_proc.stdout)
                if isinstance(audit_items, list) and audit_items:
                    ares = ingest_payload(db, audit_items, source_id="gcp-audit", default_scope=f"projects/{proj}")
                    res["gcp_audit_ingested"] = ares.get("records_processed", 0)
            except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError):
                pass
        res["status"] = "OK"
        res["provider"] = "gcp"
        return res

    if prov in ("k8s", "kubernetes", "eks", "gke", "aks"):
        if not shutil.which("kubectl"):
            return {"status": "CLI_NOT_FOUND", "provider": prov, "error": "Kubernetes CLI (`kubectl`) not installed on PATH."}
        cmd = [
            "kubectl", "get",
            "serviceaccounts,roles,clusterroles,rolebindings,clusterrolebindings,pods",
            "--all-namespaces",
            "-o", "json",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec, check=False)
        if proc.returncode != 0:
            return {"status": "CLI_ERROR", "provider": prov, "error": proc.stderr.strip() or f"Exit code {proc.returncode}"}
        from cti.kubernetes import ingest_k8s_resources

        kres = ingest_k8s_resources(
            db,
            json.loads(proc.stdout),
            cluster_name=scope_id or f"{prov}-cluster",
            provider_platform=prov,
            source_id=_ensure_ecosystem_source(db, "k8s-audit"),
        )
        return {
            "status": "OK",
            "provider": prov,
            "detected_format": "k8s-resources",
            "records_processed": kres["processed_objects"],
            "entities_upserted": len(set(kres["entity_ids"])),
            "relationships_synced": len(kres["workload_identity_bridges"]) + len(kres["privileged_roles"]),
            **kres,
        }

    raise ValueError(f"Unsupported cloud provider '{provider}'. Expected 'aws', 'azure', 'gcp', or 'k8s'/'eks'/'gke'/'aks'.")


def export_investigation_markdown(
    assessment: Dict[str, Any],
    detections: Optional[Dict[str, Any]] = None,
) -> str:
    """Export a 15-section Horus-Intel CTI Investigation Dossier as structured Markdown."""
    prof = assessment.get("2_entity_profile") or {}
    exec_sum = assessment.get("1_executive_summary") or {}
    conf = assessment.get("12_intelligence_confidence") or {}

    lines: List[str] = [
        f"# Horus-Intel CTI Investigation Dossier: {prof.get('canonical_name', 'Unknown')}",
        "",
        f"- **STIX ID:** `{prof.get('id', 'N/A')}`",
        f"- **Entity Type:** `{prof.get('entity_type')}` ({prof.get('sub_type') or prof.get('entity_subtype') or 'canonical'})",
        f"- **Provider / Scope:** `{prof.get('provider') or 'CTI/Multi'}` | `{prof.get('account_scope_id') or prof.get('tenant_id') or 'Global'}`",
        f"- **Composite Confidence:** **{conf.get('confidence_score', 'N/A')}/100** | **Freshness:** `{conf.get('freshness_score', 1.0)}`",
    ]
    if assessment.get("historical_mode"):
        lines.append(f"- **Historical As-Of Mode:** `{assessment.get('as_of_timestamp')}`")

    lines.extend(["", "## 1. Executive Summary", "", "### Verified Facts (`CONFIRMED` / `REPORTED`)"])
    for vf in exec_sum.get("verified_facts") or []:
        lines.append(f"- {vf}")

    lines.extend(["", "### Analytical Assessments (`ASSESSED` / `INFERRED` / `UNVERIFIED`)"])
    for aa in exec_sum.get("analytical_assessments") or []:
        lines.append(f"- {aa}")

    def _md_table(title: str, items: Sequence[Dict[str, Any]]) -> None:
        if not items:
            return
        lines.extend(["", f"## {title}", "", "| Entity | Relationship | Epistemic Tier | Confidence | Evidence |", "| :--- | :--- | :--- | ---: | :--- |"])
        for it in items[:20]:
            ev_list = it.get("evidence") or []
            snip = (ev_list[0].get("evidence_snippet") if ev_list else "Direct observation") or ""
            snip_clean = str(snip).replace("|", "\\|").replace("\n", " ")[:120]
            lines.append(
                f"| `{it.get('canonical_name')}` | `{it.get('relationship_type')}` | **{it.get('epistemic_status')}** | {it.get('relationship_confidence')}/100 | {snip_clean} |"
            )

    _md_table("3. Associated Threat Actors", assessment.get("3_associated_threat_actors") or [])
    _md_table("4. Malware Families & Dual-Use Tools", assessment.get("4_malware_and_tools") or [])
    _md_table("5. Related Campaigns", assessment.get("5_related_campaigns") or [])
    _md_table("6. IOC Collections", assessment.get("6_ioc_collections") or [])
    _md_table("7. Infrastructure & Hosting", assessment.get("7_infrastructure_relationships") or [])
    _md_table("8. Exploited Vulnerabilities", assessment.get("8_exploited_vulnerabilities") or [])
    _md_table("9. MITRE ATT&CK Techniques", assessment.get("9_mitre_attack_mapping") or [])

    # Cloud Identity Attack Paths Summary
    for key, label in (
        ("aws_identity_attack_paths", "AWS Identity Attack Paths"),
        ("entra_identity_attack_paths", "Microsoft Entra Identity Attack Paths"),
        ("gcp_identity_attack_paths", "Google Cloud Identity Attack Paths"),
        ("k8s_attack_paths", "Kubernetes RBAC & Workload Identity Attack Paths"),
    ):
        ap = assessment.get(key) or {}
        paths = ap.get("paths") or []
        if paths:
            lines.extend(["", f"## {label}"])
            for idx, p in enumerate(paths[:10], 1):
                src_p = (p.get("starting_principal") or p.get("starting_entity") or {}).get("canonical_name", "?")
                dst_p = (p.get("target_resource") or p.get("target_entity") or {}).get("canonical_name", "?")
                lines.append(
                    f"{idx}. **{p.get('scenario_type')}** (`{p.get('overall_evidence_classification')}`): "
                    f"`{src_p}` -> `{dst_p}` ({len(p.get('segments') or [])} hops)"
                )

    gaps = assessment.get("13_conflicting_or_missing_information") or []
    lines.extend(["", "## 13. Conflicting or Missing Information"])
    if gaps:
        for g in gaps:
            lines.append(f"- {g}")
    else:
        lines.append("- No conflicts or intelligence gaps detected.")

    lines.extend(["", "## 14. Defensive Recommendations"])
    for r in assessment.get("14_defensive_recommendations") or []:
        lines.append(f"- {r}")

    lines.extend(["", "## 15. Threat-Hunting Hypotheses"])
    for idx, h in enumerate(assessment.get("15_potential_threat_hunting_hypotheses") or [], 1):
        lines.append(f"- **Hypothesis #{idx}:** {h.get('hypothesis')} *(Sources: {h.get('data_sources')})*")

    if assessment.get("ai_analytical_synthesis"):
        ai_meta = assessment.get("ai_analyst_metadata") or {}
        provider_label = str(ai_meta.get("provider") or "llm").upper()
        model_label = str(ai_meta.get("model") or "auto")
        privacy_note = (
            "Local Private / Offline (Ollama)"
            if ai_meta.get("local_private")
            else "External Cloud LLM"
        )
        lines.extend(
            [
                "",
                "## 16. AI Analytical Synthesis",
                f"- **Model:** `{provider_label}:{model_label}`",
                f"- **Privacy Mode:** {privacy_note}",
                "",
                str(assessment["ai_analytical_synthesis"]).strip(),
            ]
        )

    if detections and detections.get("rules"):
        lines.extend(["", "## Appendix: Compiled Detection-as-Code Rules"])
        rules = detections["rules"]
        for s in rules.get("sigma") or []:
            lines.extend(["", f"### Sigma Rule: `{s['name']}`", "", "```yaml", s["yaml"].strip(), "```"])
        if rules.get("kql"):
            lines.extend(["", "### Microsoft Sentinel KQL", "", "```kql", rules["kql"].strip(), "```"])
        if rules.get("athena"):
            lines.extend(["", "### AWS Athena / CloudTrail SQL", "", "```sql", rules["athena"].strip(), "```"])
        if rules.get("gcp"):
            lines.extend(["", "### GCP Cloud Logging Filter", "", "```text", rules["gcp"].strip(), "```"])

    return "\n".join(lines) + "\n"
