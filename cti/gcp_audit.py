"""
CloudSentinel Phase 4B.3.5D — GCP Cloud Audit Log Runtime Telemetry Engine
===========================================================================
Deterministic normalization, temporal provenance, graph synchronization,
and automatic source-IP indicator correlation for Google Cloud Audit Logs:

- Admin Activity (`cloudaudit.googleapis.com%2Factivity`)
- Data Access (`cloudaudit.googleapis.com%2Fdata_access`)
- System Event / Policy Denied (`cloudaudit.googleapis.com%2Fsystem_event` / `policy`)
- IAM Credentials / STS Impersonation (`GenerateAccessToken`, `SignJwt`, `ExchangeToken`)

Maintains CloudSentinel's strict epistemic boundary:
- Failed audit events (`status.code != 0`) NEVER create active privilege/access edges;
  they are preserved in `observation_history` and still correlate any external `callerIp`.
- Successful token impersonation / data access is evidence of runtime activity, not
  automatically a verdict of malicious compromise.
"""

from __future__ import annotations

import hashlib
import json
import requests
import re
from typing import Any, Dict, Iterable, List, Optional, Union

from cti.gcp_ontology import classify_gcp_service_account, normalize_gcp_identifier, parse_gcp_scope
from cti.models import now_utc_iso
from cti.scoring import parse_and_validate_timestamp
from cti.temporal import parse_as_of_timestamp


GCP_IMPERSONATION_METHODS = frozenset({
    "GenerateAccessToken",
    "GenerateIdToken",
    "SignBlob",
    "SignJwt",
    "GetOpenIdToken",
    "ExchangeToken",
    "Google.Iam.Credentials.V1.IAMCredentials.GenerateAccessToken",
    "Google.Iam.Credentials.V1.IAMCredentials.GenerateIdToken",
    "Google.Iam.Credentials.V1.IAMCredentials.SignBlob",
    "Google.Iam.Credentials.V1.IAMCredentials.SignJwt",
    "google.iam.credentials.v1.IAMCredentials.GenerateAccessToken",
    "google.iam.credentials.v1.IAMCredentials.GenerateIdToken",
    "google.iam.credentials.v1.IAMCredentials.SignBlob",
    "google.iam.credentials.v1.IAMCredentials.SignJwt",
    "google.identity.sts.v1.SecurityTokenService.ExchangeToken",
})

GCP_CONTROL_PLANE_PREFIXES = (
    "SetIamPolicy",
    "CreateServiceAccount",
    "CreateServiceAccountKey",
    "UploadServiceAccountKey",
    "CreateRole",
    "UpdateRole",
    "PatchRole",
    "CreateCluster",
    "UpdateCluster",
    "SetMasterAuth",
    "CreateInstance",
    "SetMetadata",
    "SetCommonInstanceMetadata",
    "Insert",
    "Update",
    "Patch",
    "Delete",
    "Create",
)

GCP_DATA_ACCESS_HINTS = (
    "AccessSecretVersion",
    "secretmanager",
    "storage.objects.",
    "bigquery.tables.",
    "bigquery.jobs.",
    "sql.",
    ".get",
    ".list",
    ".read",
    ".export",
)

_PROJECT_FROM_RESOURCE_RE = re.compile(r"projects/([^/]+)")
_SA_FROM_RESOURCE_RE = re.compile(r"serviceAccounts/([^/\s]+@[^/\s]+)")


def _compute_payload_hash(payload: Dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _normalize_utc_ts(raw_ts: Optional[str]) -> str:
    if raw_ts is None or not str(raw_ts).strip():
        return now_utc_iso()
    res = parse_and_validate_timestamp(str(raw_ts).strip())
    if res.get("is_valid") and res.get("normalized_utc"):
        return str(res["normalized_utc"])
    return now_utc_iso()


def _short_method_name(method_name: str) -> str:
    if not method_name:
        return ""
    return method_name.rsplit(".", 1)[-1]


def _classify_audit_action(service_name: str, method_name: str, log_name: str) -> str:
    short = _short_method_name(method_name)
    if (
        method_name in GCP_IMPERSONATION_METHODS
        or short in GCP_IMPERSONATION_METHODS
        or ("iamcredentials" in service_name.lower() and short in ("GenerateAccessToken", "GenerateIdToken", "SignBlob", "SignJwt"))
        or ("sts.googleapis.com" in service_name.lower() and "ExchangeToken" in short)
    ):
        return "IMPERSONATION"

    lower_method = method_name.lower()
    lower_service = service_name.lower()
    if any(hint.lower() in lower_method or hint.lower() in lower_service for hint in GCP_DATA_ACCESS_HINTS):
        if "data_access" in log_name.lower() or "AccessSecretVersion" in method_name or "storage.objects" in lower_method:
            return "DATA_ACCESS"

    if short.startswith(GCP_CONTROL_PLANE_PREFIXES) or "setiampolicy" in lower_method or "createserviceaccountkey" in lower_method:
        return "CONTROL_PLANE"

    if "data_access" in log_name.lower():
        return "DATA_ACCESS"
    return "CONTROL_PLANE"


def _extract_scope_from_resource_name(resource_name: str, labels: Dict[str, Any]) -> str:
    if labels.get("project_id"):
        return str(labels["project_id"]).strip()
    if labels.get("organization_id"):
        return f"organizations/{labels['organization_id']}"
    if labels.get("folder_id"):
        return f"folders/{labels['folder_id']}"
    if resource_name:
        scope_res = parse_gcp_scope(resource_name)
        if scope_res.get("is_valid") and scope_res.get("account_scope_id"):
            return scope_res["account_scope_id"]
        m = _PROJECT_FROM_RESOURCE_RE.search(resource_name)
        if m and m.group(1) != "-":
            return m.group(1)
    return "UNSCOPED"


def _resolve_principal_descriptor(email: str, scope_hint: str) -> Dict[str, Any]:
    clean = (email or "").strip()
    if not clean:
        return {
            "native_id": "",
            "canonical_name": "",
            "entity_subtype": "user",
            "account_scope_id": scope_hint or "UNSCOPED",
        }
    norm = normalize_gcp_identifier(clean, account_scope_id=scope_hint)
    if norm.get("is_valid"):
        return {
            "native_id": norm["native_id"],
            "canonical_name": clean.lower(),
            "entity_subtype": norm.get("entity_subtype") or "user",
            "account_scope_id": norm.get("account_scope_id") or scope_hint or "UNSCOPED",
        }
    if clean.endswith("gserviceaccount.com"):
        sa_info = classify_gcp_service_account(clean)
        meta = sa_info.get("metadata") or {}
        scoped = scope_hint
        if (not scoped or scoped == "UNSCOPED") and meta.get("project_id"):
            scoped = f"projects/{meta['project_id']}"
        elif (not scoped or scoped == "UNSCOPED") and meta.get("project_number"):
            scoped = f"projects/{meta['project_number']}"
        return {
            "native_id": clean.lower(),
            "canonical_name": clean.lower(),
            "entity_subtype": "service-account",
            "account_scope_id": scoped or "UNSCOPED",
        }
    return {
        "native_id": clean.lower(),
        "canonical_name": clean.lower(),
        "entity_subtype": "service-account" if "@" in clean and clean.endswith(".gserviceaccount.com") else "user",
        "account_scope_id": scope_hint or "UNSCOPED",
    }


def _resolve_target_resource_descriptor(resource_name: str, service_name: str, scope_hint: str) -> Dict[str, Any]:
    raw = (resource_name or "").strip()
    m_sa = _SA_FROM_RESOURCE_RE.search(raw)
    if m_sa:
        sa_desc = _resolve_principal_descriptor(m_sa.group(1), scope_hint)
        return {
            "entity_type": "cloud-principal",
            "entity_subtype": sa_desc["entity_subtype"],
            "native_id": sa_desc["native_id"],
            "raw_native_id": sa_desc["native_id"],
            "canonical_name": sa_desc["canonical_name"],
            "account_scope_id": sa_desc["account_scope_id"],
        }

    # Canonicalize multi-segment GCP resource paths (e.g. projects/<p>/secrets/<s>) to //service.googleapis.com/...
    candidate = raw
    if (
        raw
        and not raw.startswith("//")
        and raw.count("/") >= 2
        and raw.split("/", 1)[0] in ("projects", "organizations", "folders")
    ):
        svc = service_name if ".googleapis.com" in service_name else "cloudresourcemanager.googleapis.com"
        candidate = f"//{svc}/{raw}"

    lower = raw.lower()
    inferred_sub = "generic-resource"
    if "/secrets/" in lower or "secretmanager" in service_name.lower():
        inferred_sub = "secret-vault"
    elif "/buckets/" in lower or raw.startswith("gs://") or "storage" in service_name.lower():
        inferred_sub = "gcs-bucket"
    elif "/clusters/" in lower or "container.googleapis.com" in service_name.lower():
        inferred_sub = "container-cluster"
    elif "/instances/" in lower or "compute.googleapis.com" in service_name.lower():
        inferred_sub = "compute-instance"
    elif "/cryptoKeys/" in lower or "cloudkms" in service_name.lower():
        inferred_sub = "kms-key"
    elif "/roles/" in lower:
        inferred_sub = "iam-policy"

    norm = normalize_gcp_identifier(candidate, account_scope_id=scope_hint, entity_subtype=inferred_sub if candidate.startswith("//") else None) if candidate else {"is_valid": False}
    if norm.get("is_valid"):
        sub = norm.get("entity_subtype") or inferred_sub
        if sub == "generic-resource" and inferred_sub != "generic-resource":
            sub = inferred_sub
        etype = "cloud-principal" if sub in ("service-account", "default-service-account", "service-agent", "workload-identity") else "cloud-resource"
        return {
            "entity_type": etype,
            "entity_subtype": sub,
            "native_id": norm["native_id"],
            "raw_native_id": norm["native_id"],
            "canonical_name": raw.split("/")[-1] or raw,
            "account_scope_id": norm.get("account_scope_id") or scope_hint or "UNSCOPED",
        }

    canon_name = candidate or f"//{service_name or 'cloudresourcemanager.googleapis.com'}/{scope_hint}"
    return {
        "entity_type": "cloud-resource",
        "entity_subtype": inferred_sub,
        "native_id": canon_name,
        "raw_native_id": raw or canon_name,
        "canonical_name": (raw or canon_name).rsplit("/", 1)[-1] or canon_name,
        "account_scope_id": scope_hint or "UNSCOPED",
    }


def parse_gcp_audit_log(
    raw_record: Union[str, Dict[str, Any]],
    *,
    observed_at: Optional[str] = None,
    collected_at: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Parse and normalize a raw Google Cloud Audit Log `LogEntry` into a deterministic dictionary.
    Does not mutate the database.
    """
    if isinstance(raw_record, str):
        payload = json.loads(raw_record)
    elif isinstance(raw_record, dict):
        payload = dict(raw_record)
    else:
        raise ValueError("raw_record must be a JSON string or dict")

    proto = payload.get("protoPayload") or payload.get("auditLog") or payload
    if not isinstance(proto, dict):
        raise ValueError("Invalid GCP audit payload: protoPayload must be an object")

    resource_block = payload.get("resource") or {}
    resource_labels = resource_block.get("labels") or {}
    auth_info = proto.get("authenticationInfo") or {}
    req_meta = proto.get("requestMetadata") or {}
    status_block = proto.get("status") or {}

    method_name = str(proto.get("methodName") or "").strip()
    service_name = str(proto.get("serviceName") or "").strip()
    resource_name = str(proto.get("resourceName") or "").strip()
    log_name = str(payload.get("logName") or "").strip()

    if not method_name and not resource_name and not auth_info.get("principalEmail"):
        raise ValueError("Unrecognized GCP Audit Log entry: missing methodName/resourceName/principalEmail")

    principal_email = str(auth_info.get("principalEmail") or "").strip()
    principal_subject = str(auth_info.get("principalSubject") or "").strip()
    delegation_chain: List[str] = []
    for step in auth_info.get("serviceAccountDelegationInfo") or []:
        if not isinstance(step, dict):
            continue
        fp = step.get("firstPartyPrincipal") or {}
        tp = step.get("thirdPartyPrincipal") or {}
        if fp.get("principalEmail"):
            delegation_chain.append(str(fp["principalEmail"]).strip())
        elif tp.get("thirdPartyClaims", {}).get("email"):
            delegation_chain.append(str(tp["thirdPartyClaims"]["email"]).strip())

    # Target service account for iamcredentials calls is often inside resourceName
    target_sa_email: Optional[str] = None
    m_sa = _SA_FROM_RESOURCE_RE.search(resource_name)
    if m_sa:
        target_sa_email = m_sa.group(1).strip().lower()

    status_code = status_block.get("code")
    is_success = status_code in (None, 0, "0")
    error_message = status_block.get("message")

    ev_time_raw = observed_at or payload.get("timestamp") or proto.get("timestamp")
    ev_ts = _normalize_utc_ts(ev_time_raw)
    recv_raw = collected_at or payload.get("receiveTimestamp")
    coll_ts = _normalize_utc_ts(recv_raw)

    payload_hash = _compute_payload_hash(payload)
    insert_id = str(payload.get("insertId") or "").strip()
    dedup_key = f"gcp_audit:{log_name or service_name or 'audit'}:{insert_id or payload_hash[:24]}"

    scope = _extract_scope_from_resource_name(resource_name, resource_labels)
    action_kind = _classify_audit_action(service_name, method_name, log_name)
    caller_ip = str(req_meta.get("callerIp") or "").strip() or None
    user_agent = str(req_meta.get("callerSuppliedUserAgent") or "").strip() or None

    return {
        "insert_id": insert_id or payload_hash[:24],
        "dedup_key": dedup_key,
        "log_name": log_name,
        "service_name": service_name,
        "method_name": method_name,
        "short_method": _short_method_name(method_name),
        "resource_name": resource_name,
        "resource_type": resource_block.get("type"),
        "account_scope_id": scope,
        "principal_email": principal_email,
        "principal_subject": principal_subject,
        "delegation_chain": delegation_chain,
        "target_sa_email": target_sa_email,
        "caller_ip": caller_ip,
        "user_agent": user_agent,
        "status_code": status_code if status_code is not None else 0,
        "error_message": error_message,
        "is_success": bool(is_success),
        "action_kind": action_kind,
        "observed_at": ev_ts,
        "collected_at": coll_ts,
        "published_at": ev_ts,
        "payload_hash": payload_hash,
        "authorization_info": proto.get("authorizationInfo") or [],
    }


def ingest_gcp_audit_log(
    graph_db: Any,
    raw_record: Union[str, Dict[str, Any]],
    *,
    source_id: str = "gcp-audit",
    observed_at: Optional[str] = None,
    collected_at: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Ingest a Google Cloud Audit Log entry into the canonical property graph:
    - Idempotent deduplication via `dedup_key`
    - Upserts actor (`cloud-principal`), target (`cloud-principal` or `cloud-resource`),
      and optional delegation chain hops
    - Links public `callerIp` to canonical `indicator` (`ipv4-addr`) via `COMMUNICATES_WITH`
    - Creates `ASSUMED_IDENTITY`, `INVOKED_CONTROL_PLANE`, or `ACCESSED_RESOURCE` on success
    - Preserves failures in `observation_history` without forging active privilege edges
    """
    parsed = parse_gcp_audit_log(raw_record, observed_at=observed_at, collected_at=collected_at)
    dedup_key = parsed["dedup_key"]
    conn = graph_db.conn

    existing = conn.execute(
        "SELECT id FROM relationship_evidence WHERE source_reference = ?",
        (dedup_key,),
    ).fetchone()
    if not existing:
        existing = conn.execute(
            "SELECT id FROM observation_history WHERE source_reference = ?",
            (dedup_key,),
        ).fetchone()
    if existing:
        return {
            "status": "DUPLICATE_EVENT",
            "event_id": parsed["insert_id"],
            "dedup_key": dedup_key,
            "relationship_created": False,
            "message": "GCP audit event already ingested (dedup_key match).",
            "payload_hash": parsed["payload_hash"],
        }

    # Ensure source exists if custom source_id provided
    if not conn.execute("SELECT id FROM sources WHERE id = ?", (source_id,)).fetchone():
        graph_db.register_source(
            source_id=source_id,
            name="Google Cloud Audit Logs",
            admiralty_reliability="B",
            source_type="cloud-telemetry",
            url="https://cloud.google.com/logging/docs/audit",
            reliability_rationale="First-party Google Cloud control-plane and data-access audit telemetry.",
        )

    scope = parsed["account_scope_id"]
    actor_id: Optional[str] = None
    actor_cname: str = parsed["principal_email"] or parsed["principal_subject"] or "gcp-anonymous"

    if parsed["principal_email"] or parsed["principal_subject"]:
        p_desc = _resolve_principal_descriptor(
            parsed["principal_email"] or parsed["principal_subject"],
            scope,
        )
        actor_cname = p_desc["canonical_name"] or actor_cname
        actor_id, _ = graph_db.upsert_entity(
            canonical_name=actor_cname,
            entity_type="cloud-principal",
            source_id=source_id,
            provider="gcp",
            account_scope_id=p_desc["account_scope_id"],
            native_id=p_desc["native_id"] or actor_cname,
            raw_native_id=parsed["principal_email"] or parsed["principal_subject"],
            entity_subtype=p_desc["entity_subtype"],
            observed_at=parsed["observed_at"],
            collected_at=parsed["collected_at"],
        )

    # Link caller IP to canonical indicator if present & public
    source_ip_indicator_id: Optional[str] = None
    if actor_id and parsed["caller_ip"]:
        source_ip_indicator_id = graph_db.link_runtime_source_ip(
            principal_id=actor_id,
            source_ip=parsed["caller_ip"],
            source_id=source_id,
            principal_label=actor_cname,
            observed_at=parsed["observed_at"],
            collected_at=parsed["collected_at"],
            source_reference=dedup_key,
            event_summary=(
                f"GCP audit event '{parsed['method_name']}' executed by '{actor_cname}' "
                f"from IP {parsed['caller_ip']} (status_code={parsed['status_code']})."
            ),
        )

    # Resolve target entity
    target_desc = _resolve_target_resource_descriptor(
        parsed["resource_name"],
        parsed["service_name"],
        scope,
    )
    target_id, _ = graph_db.upsert_entity(
        canonical_name=target_desc["canonical_name"],
        entity_type=target_desc["entity_type"],
        source_id=source_id,
        provider="gcp",
        account_scope_id=target_desc["account_scope_id"],
        native_id=target_desc["native_id"],
        raw_native_id=target_desc["raw_native_id"],
        entity_subtype=target_desc["entity_subtype"],
        observed_at=parsed["observed_at"],
        collected_at=parsed["collected_at"],
    )

    if not parsed["is_success"]:
        rec_eid = actor_id or target_id
        if rec_eid:
            conn.execute(
                """
                INSERT INTO observation_history (
                    entity_id, source_id, source_name, original_value, normalized_value,
                    threat_type, attributes_json, source_reliability, information_credibility,
                    source_claim_status, is_benign_claim, published_at, first_observed_at,
                    last_observed_at, collected_at, source_reference, evidence_snippet
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec_eid,
                    source_id,
                    "Google Cloud Audit Logs",
                    parsed["method_name"],
                    parsed["method_name"],
                    "gcp-audit-failure",
                    json.dumps(parsed),
                    "B",
                    "2",
                    "REPORTED",
                    0,
                    parsed["published_at"],
                    parsed["observed_at"],
                    parsed["observed_at"],
                    parsed["collected_at"],
                    dedup_key,
                    f"GCP audit operation failed (code={parsed['status_code']}): {parsed['method_name']} ({parsed.get('error_message') or 'denied'})",
                ),
            )
            conn.commit()
        return {
            "status": "FAILED_OPERATION",
            "event_id": parsed["insert_id"],
            "dedup_key": dedup_key,
            "actor_entity_id": actor_id,
            "target_entity_id": target_id,
            "source_ip_indicator_id": source_ip_indicator_id,
            "relationship_created": False,
            "message": f"GCP audit operation failed (status.code={parsed['status_code']}); no active edge created.",
        }

    # Determine canonical relationship type
    action_kind = parsed["action_kind"]
    if action_kind == "IMPERSONATION" and target_desc["entity_type"] == "cloud-principal":
        rel_type = "ASSUMED_IDENTITY"
        status_label = "ASSUMED_IDENTITY_CREATED"
    elif action_kind == "DATA_ACCESS":
        rel_type = "ACCESSED_RESOURCE"
        status_label = "ACCESSED_RESOURCE_CREATED"
    else:
        rel_type = "INVOKED_CONTROL_PLANE"
        status_label = "INVOKED_CONTROL_PLANE_CREATED"

    rel_attrs = {
        "event_id": parsed["insert_id"],
        "service_name": parsed["service_name"],
        "method_name": parsed["method_name"],
        "short_method": parsed["short_method"],
        "resource_name": parsed["resource_name"],
        "caller_ip": parsed["caller_ip"],
        "user_agent": parsed["user_agent"],
        "delegation_chain": parsed["delegation_chain"],
        "action_kind": action_kind,
        "payload_hash": parsed["payload_hash"],
    }

    rel_id: Optional[str] = None
    if actor_id and target_id:
        snippet = (
            f"GCP Cloud Audit '{parsed['method_name']}' ({parsed['service_name']}): "
            f"principal '{actor_cname}' targeted '{parsed['resource_name'] or target_desc['canonical_name']}'."
        )
        rel_id, _ = graph_db.upsert_relationship(
            source_id=actor_id,
            relationship_type=rel_type,
            target_id=target_id,
            evidence_source_id=source_id,
            epistemic_claim="OBSERVED",
            evidence_snippet=snippet,
            evidence_grade=4,
            observed_at=parsed["observed_at"],
            collected_at=parsed["collected_at"],
            source_reference=dedup_key,
            relationship_attributes=rel_attrs,
        )

    # Also stitch delegation chain hops (firstPartyPrincipal -> ... -> target_sa)
    delegation_rels: List[str] = []
    if parsed["delegation_chain"] and target_id and target_desc["entity_type"] == "cloud-principal":
        prev_id = actor_id
        for idx, hop_email in enumerate(parsed["delegation_chain"]):
            hop_desc = _resolve_principal_descriptor(hop_email, scope)
            hop_id, _ = graph_db.upsert_entity(
                canonical_name=hop_desc["canonical_name"],
                entity_type="cloud-principal",
                source_id=source_id,
                provider="gcp",
                account_scope_id=hop_desc["account_scope_id"],
                native_id=hop_desc["native_id"],
                raw_native_id=hop_email,
                entity_subtype=hop_desc["entity_subtype"],
                observed_at=parsed["observed_at"],
                collected_at=parsed["collected_at"],
            )
            if prev_id and prev_id != hop_id:
                d_id, _ = graph_db.upsert_relationship(
                    source_id=prev_id,
                    relationship_type="ASSUMED_IDENTITY",
                    target_id=hop_id,
                    evidence_source_id=source_id,
                    epistemic_claim="OBSERVED",
                    evidence_snippet=f"GCP serviceAccountDelegationInfo hop {idx + 1}: {prev_id} -> {hop_email}",
                    evidence_grade=4,
                    observed_at=parsed["observed_at"],
                    collected_at=parsed["collected_at"],
                    source_reference=f"{dedup_key}:deleg:{idx}",
                    relationship_attributes={"method_name": parsed["method_name"], "delegation_hop": idx + 1},
                )
                delegation_rels.append(d_id)
            prev_id = hop_id

    return {
        "status": status_label,
        "event_id": parsed["insert_id"],
        "dedup_key": dedup_key,
        "relationship_id": rel_id,
        "relationship_type": rel_type,
        "delegation_relationship_ids": delegation_rels,
        "actor_entity_id": actor_id,
        "target_entity_id": target_id,
        "source_ip_indicator_id": source_ip_indicator_id,
        "relationship_created": bool(rel_id),
        "observed_at": parsed["observed_at"],
        "action_kind": action_kind,
        "payload_hash": parsed["payload_hash"],
    }


def _extract_audit_entries(payload: Any) -> List[Dict[str, Any]]:
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if isinstance(payload, dict):
        for key in ("entries", "items", "Records", "records", "logs"):
            if isinstance(payload.get(key), list):
                return [x for x in payload[key] if isinstance(x, dict)]
        return [payload]
    if isinstance(payload, str):
        stripped = payload.strip()
        if not stripped:
            return []
        try:
            loaded = json.loads(stripped)
            return _extract_audit_entries(loaded)
        except json.JSONDecodeError:
            entries = []
            for line in stripped.splitlines():
                line = line.strip()
                if line:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        entries.append(obj)
            return entries
    return []


def ingest_gcp_audit_batch(
    graph_db: Any,
    payload: Union[str, Dict[str, Any], Iterable[Dict[str, Any]]],
    *,
    source_id: str = "gcp-audit",
    collected_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Ingest a batch (list, LogEntry wrapper, or NDJSON string) of GCP Audit Logs."""
    entries = _extract_audit_entries(payload) if not isinstance(payload, list) else payload
    counts = {
        "total": 0,
        "created": 0,
        "duplicates": 0,
        "failed_operations": 0,
        "errors": 0,
        "linked_source_ips": 0,
    }
    results: List[Dict[str, Any]] = []
    for rec in entries:
        counts["total"] += 1
        try:
            res = ingest_gcp_audit_log(graph_db, rec, source_id=source_id, collected_at=collected_at)
            results.append(res)
            status = res.get("status", "")
            if status == "DUPLICATE_EVENT":
                counts["duplicates"] += 1
            elif status == "FAILED_OPERATION":
                counts["failed_operations"] += 1
            elif res.get("relationship_created"):
                counts["created"] += 1
            if res.get("source_ip_indicator_id"):
                counts["linked_source_ips"] += 1
        except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            counts["errors"] += 1
            results.append({"status": "ERROR", "error": str(exc)})
    return {**counts, "results": results}


def get_gcp_runtime_telemetry(
    graph_db: Any,
    target_entity_id: str,
    *,
    as_of: Optional[Any] = None,
    limit: int = 100,
) -> Dict[str, Any]:
    """Retrieve runtime GCP audit telemetry relationships and failed operations for an entity."""
    cutoff_dt = parse_as_of_timestamp(as_of) if as_of is not None else None
    cutoff_iso = cutoff_dt.strftime("%Y-%m-%dT%H:%M:%SZ") if cutoff_dt else None
    conn = graph_db.conn

    rel_sql = """
        SELECT r.id, r.source_id, r.relationship_type, r.target_id,
               r.first_observed_at AS observed_at, r.last_observed_at,
               r.analytical_notes,
               (SELECT evidence_snippet FROM relationship_evidence re
                WHERE re.relationship_id = r.id ORDER BY re.id DESC LIMIT 1) AS evidence_snippet,
               s.canonical_name AS source_name, s.attributes_json AS source_attrs,
               t.canonical_name AS target_name, t.attributes_json AS target_attrs
        FROM relationships r
        JOIN entities s ON r.source_id = s.id
        JOIN entities t ON r.target_id = t.id
        WHERE (r.source_id = ? OR r.target_id = ?)
          AND r.relationship_type IN ('ASSUMED_IDENTITY', 'INVOKED_CONTROL_PLANE', 'ACCESSED_RESOURCE', 'COMMUNICATES_WITH')
    """
    params: List[Any] = [target_entity_id, target_entity_id]
    if cutoff_iso:
        rel_sql += " AND (r.first_observed_at IS NULL OR r.first_observed_at <= ?)"
        params.append(cutoff_iso)
    rel_sql += " ORDER BY r.first_observed_at DESC LIMIT ?"
    params.append(limit)

    rows = conn.execute(rel_sql, tuple(params)).fetchall()
    events: List[Dict[str, Any]] = []
    source_ips: List[str] = []
    for row in rows:
        try:
            s_attrs = json.loads(row["source_attrs"]) if row["source_attrs"] else {}
        except (json.JSONDecodeError, TypeError, ValueError):
            s_attrs = {}
        if s_attrs.get("provider") not in (None, "gcp"):
            continue
        attrs = {}
        if row["analytical_notes"]:
            try:
                attrs = json.loads(row["analytical_notes"])
            except (json.JSONDecodeError, TypeError, ValueError):
                attrs = {}
        if row["relationship_type"] == "COMMUNICATES_WITH":
            source_ips.append(row["target_name"])
            continue
        events.append({
            "relationship_id": row["id"],
            "relationship_type": row["relationship_type"],
            "actor_name": row["source_name"],
            "target_name": row["target_name"],
            "observed_at": row["observed_at"],
            "method_name": attrs.get("method_name"),
            "service_name": attrs.get("service_name"),
            "caller_ip": attrs.get("caller_ip"),
            "evidence_snippet": row["evidence_snippet"],
        })

    fail_sql = """
        SELECT observed_at, original_value, evidence_snippet
        FROM (
            SELECT first_observed_at AS observed_at, original_value, evidence_snippet
            FROM observation_history
            WHERE entity_id = ? AND threat_type = 'gcp-audit-failure'
        )
    """
    fail_params: List[Any] = [target_entity_id]
    if cutoff_iso:
        fail_sql += " WHERE observed_at IS NULL OR observed_at <= ?"
        fail_params.append(cutoff_iso)
    fail_sql += " ORDER BY observed_at DESC LIMIT ?"
    fail_params.append(limit)
    failures = [dict(r) for r in conn.execute(fail_sql, tuple(fail_params)).fetchall()]

    return {
        "entity_id": target_entity_id,
        "provider": "gcp",
        "as_of": cutoff_iso,
        "runtime_event_count": len(events),
        "failed_operation_count": len(failures),
        "source_ips": sorted(set(source_ips)),
        "events": events,
        "failures": failures,
    }
