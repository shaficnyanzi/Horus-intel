"""
AWS CloudTrail & STS Runtime Telemetry Mapping (Phase 4B.3.3D)
=============================================================
Deterministic, provenance-preserving AWS CloudTrail and STS event parser,
normalizer, graph synchronizer, and runtime identity correlator.

Distinguishes:
  - Configured trust (CAN_ASSUME, static authorization)
  - Successful role assumption (ASSUMED_IDENTITY, runtime token issuance)
  - Subsequent API activity (INVOKED_CONTROL_PLANE, ACCESSED_RESOURCE)
  - Non-malicious baseline (successful API activity is not inherently malicious)
  - Failed operations (errorCode present -> never creates ASSUMED_IDENTITY)
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from typing import Any, Dict, List, Optional, Union

from cti.normalizer import (
    AWS_ARN_RE,
)
from cti.scoring import parse_and_validate_timestamp


def compute_cloudtrail_payload_hash(raw_event: Union[str, Dict[str, Any]]) -> str:
    """Compute deterministic SHA-256 hash of a CloudTrail record."""
    if isinstance(raw_event, dict):
        raw_str = json.dumps(raw_event, sort_keys=True)
    else:
        raw_str = str(raw_event)
    return hashlib.sha256(raw_str.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# CloudTrail Event Normalization (Section 2 & 3)
# ---------------------------------------------------------------------------

def parse_cloudtrail_record(
    raw_record: Union[str, Dict[str, Any]],
    *,
    collected_at: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Parse and normalize a single AWS CloudTrail JSON record.
    Preserves all standard envelope fields, computes SHA-256 payload hash,
    and extracts STS and runtime identity parameters.
    Never substitutes ingestion time for missing eventTime.
    """
    payload_hash = compute_cloudtrail_payload_hash(raw_record)
    local_collected_at = collected_at or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if isinstance(raw_record, str):
        try:
            event = json.loads(raw_record)
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            return {
                "is_valid": False,
                "rejection_reason": f"Malformed JSON in CloudTrail record: {exc}",
                "payload_hash": payload_hash,
                "collected_at": local_collected_at,
                "observed_at": None,
                "raw_payload": str(raw_record),
            }
    elif isinstance(raw_record, dict):
        event = raw_record
    else:
        return {
            "is_valid": False,
            "rejection_reason": f"Expected dict or JSON str for CloudTrail record; got {type(raw_record).__name__}.",
            "payload_hash": payload_hash,
            "collected_at": local_collected_at,
            "observed_at": None,
            "raw_payload": str(raw_record),
        }

    # Extract event timestamp (observed_at)
    raw_time = event.get("eventTime")
    if not raw_time or not str(raw_time).strip():
        return {
            "is_valid": False,
            "rejection_reason": "Missing required 'eventTime' in CloudTrail record. Cannot substitute ingestion time for missing observed_at.",
            "payload_hash": payload_hash,
            "collected_at": local_collected_at,
            "observed_at": None,
            "raw_payload": event,
        }

    ts_res = parse_and_validate_timestamp(str(raw_time).strip())
    if not ts_res["is_valid"]:
        return {
            "is_valid": False,
            "rejection_reason": f"Invalid ISO-8601 'eventTime' in CloudTrail record ('{raw_time}'): {ts_res.get('rejection_reason')}",
            "payload_hash": payload_hash,
            "collected_at": local_collected_at,
            "observed_at": None,
            "raw_payload": event,
        }
    observed_at = str(ts_res["normalized_utc"])

    # Standard envelope extraction
    event_id = str(event.get("eventID") or "").strip() or None
    dedup_key = event_id if event_id else payload_hash
    event_version = event.get("eventVersion")
    event_source = str(event.get("eventSource") or "").strip().lower()
    event_name = str(event.get("eventName") or "").strip()
    aws_region = str(event.get("awsRegion") or "").strip().lower() or "global"
    source_ip = event.get("sourceIPAddress")
    user_agent = event.get("userAgent")
    recipient_account = str(event.get("recipientAccountId") or "").strip() or None

    error_code = event.get("errorCode")
    error_message = event.get("errorMessage")
    is_success = (error_code is None and error_message is None)

    user_identity = event.get("userIdentity") or {}
    req_params = event.get("requestParameters") or {}
    resp_elements = event.get("responseElements") or {}
    add_data = event.get("additionalEventData") or {}
    resources = event.get("resources") or []

    # Caller Identity Extraction
    caller_type = str(user_identity.get("type") or "").strip()
    caller_principal_id = user_identity.get("principalId")
    caller_arn = user_identity.get("arn")
    caller_account_id = user_identity.get("accountId")
    caller_user_name = user_identity.get("userName")

    # Inspect SessionContext if caller is already an assumed role (role chaining)
    session_ctx = user_identity.get("sessionContext") or {}
    session_issuer = session_ctx.get("sessionIssuer") or {}
    issuer_arn = session_issuer.get("arn")
    issuer_type = session_issuer.get("type")
    issuer_account_id = session_issuer.get("accountId")
    issuer_user_name = session_issuer.get("userName")
    mfa_authenticated = bool(session_ctx.get("attributes", {}).get("mfaAuthenticated") == "true")

    # STS-Specific Extraction (Section 3)
    is_sts_event = (event_source == "sts.amazonaws.com")
    is_assume_role = is_sts_event and event_name in (
        "AssumeRole",
        "AssumeRoleWithWebIdentity",
        "AssumeRoleWithSAML",
    )
    is_get_caller_identity = is_sts_event and event_name == "GetCallerIdentity"

    sts_details: Dict[str, Any] = {}
    if is_sts_event:
        target_role_arn = req_params.get("roleArn")
        if not target_role_arn and resources:
            for r in resources:
                if str(r.get("type") or "").lower() in ("role", "iam-role", "arn:aws:iam::role") or ":role/" in str(r.get("ARN") or ""):
                    target_role_arn = r.get("ARN")
                    break

        role_session_name = req_params.get("roleSessionName")
        external_id = req_params.get("externalId")
        has_external_id = bool(external_id)

        # Resulting session from responseElements (if success)
        assumed_role_user = resp_elements.get("assumedRoleUser") or {}
        assumed_role_arn = assumed_role_user.get("arn")
        assumed_role_id = assumed_role_user.get("assumedRoleId")

        # Credentials expiration extraction (Phase 4B.3.3E.1)
        creds = resp_elements.get("credentials") or resp_elements.get("Credentials") or {}
        raw_exp = None
        if isinstance(creds, dict):
            raw_exp = creds.get("expiration") or creds.get("Expiration")
        if not raw_exp:
            raw_exp = resp_elements.get("expiration") or resp_elements.get("Expiration")

        cred_exp_norm = None
        if raw_exp and str(raw_exp).strip():
            exp_check = parse_and_validate_timestamp(str(raw_exp).strip())
            if exp_check["is_valid"]:
                cred_exp_norm = str(exp_check["normalized_utc"])

        # Federation claims
        federated_provider = req_params.get("providerArn") or req_params.get("principalArn") or add_data.get("samlProviderArn")
        federation_subject = add_data.get("subject") or add_data.get("sub") or resp_elements.get("subject")

        sts_details = {
            "is_sts": True,
            "is_assume_role": is_assume_role,
            "is_get_caller_identity": is_get_caller_identity,
            "target_role_arn": target_role_arn,
            "role_session_name": role_session_name,
            "has_external_id": has_external_id,
            "external_id_hash": hashlib.sha256(str(external_id).encode("utf-8")).hexdigest() if external_id else None,
            "assumed_role_arn": assumed_role_arn,
            "assumed_role_id": assumed_role_id,
            "credentials_expiration": cred_exp_norm,
            "federated_provider": federated_provider,
            "federation_subject": federation_subject,
            "mfa_authenticated": mfa_authenticated,
        }

    # Action Classification
    if is_sts_event:
        action_category = "STS_AUTHENTICATION"
    elif event_name.startswith(("Get", "List", "Describe", "BatchGet")):
        action_category = "READ_AUDIT"
    elif event_name.startswith(("Create", "Delete", "Update", "Attach", "Detach", "Put", "Modify")):
        action_category = "CONTROL_PLANE_MUTATION"
    else:
        action_category = "CONTROL_PLANE_API"

    return {
        "is_valid": True,
        "event_id": event_id,
        "dedup_key": dedup_key,
        "event_version": event_version,
        "event_time": raw_time,
        "observed_at": observed_at,
        "collected_at": local_collected_at,
        "event_source": event_source,
        "event_name": event_name,
        "aws_region": aws_region,
        "source_ip": source_ip,
        "user_agent": user_agent,
        "recipient_account_id": recipient_account,
        "is_success": is_success,
        "error_code": error_code,
        "error_message": error_message,
        "action_category": action_category,
        "caller_identity": {
            "type": caller_type,
            "principal_id": caller_principal_id,
            "arn": caller_arn,
            "account_id": caller_account_id,
            "user_name": caller_user_name,
            "is_assumed_role": (caller_type == "AssumedRole"),
            "session_issuer_arn": issuer_arn,
            "session_issuer_type": issuer_type,
            "session_issuer_account_id": issuer_account_id,
            "session_issuer_role_name": issuer_user_name,
            "mfa_authenticated": mfa_authenticated,
        },
        "sts_details": sts_details,
        "request_parameters": req_params,
        "response_elements": resp_elements,
        "additional_event_data": add_data,
        "resources": resources,
        "payload_hash": payload_hash,
        "raw_payload": event,
    }


# ---------------------------------------------------------------------------
# Runtime Relationship Ingestion (Section 4 & 5)
# ---------------------------------------------------------------------------

def ingest_cloudtrail_record(
    graph_db: Any,
    raw_record: Union[str, Dict[str, Any]],
    *,
    source_id: str = "aws-cloudtrail",
    collected_at: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Ingest a single CloudTrail record into CTIGraphDB (schema v9).
    Enforces runtime relationship rules:
      - Successful STS AssumeRole establishes observed ASSUMED_IDENTITY (target_role -> session).
      - Failed operations (errorCode present) NEVER create ASSUMED_IDENTITY relationships.
      - Subsequent API actions by an assumed-role session establish INVOKED_CONTROL_PLANE or ACCESSED_RESOURCE.
      - Idempotent: checks dedup_key before creating duplicate entities or evidence.
      - Preserves exact observed_at timestamp from eventTime.
      - Successful activity is never automatically marked malicious.
    """
    parsed = parse_cloudtrail_record(raw_record, collected_at=collected_at)
    if not parsed["is_valid"]:
        return {
            "status": "REJECTED",
            "rejection_reason": parsed.get("rejection_reason"),
            "event_id": parsed.get("event_id"),
            "payload_hash": parsed.get("payload_hash"),
            "relationship_created": False,
        }

    event_id = parsed["event_id"] or parsed["payload_hash"]
    dedup_key = parsed["dedup_key"]
    observed_at = parsed["observed_at"]
    is_success = parsed["is_success"]
    error_code = parsed["error_code"]
    event_source = parsed["event_source"]
    event_name = parsed["event_name"]
    caller = parsed["caller_identity"]
    sts = parsed["sts_details"]

    # 1. Idempotency Check (Section 5)
    existing_ev = graph_db.conn.execute(
        "SELECT id, relationship_id FROM relationship_evidence WHERE source_reference = ?",
        (dedup_key,),
    ).fetchone()
    if existing_ev:
        return {
            "status": "DUPLICATE_EVENT",
            "event_id": event_id,
            "dedup_key": dedup_key,
            "relationship_id": existing_ev["relationship_id"],
            "relationship_created": False,
            "message": "Event already ingested (dedup_key match).",
        }

    # 2. Failed Operation Handling (Section 4 Rule: Failed assumption must NEVER create ASSUMED_IDENTITY)
    if not is_success:
        if parsed.get("source_ip") and caller.get("arn"):
            c_arn = str(caller["arn"]).strip()
            c_acc = caller.get("account_id") or "UNSCOPED"
            c_sub = "iam-user" if ":user/" in c_arn else ("iam-role" if ":role/" in c_arn else "federated-user")
            c_cname = c_arn.split("/", 1)[-1] if "/" in c_arn else c_arn
            c_ent_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name=c_cname,
                source_id=source_id,
                provider="aws",
                account_scope_id=c_acc,
                entity_subtype=c_sub,
                native_id=c_arn,
                observed_at=observed_at,
                collected_at=collected_at,
            )
            graph_db.link_runtime_source_ip(
                principal_id=c_ent_id,
                principal_label=c_arn,
                source_ip=parsed.get("source_ip"),
                source_id=source_id,
                observed_at=observed_at,
                collected_at=collected_at,
                source_reference=dedup_key,
                event_summary=f"Failed AWS CloudTrail {event_name} ({error_code}) from {parsed.get('source_ip')} by {c_arn}.",
            )
        return {
            "status": "FAILED_OPERATION",
            "event_id": event_id,
            "dedup_key": dedup_key,
            "error_code": error_code,
            "error_message": parsed.get("error_message"),
            "relationship_created": False,
            "message": f"CloudTrail event reported failure ({error_code}); no active relationship created.",
            "parsed_event": parsed,
        }

    # 3. Successful STS AssumeRole -> ASSUMED_IDENTITY
    if sts.get("is_assume_role") and is_success:
        target_role_arn = sts.get("target_role_arn")
        assumed_role_arn = sts.get("assumed_role_arn")

        if not target_role_arn or not assumed_role_arn:
            return {
                "status": "UNRESOLVED_STS_ENDPOINTS",
                "event_id": event_id,
                "rejection_reason": (
                    f"STS AssumeRole event missing target_role_arn ({bool(target_role_arn)}) "
                    f"or assumed_role_arn ({bool(assumed_role_arn)})."
                ),
                "relationship_created": False,
            }

        # Target IAM Role entity
        role_account = "UNSCOPED"
        if ":iam::" in target_role_arn:
            m = AWS_ARN_RE.match(target_role_arn)
            if m:
                role_account = m.group("account_id").strip()
        role_cname = target_role_arn.split("role/", 1)[1] if "role/" in target_role_arn else target_role_arn

        role_entity_id, _ = graph_db.upsert_entity(
            entity_type="cloud-principal",
            canonical_name=role_cname,
            source_id=source_id,
            provider="aws",
            account_scope_id=role_account,
            entity_subtype="iam-role",
            native_id=target_role_arn,
        )

        # Assumed-Role Session entity
        sess_account = "UNSCOPED"
        sess_name = sts.get("role_session_name") or "session"
        if ":sts::" in assumed_role_arn or ":iam::" in assumed_role_arn:
            m = AWS_ARN_RE.match(assumed_role_arn)
            if m:
                sess_account = m.group("account_id").strip()

        sess_entity_id, _ = graph_db.upsert_entity(
            entity_type="cloud-principal",
            canonical_name=f"{role_cname}/{sess_name}",
            source_id=source_id,
            provider="aws",
            account_scope_id=sess_account,
            entity_subtype="assumed-role-session",
            native_id=assumed_role_arn,
        )

        # Optional caller entity
        caller_arn = caller.get("arn")
        caller_account = caller.get("account_id") or "UNSCOPED"
        is_cross_account = (caller_account != "UNSCOPED" and role_account != "UNSCOPED" and caller_account != role_account)

        # Role chaining detection & verification (Section 6)
        if caller.get("is_assumed_role"):
            if caller.get("arn") and caller.get("session_issuer_arn"):
                is_role_chaining = True
                chaining_status = "VERIFIED_CHAINING"
            else:
                is_role_chaining = False
                chaining_status = "INSUFFICIENT_CHAINING_EVIDENCE"
        else:
            is_role_chaining = False
            chaining_status = "NOT_APPLICABLE"

        evidence_snippet = (
            f"CloudTrail STS AssumeRole event {event_id}: caller '{caller_arn or caller.get('principal_id')}' "
            f"assumed target role '{target_role_arn}' producing session '{assumed_role_arn}'. Outcome: Success."
        )

        rel_attrs = {
            "event_id": event_id,
            "event_name": event_name,
            "outcome": "Success",
            "caller_arn": caller_arn,
            "caller_account_id": caller_account,
            "caller_type": caller.get("type"),
            "session_name": sess_name,
            "assumed_role_id": sts.get("assumed_role_id"),
            "credentials_expiration": sts.get("credentials_expiration"),
            "mfa_authenticated": sts.get("mfa_authenticated"),
            "has_external_id": sts.get("has_external_id"),
            "federated_provider": sts.get("federated_provider"),
            "federation_subject": sts.get("federation_subject"),
            "is_role_chaining": is_role_chaining,
            "chaining_status": chaining_status,
            "parent_session_issuer_arn": caller.get("session_issuer_arn") if is_role_chaining else None,
            "is_cross_account": is_cross_account,
            "payload_hash": parsed["payload_hash"],
        }

        # Assumed-role session lifetime interval handling (Phase 4B.3.3E.1)
        cred_exp = sts.get("credentials_expiration")
        val_from = observed_at
        val_until = cred_exp if cred_exp else None
        t_stat = None if cred_exp else "UNKNOWN"

        # Create ASSUMED_IDENTITY edge from target role -> session
        rel_id, _ = graph_db.upsert_relationship(
            source_id=role_entity_id,
            relationship_type="ASSUMED_IDENTITY",
            target_id=sess_entity_id,
            evidence_source_id=source_id,
            evidence_snippet=evidence_snippet,
            source_reference=dedup_key,
            cross_account=is_cross_account,
            observed_at=observed_at,
            collected_at=collected_at,
            epistemic_claim="REPORTED",
            valid_from=val_from,
            valid_until=val_until,
            temporal_status=t_stat,
            relationship_attributes=rel_attrs,
        )
        linked_ip_id = graph_db.link_runtime_source_ip(
            principal_id=sess_entity_id,
            principal_label=caller_arn or role_cname,
            source_ip=parsed.get("source_ip"),
            source_id=source_id,
            observed_at=observed_at,
            collected_at=collected_at,
            source_reference=dedup_key,
            event_summary=f"CloudTrail AssumeRole ({event_id}) invoked from {parsed.get('source_ip')} -> session {sess_name}.",
        )

        return {
            "status": "ASSUMED_IDENTITY_CREATED",
            "event_id": event_id,
            "relationship_id": rel_id,
            "relationship_type": "ASSUMED_IDENTITY",
            "role_entity_id": role_entity_id,
            "session_entity_id": sess_entity_id,
            "source_ip_indicator_id": linked_ip_id,
            "target_role_arn": target_role_arn,
            "assumed_role_arn": assumed_role_arn,
            "is_cross_account": is_cross_account,
            "is_role_chaining": is_role_chaining,
            "chaining_status": chaining_status,
            "relationship_created": True,
            "observed_at": observed_at,
            "payload_hash": parsed["payload_hash"],
        }

    # 4. Subsequent API Activity by an Assumed-Role Session
    if caller.get("is_assumed_role") and caller.get("arn") and is_success:
        sess_arn = caller["arn"]
        sess_account = caller.get("account_id") or "UNSCOPED"
        sess_cname = sess_arn.split("assumed-role/", 1)[1] if "assumed-role/" in sess_arn else sess_arn

        sess_entity_id, _ = graph_db.upsert_entity(
            entity_type="cloud-principal",
            canonical_name=sess_cname,
            source_id=source_id,
            provider="aws",
            account_scope_id=sess_account,
            entity_subtype="assumed-role-session",
            native_id=sess_arn,
        )

        # Identify target resource from requestParameters or resources
        target_res_arn = None
        target_res_type = "generic-resource"

        if parsed.get("resources"):
            for res_item in parsed["resources"]:
                arn_val = res_item.get("ARN")
                if arn_val and not arn_val.startswith("arn:aws:sts:"):
                    target_res_arn = arn_val
                    break

        if not target_res_arn:
            if "bucketName" in parsed.get("request_parameters", {}):
                bname = parsed["request_parameters"]["bucketName"]
                target_res_arn = f"arn:aws:s3:::{bname}"
                target_res_type = "storage-bucket"

        if target_res_arn:
            res_account = parsed.get("recipient_account_id") or sess_account
            res_cname = target_res_arn.split(":::", 1)[1] if ":::" in target_res_arn else target_res_arn

            res_entity_id, _ = graph_db.upsert_entity(
                entity_type="cloud-resource",
                canonical_name=res_cname,
                source_id=source_id,
                provider="aws",
                account_scope_id=res_account,
                entity_subtype=target_res_type,
                native_id=target_res_arn,
            )

            # Determine whether control-plane or data-plane
            if parsed["action_category"] in ("CONTROL_PLANE_MUTATION", "CONTROL_PLANE_API"):
                rtype = "INVOKED_CONTROL_PLANE"
            else:
                rtype = "ACCESSED_RESOURCE"

            is_xacc = (sess_account != "UNSCOPED" and res_account != "UNSCOPED" and sess_account != res_account)
            snippet = (
                f"CloudTrail event {event_id}: session '{sess_arn}' executed {event_name} "
                f"targeting '{target_res_arn}'. Outcome: Success."
            )

            rel_attrs = {
                "event_id": event_id,
                "event_name": event_name,
                "event_source": event_source,
                "outcome": "Success",
                "session_arn": sess_arn,
                "target_resource_arn": target_res_arn,
                "action_category": parsed["action_category"],
                "payload_hash": parsed["payload_hash"],
            }

            rel_id, _ = graph_db.upsert_relationship(
                source_id=sess_entity_id,
                relationship_type=rtype,
                target_id=res_entity_id,
                evidence_source_id=source_id,
                evidence_snippet=snippet,
                source_reference=dedup_key,
                cross_account=is_xacc,
                observed_at=observed_at,
                epistemic_claim="REPORTED",
                relationship_attributes=rel_attrs,
            )
            linked_ip_id = graph_db.link_runtime_source_ip(
                principal_id=sess_entity_id,
                principal_label=sess_arn,
                source_ip=parsed.get("source_ip"),
                source_id=source_id,
                observed_at=observed_at,
                collected_at=collected_at,
                source_reference=dedup_key,
                event_summary=f"CloudTrail {event_name} ({event_id}) executed by {sess_arn} from {parsed.get('source_ip')}.",
            )

            return {
                "status": f"{rtype}_CREATED",
                "event_id": event_id,
                "relationship_id": rel_id,
                "relationship_type": rtype,
                "session_entity_id": sess_entity_id,
                "resource_entity_id": res_entity_id,
                "source_ip_indicator_id": linked_ip_id,
                "session_arn": sess_arn,
                "target_resource_arn": target_res_arn,
                "relationship_created": True,
                "observed_at": observed_at,
                "payload_hash": parsed["payload_hash"],
            }

    return {
        "status": "EVENT_INGESTED_NO_RELATIONSHIP",
        "event_id": event_id,
        "event_name": event_name,
        "relationship_created": False,
        "message": "Event parsed and validated; no mapped graph relationship required.",
        "payload_hash": parsed["payload_hash"],
    }


# ---------------------------------------------------------------------------
# Runtime Identity & Session Correlator (Section 6 & 7)
# ---------------------------------------------------------------------------

def correlate_cloudtrail_session(
    graph_db: Any,
    session_arn_or_id: str,
    *,
    reference_time: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    """
    Correlate runtime observations for an assumed-role session:
      - Connecting role assumption event (ASSUMED_IDENTITY)
      - Subsequent control-plane and data-plane actions (INVOKED_CONTROL_PLANE, ACCESSED_RESOURCE)
      - Role chaining links (parent session -> target role -> child session)
      - Comparison against static authorization (CAN_ASSUME)
      - Non-malicious baseline: successful activity is not assumed malicious.
    """
    from cti.temporal import evaluate_relationship_validity_at_reference_time

    ref_dt = reference_time or dt.datetime.now(dt.timezone.utc)
    sess_ent = graph_db.find_entity(session_arn_or_id)
    if not sess_ent:
        row = graph_db.conn.execute("SELECT * FROM entities WHERE native_id = ?", (session_arn_or_id,)).fetchone()
        sess_ent = dict(row) if row else None
    if not sess_ent:
        return {
            "status": "SESSION_NOT_FOUND",
            "session_identifier": session_arn_or_id,
            "assumption_event": None,
            "subsequent_actions": [],
            "static_trust_configured": False,
        }

    sess_id = sess_ent["id"]
    rels = graph_db.get_entity_relationships(sess_id)

    assumption_event: Optional[Dict[str, Any]] = None
    subsequent_actions: List[Dict[str, Any]] = []
    issuing_role_id = None
    issuing_role_name = None

    for r in rels:
        invs = r.get("validity_intervals", [])
        val_eval = evaluate_relationship_validity_at_reference_time(invs, ref_dt)
        attrs = r.get("attributes") or {}

        if r["relationship_type"] == "ASSUMED_IDENTITY" and r["target_id"] == sess_id:
            issuing_role_id = r["source_id"]
            issuing_role_name = r["source_name"]
            assumption_event = {
                "relationship_id": r["id"],
                "issuing_role_id": r["source_id"],
                "issuing_role_name": r["source_name"],
                "event_id": attrs.get("event_id"),
                "caller_arn": attrs.get("caller_arn"),
                "caller_account_id": attrs.get("caller_account_id"),
                "mfa_authenticated": attrs.get("mfa_authenticated"),
                "is_role_chaining": attrs.get("is_role_chaining"),
                "parent_session_issuer_arn": attrs.get("parent_session_issuer_arn"),
                "is_cross_account": attrs.get("is_cross_account"),
                "temporal_status": val_eval["status"],
                "payload_hash": attrs.get("payload_hash"),
                "evidence": [dict(ev) for ev in r.get("evidence", [])],
            }

        elif r["relationship_type"] in ("INVOKED_CONTROL_PLANE", "ACCESSED_RESOURCE") and r["source_id"] == sess_id:
            subsequent_actions.append({
                "relationship_id": r["id"],
                "action_type": r["relationship_type"],
                "target_resource_id": r["target_id"],
                "target_resource_name": r["target_name"],
                "target_resource_type": r.get("target_sub_type") or r.get("target_type"),
                "event_id": attrs.get("event_id"),
                "event_name": attrs.get("event_name"),
                "temporal_status": val_eval["status"],
                "evidence": [dict(ev) for ev in r.get("evidence", [])],
            })

    # Check static trust authorization path (CAN_ASSUME)
    static_trust_configured = False
    static_trust_details: Optional[Dict[str, Any]] = None

    if issuing_role_id and assumption_event and assumption_event.get("caller_arn"):
        caller_arn = assumption_event["caller_arn"]
        # Look for CAN_ASSUME edges targeting the issuing role
        role_rels = graph_db.get_entity_relationships(issuing_role_id)
        for rr in role_rels:
            if rr["relationship_type"] == "CAN_ASSUME" and rr["target_id"] == issuing_role_id:
                # Check if caller matches source
                src_nid = rr.get("source_name")
                src_ent_row = graph_db.conn.execute("SELECT native_id FROM entities WHERE id = ?", (rr["source_id"],)).fetchone()
                src_nid = src_ent_row["native_id"] if src_ent_row else src_nid

                if src_nid == caller_arn or src_nid == "*" or (caller_arn and caller_arn.startswith(src_nid)):
                    static_trust_configured = True
                    static_trust_details = {
                        "relationship_id": rr["id"],
                        "authorized_principal": src_nid,
                        "trust_classification": (rr.get("attributes") or {}).get("trust_classification"),
                    }
                    break

    # Explainable comparison
    if static_trust_configured:
        trust_explanation = "Authorized execution: session assumption matches configured static trust policy (CAN_ASSUME)."
    else:
        trust_explanation = "Observed assumption without matching static trust policy in database (unmapped or newly discovered)."

    return {
        "status": "CORRELATED",
        "session_id": sess_id,
        "session_name": sess_ent["canonical_name"],
        "session_arn": sess_ent.get("native_id"),
        "account_scope_id": sess_ent.get("account_scope_id"),
        "issuing_role_id": issuing_role_id,
        "issuing_role_name": issuing_role_name,
        "assumption_event": assumption_event,
        "subsequent_actions": subsequent_actions,
        "total_actions": len(subsequent_actions),
        "static_trust_configured": static_trust_configured,
        "static_trust_details": static_trust_details,
        "trust_vs_runtime_explanation": trust_explanation,
        "malicious_verdict": False,  # Non-malicious baseline: activity alone is not malicious
    }
