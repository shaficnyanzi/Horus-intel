"""
Microsoft Entra ID Audit & Sign-In Runtime Telemetry Engine (Phase 4B.3.4D)
============================================================================
Deterministic, provenance-preserving normalization, persistence, graph synchronization,
and security-relevant classification for:
  1. Directory audit logs (AuditLogs)
  2. User sign-in logs (SignInLogs: interactive and non-interactive)
  3. Service principal sign-in logs (ServicePrincipalSignInLogs)
  4. Managed identity sign-in logs (ManagedIdentitySignInLogs)

Enforces:
  - Independent observed_at, collected_at, and published_at timestamps.
  - Strict payload hashing (SHA-256) and deduplication (tenantId:eventId).
  - Clear separation between:
      * Authentication configuration
      * Authentication attempts
      * Successful authentication
      * Failed authentication (never creates ASSUMED_IDENTITY)
      * Directory changes (INVOKED_CONTROL_PLANE)
      * Application API access (ACCESSED_RESOURCE)
  - Zero compromise verdicts (factual telemetry observations only).
  - Complete isolation from AWS CloudTrail and STS logic.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Union

from cti.scoring import parse_and_validate_timestamp


# ---------------------------------------------------------------------------
# Payload Hashing and Deduplication
# ---------------------------------------------------------------------------

def compute_entra_payload_hash(raw_event: Union[str, Dict[str, Any]]) -> str:
    """Compute deterministic SHA-256 hash of an Entra log record."""
    if isinstance(raw_event, dict):
        raw_str = json.dumps(raw_event, sort_keys=True, separators=(",", ":"))
    else:
        raw_str = str(raw_event).strip()
    return hashlib.sha256(raw_str.encode("utf-8")).hexdigest()


def make_entra_dedup_key(tenant_id: str, event_id: Optional[str], payload_hash: str) -> str:
    """
    Construct stable deduplication key for Entra events.
    Uses tenant_id:event_id when event_id is available, falling back to tenant_id:payload_hash.
    """
    clean_tenant = str(tenant_id or "UNSCOPED").strip().lower()
    if event_id and str(event_id).strip():
        clean_eid = str(event_id).strip()
        return f"{clean_tenant}:{clean_eid}"
    return f"{clean_tenant}:{payload_hash}"


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------

@dataclass
class EntraAuditLog:
    """Normalized Microsoft Entra directory audit event."""
    id: str
    activity_date_time: str
    activity_display_name: str
    category: str
    result: str
    result_reason: Optional[str]
    initiated_by: Dict[str, Any]
    target_resources: List[Dict[str, Any]]
    correlation_id: Optional[str]
    tenant_id: str
    logged_by_service: Optional[str]
    additional_details: Dict[str, Any]
    payload_hash: str
    dedup_key: str
    observed_at: str
    collected_at: str
    published_at: Optional[str] = None
    classification: Optional[Dict[str, Any]] = None


@dataclass
class EntraUserSignInLog:
    """Normalized Microsoft Entra user sign-in event."""
    id: str
    user_id: str
    user_principal_name: Optional[str]
    user_display_name: Optional[str]
    tenant_id: str
    app_id: Optional[str]
    app_display_name: Optional[str]
    resource_id: Optional[str]
    resource_display_name: Optional[str]
    client_app_used: Optional[str]
    ip_address: Optional[str]
    location: Optional[Dict[str, Any]]
    device_detail: Optional[Dict[str, Any]]
    authentication_requirement: Optional[str]
    authentication_details: List[Dict[str, Any]]
    conditional_access_status: Optional[str]
    applied_conditional_access_policies: List[Dict[str, Any]]
    risk_detail: Optional[str]
    risk_level_aggregated: Optional[str]
    risk_level_during_sign_in: Optional[str]
    risk_state: Optional[str]
    error_code: int
    failure_reason: Optional[str]
    is_success: bool
    correlation_id: Optional[str]
    sign_in_type: str  # "interactive" or "nonInteractive"
    created_date_time: str
    observed_at: str
    collected_at: str
    payload_hash: str
    dedup_key: str
    published_at: Optional[str] = None
    classification: Optional[Dict[str, Any]] = None


@dataclass
class EntraServicePrincipalSignInLog:
    """Normalized Microsoft Entra service principal sign-in event."""
    id: str
    service_principal_id: str
    service_principal_name: Optional[str]
    app_id: Optional[str]
    tenant_id: str
    resource_id: Optional[str]
    resource_display_name: Optional[str]
    ip_address: Optional[str]
    error_code: int
    failure_reason: Optional[str]
    is_success: bool
    credential_key_id: Optional[str]
    credential_thumbprint: Optional[str]
    credential_type: Optional[str]
    correlation_id: Optional[str]
    created_date_time: str
    observed_at: str
    collected_at: str
    payload_hash: str
    dedup_key: str
    published_at: Optional[str] = None
    classification: Optional[Dict[str, Any]] = None


@dataclass
class EntraManagedIdentitySignInLog:
    """Normalized Microsoft Entra managed identity sign-in event."""
    id: str
    service_principal_id: str
    service_principal_name: Optional[str]
    tenant_id: str
    resource_id: Optional[str]
    resource_display_name: Optional[str]
    resource_identity: Optional[str]
    ip_address: Optional[str]
    error_code: int
    failure_reason: Optional[str]
    is_success: bool
    correlation_id: Optional[str]
    created_date_time: str
    observed_at: str
    collected_at: str
    payload_hash: str
    dedup_key: str
    published_at: Optional[str] = None
    classification: Optional[Dict[str, Any]] = None


# ---------------------------------------------------------------------------
# Telemetry Normalization Functions
# ---------------------------------------------------------------------------

def parse_entra_audit_log(
    raw_record: Union[str, Dict[str, Any]],
    *,
    collected_at: Optional[str] = None,
    published_at: Optional[str] = None,
    tenant_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Parse and normalize an Entra directory audit event (AuditLogs).
    Never manufactures orderives missing observed_at timestamps from collected_at.
    """
    payload_hash = compute_entra_payload_hash(raw_record)
    local_collected_at = collected_at or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if isinstance(raw_record, str):
        try:
            event = json.loads(raw_record)
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            return {
                "is_valid": False,
                "rejection_reason": f"Malformed JSON in Entra audit record: {exc}",
                "payload_hash": payload_hash,
                "collected_at": local_collected_at,
                "observed_at": None,
                "raw_payload": raw_record,
            }
    elif isinstance(raw_record, dict):
        event = raw_record
    else:
        return {
            "is_valid": False,
            "rejection_reason": f"Expected dict or JSON str for Entra audit record; got {type(raw_record).__name__}.",
            "payload_hash": payload_hash,
            "collected_at": local_collected_at,
            "observed_at": None,
            "raw_payload": str(raw_record),
        }

    # Timestamp extraction (activityDateTime)
    raw_time = event.get("activityDateTime")
    if not raw_time or not str(raw_time).strip():
        return {
            "is_valid": False,
            "rejection_reason": "Missing required 'activityDateTime' in Entra audit record. Cannot manufacture event timestamp.",
            "payload_hash": payload_hash,
            "collected_at": local_collected_at,
            "observed_at": None,
            "raw_payload": event,
        }

    ts_res = parse_and_validate_timestamp(str(raw_time).strip())
    if not ts_res["is_valid"]:
        return {
            "is_valid": False,
            "rejection_reason": f"Invalid ISO-8601 'activityDateTime' in Entra audit record ('{raw_time}'): {ts_res.get('rejection_reason')}",
            "payload_hash": payload_hash,
            "collected_at": local_collected_at,
            "observed_at": None,
            "raw_payload": event,
        }
    observed_at = str(ts_res["normalized_utc"])

    # Tenant resolution
    raw_tid = event.get("tenantId") or tenant_id
    clean_tenant = str(raw_tid).strip().lower() if raw_tid else "unscoped"

    event_id = str(event.get("id") or "").strip() or None
    dedup_key = make_entra_dedup_key(clean_tenant, event_id, payload_hash)

    # Core audit fields
    activity_name = str(event.get("activityDisplayName") or "").strip()
    category = str(event.get("category") or "General").strip()
    result = str(event.get("result") or "").strip().lower()
    result_reason = event.get("resultReason")

    initiated_by = event.get("initiatedBy") or {}
    target_resources = event.get("targetResources") or []
    correlation_id = event.get("correlationId")
    logged_by = event.get("loggedByService")
    add_details = event.get("additionalDetails") or {}

    parsed_event = {
        "is_valid": True,
        "log_category": "audit",
        "id": event_id,
        "activity_date_time": observed_at,
        "activity_display_name": activity_name,
        "category": category,
        "result": result,
        "result_reason": result_reason,
        "is_success": bool(result in ("success", "0")),
        "initiated_by": initiated_by,
        "target_resources": target_resources,
        "correlation_id": correlation_id,
        "tenant_id": clean_tenant,
        "logged_by_service": logged_by,
        "additional_details": add_details,
        "payload_hash": payload_hash,
        "dedup_key": dedup_key,
        "observed_at": observed_at,
        "collected_at": local_collected_at,
        "published_at": published_at,
        "raw_payload": event,
    }

    # Classify security relevance
    parsed_event["classification"] = classify_entra_telemetry_event(parsed_event)
    return parsed_event


def parse_entra_user_signin(
    raw_record: Union[str, Dict[str, Any]],
    *,
    collected_at: Optional[str] = None,
    published_at: Optional[str] = None,
    tenant_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Parse and normalize an Entra user sign-in event (SignInLogs).
    Preserves interactive vs non-interactive classification, risk context, and failure codes.
    """
    payload_hash = compute_entra_payload_hash(raw_record)
    local_collected_at = collected_at or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if isinstance(raw_record, str):
        try:
            event = json.loads(raw_record)
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            return {
                "is_valid": False,
                "rejection_reason": f"Malformed JSON in user sign-in record: {exc}",
                "payload_hash": payload_hash,
                "collected_at": local_collected_at,
                "observed_at": None,
                "raw_payload": raw_record,
            }
    elif isinstance(raw_record, dict):
        event = raw_record
    else:
        return {
            "is_valid": False,
            "rejection_reason": f"Expected dict or JSON str for sign-in record; got {type(raw_record).__name__}.",
            "payload_hash": payload_hash,
            "collected_at": local_collected_at,
            "observed_at": None,
            "raw_payload": str(raw_record),
        }

    raw_time = event.get("createdDateTime")
    if not raw_time or not str(raw_time).strip():
        return {
            "is_valid": False,
            "rejection_reason": "Missing required 'createdDateTime' in sign-in record. Cannot manufacture event timestamp.",
            "payload_hash": payload_hash,
            "collected_at": local_collected_at,
            "observed_at": None,
            "raw_payload": event,
        }

    ts_res = parse_and_validate_timestamp(str(raw_time).strip())
    if not ts_res["is_valid"]:
        return {
            "is_valid": False,
            "rejection_reason": f"Invalid ISO-8601 'createdDateTime' in sign-in record ('{raw_time}'): {ts_res.get('rejection_reason')}",
            "payload_hash": payload_hash,
            "collected_at": local_collected_at,
            "observed_at": None,
            "raw_payload": event,
        }
    observed_at = str(ts_res["normalized_utc"])

    raw_tid = event.get("tenantId") or tenant_id
    clean_tenant = str(raw_tid).strip().lower() if raw_tid else "unscoped"

    event_id = str(event.get("id") or "").strip() or None
    dedup_key = make_entra_dedup_key(clean_tenant, event_id, payload_hash)

    status_obj = event.get("status") or {}
    error_code = int(status_obj.get("errorCode", 0))
    failure_reason = status_obj.get("failureReason")
    is_success = (error_code == 0)

    # Distinguish interactive vs non-interactive
    is_inter = event.get("isInteractive")
    if is_inter is not None:
        sign_in_type = "interactive" if is_inter else "nonInteractive"
    else:
        types_list = event.get("signInEventTypes") or []
        if "interactiveUser" in types_list:
            sign_in_type = "interactive"
        elif "nonInteractiveUser" in types_list:
            sign_in_type = "nonInteractive"
        else:
            sign_in_type = "interactive"

    parsed_event = {
        "is_valid": True,
        "log_category": "userSignIn",
        "id": event_id,
        "user_id": str(event.get("userId") or "").strip() or None,
        "user_principal_name": event.get("userPrincipalName"),
        "user_display_name": event.get("userDisplayName"),
        "tenant_id": clean_tenant,
        "app_id": str(event.get("appId") or "").strip() or None,
        "app_display_name": event.get("appDisplayName"),
        "resource_id": str(event.get("resourceId") or "").strip() or None,
        "resource_display_name": event.get("resourceDisplayName"),
        "client_app_used": event.get("clientAppUsed"),
        "ip_address": event.get("ipAddress"),
        "location": event.get("location"),
        "device_detail": event.get("deviceDetail"),
        "authentication_requirement": event.get("authenticationRequirement"),
        "authentication_details": event.get("authenticationDetails") or [],
        "conditional_access_status": event.get("conditionalAccessStatus"),
        "applied_conditional_access_policies": event.get("appliedConditionalAccessPolicies") or [],
        "risk_detail": event.get("riskDetail"),
        "risk_level_aggregated": event.get("riskLevelAggregated"),
        "risk_level_during_sign_in": event.get("riskLevelDuringSignIn"),
        "risk_state": event.get("riskState"),
        "error_code": error_code,
        "failure_reason": failure_reason,
        "is_success": is_success,
        "correlation_id": event.get("correlationId"),
        "sign_in_type": sign_in_type,
        "created_date_time": observed_at,
        "observed_at": observed_at,
        "collected_at": local_collected_at,
        "published_at": published_at,
        "payload_hash": payload_hash,
        "dedup_key": dedup_key,
        "raw_payload": event,
    }

    parsed_event["classification"] = classify_entra_telemetry_event(parsed_event)
    return parsed_event


def parse_entra_sp_signin(
    raw_record: Union[str, Dict[str, Any]],
    *,
    collected_at: Optional[str] = None,
    published_at: Optional[str] = None,
    tenant_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Parse and normalize an Entra service principal sign-in event (ServicePrincipalSignInLogs).
    Captures credential context, resource target, and authentication result.
    """
    payload_hash = compute_entra_payload_hash(raw_record)
    local_collected_at = collected_at or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if isinstance(raw_record, str):
        try:
            event = json.loads(raw_record)
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            return {
                "is_valid": False,
                "rejection_reason": f"Malformed JSON in SP sign-in record: {exc}",
                "payload_hash": payload_hash,
                "collected_at": local_collected_at,
                "observed_at": None,
                "raw_payload": raw_record,
            }
    elif isinstance(raw_record, dict):
        event = raw_record
    else:
        return {
            "is_valid": False,
            "rejection_reason": f"Expected dict or JSON str for SP sign-in record; got {type(raw_record).__name__}.",
            "payload_hash": payload_hash,
            "collected_at": local_collected_at,
            "observed_at": None,
            "raw_payload": str(raw_record),
        }

    raw_time = event.get("createdDateTime")
    if not raw_time or not str(raw_time).strip():
        return {
            "is_valid": False,
            "rejection_reason": "Missing required 'createdDateTime' in SP sign-in record. Cannot manufacture event timestamp.",
            "payload_hash": payload_hash,
            "collected_at": local_collected_at,
            "observed_at": None,
            "raw_payload": event,
        }

    ts_res = parse_and_validate_timestamp(str(raw_time).strip())
    if not ts_res["is_valid"]:
        return {
            "is_valid": False,
            "rejection_reason": f"Invalid ISO-8601 'createdDateTime' in SP sign-in record ('{raw_time}'): {ts_res.get('rejection_reason')}",
            "payload_hash": payload_hash,
            "collected_at": local_collected_at,
            "observed_at": None,
            "raw_payload": event,
        }
    observed_at = str(ts_res["normalized_utc"])

    raw_tid = event.get("tenantId") or tenant_id
    clean_tenant = str(raw_tid).strip().lower() if raw_tid else "unscoped"

    event_id = str(event.get("id") or "").strip() or None
    dedup_key = make_entra_dedup_key(clean_tenant, event_id, payload_hash)

    status_obj = event.get("status") or {}
    error_code = int(status_obj.get("errorCode", 0))
    failure_reason = status_obj.get("failureReason")
    is_success = (error_code == 0)

    sp_id = str(event.get("servicePrincipalId") or "").strip() or None

    parsed_event = {
        "is_valid": True,
        "log_category": "servicePrincipalSignIn",
        "id": event_id,
        "service_principal_id": sp_id,
        "service_principal_name": event.get("servicePrincipalName"),
        "app_id": str(event.get("appId") or "").strip() or None,
        "tenant_id": clean_tenant,
        "resource_id": str(event.get("resourceId") or "").strip() or None,
        "resource_display_name": event.get("resourceDisplayName"),
        "ip_address": event.get("ipAddress"),
        "error_code": error_code,
        "failure_reason": failure_reason,
        "is_success": is_success,
        "risk_detail": event.get("riskDetail"),
        "risk_level_aggregated": event.get("riskLevelAggregated"),
        "risk_level_during_sign_in": event.get("riskLevelDuringSignIn"),
        "risk_state": event.get("riskState"),
        "credential_key_id": event.get("servicePrincipalCredentialKeyId"),
        "credential_thumbprint": event.get("servicePrincipalCredentialThumbprint"),
        "credential_type": event.get("servicePrincipalCredentialType"),
        "correlation_id": event.get("correlationId"),
        "created_date_time": observed_at,
        "observed_at": observed_at,
        "collected_at": local_collected_at,
        "published_at": published_at,
        "payload_hash": payload_hash,
        "dedup_key": dedup_key,
        "raw_payload": event,
    }

    parsed_event["classification"] = classify_entra_telemetry_event(parsed_event)
    return parsed_event


def parse_entra_managed_identity_signin(
    raw_record: Union[str, Dict[str, Any]],
    *,
    collected_at: Optional[str] = None,
    published_at: Optional[str] = None,
    tenant_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Parse and normalize an Entra managed identity sign-in event (ManagedIdentitySignInLogs).
    Distinguishes managed identity activity from ordinary service principals.
    """
    payload_hash = compute_entra_payload_hash(raw_record)
    local_collected_at = collected_at or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if isinstance(raw_record, str):
        try:
            event = json.loads(raw_record)
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            return {
                "is_valid": False,
                "rejection_reason": f"Malformed JSON in Managed Identity sign-in record: {exc}",
                "payload_hash": payload_hash,
                "collected_at": local_collected_at,
                "observed_at": None,
                "raw_payload": raw_record,
            }
    elif isinstance(raw_record, dict):
        event = raw_record
    else:
        return {
            "is_valid": False,
            "rejection_reason": f"Expected dict or JSON str for Managed Identity sign-in; got {type(raw_record).__name__}.",
            "payload_hash": payload_hash,
            "collected_at": local_collected_at,
            "observed_at": None,
            "raw_payload": str(raw_record),
        }

    raw_time = event.get("createdDateTime")
    if not raw_time or not str(raw_time).strip():
        return {
            "is_valid": False,
            "rejection_reason": "Missing required 'createdDateTime' in Managed Identity sign-in record. Cannot manufacture event timestamp.",
            "payload_hash": payload_hash,
            "collected_at": local_collected_at,
            "observed_at": None,
            "raw_payload": event,
        }

    ts_res = parse_and_validate_timestamp(str(raw_time).strip())
    if not ts_res["is_valid"]:
        return {
            "is_valid": False,
            "rejection_reason": f"Invalid ISO-8601 'createdDateTime' in Managed Identity sign-in record ('{raw_time}'): {ts_res.get('rejection_reason')}",
            "payload_hash": payload_hash,
            "collected_at": local_collected_at,
            "observed_at": None,
            "raw_payload": event,
        }
    observed_at = str(ts_res["normalized_utc"])

    raw_tid = event.get("tenantId") or tenant_id
    clean_tenant = str(raw_tid).strip().lower() if raw_tid else "unscoped"

    event_id = str(event.get("id") or "").strip() or None
    dedup_key = make_entra_dedup_key(clean_tenant, event_id, payload_hash)

    status_obj = event.get("status") or {}
    error_code = int(status_obj.get("errorCode", 0))
    failure_reason = status_obj.get("failureReason")
    is_success = (error_code == 0)

    sp_id = str(event.get("servicePrincipalId") or event.get("id") or "").strip() or None

    parsed_event = {
        "is_valid": True,
        "log_category": "managedIdentitySignIn",
        "id": event_id,
        "service_principal_id": sp_id,
        "service_principal_name": event.get("servicePrincipalName"),
        "tenant_id": clean_tenant,
        "resource_id": str(event.get("resourceId") or "").strip() or None,
        "resource_display_name": event.get("resourceDisplayName"),
        "resource_identity": event.get("resourceIdentity"),
        "ip_address": event.get("ipAddress"),
        "error_code": error_code,
        "failure_reason": failure_reason,
        "is_success": is_success,
        "risk_detail": event.get("riskDetail"),
        "risk_level_aggregated": event.get("riskLevelAggregated"),
        "risk_level_during_sign_in": event.get("riskLevelDuringSignIn"),
        "risk_state": event.get("riskState"),
        "correlation_id": event.get("correlationId"),
        "created_date_time": observed_at,
        "observed_at": observed_at,
        "collected_at": local_collected_at,
        "published_at": published_at,
        "payload_hash": payload_hash,
        "dedup_key": dedup_key,
        "raw_payload": event,
    }

    parsed_event["classification"] = classify_entra_telemetry_event(parsed_event)
    return parsed_event


# ---------------------------------------------------------------------------
# Security-Relevant Event Classification (10 Rules)
# ---------------------------------------------------------------------------

def classify_entra_telemetry_event(parsed_event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Apply deterministic classification rules to an Entra telemetry event.
    Returns structured classification or None if event does not match a security rule.
    Never generates compromise verdicts.
    """
    category = parsed_event.get("log_category")
    observed_at = parsed_event.get("observed_at")
    prov = {
        "event_id": parsed_event.get("id"),
        "payload_hash": parsed_event.get("payload_hash"),
        "tenant_id": parsed_event.get("tenant_id"),
    }

    if category == "audit":
        act = (parsed_event.get("activity_display_name") or "").lower()
        audit_cat = (parsed_event.get("category") or "").lower()
        targets = parsed_event.get("target_resources") or []
        target_types = [str(t.get("type") or "").lower() for t in targets]

        # 1. Federated identity credential modifications (check first to avoid generic credential match)
        if (
            "federated identity credential" in act
            or "federatedidentitycredential" in act
        ):
            return {
                "classification": "FEDERATED_CREDENTIAL_MODIFIED",
                "rule": "Workload identity federation credential added, updated, or removed",
                "supporting_fields": {"activity": act, "category": audit_cat, "target_resources": targets},
                "confidence": 95,
                "is_security_relevant": True,
                "timestamp": observed_at,
                "provenance": prov,
            }

        # 2. Application credential additions
        if "federated" not in act and (
            "certificates and secrets management" in act
            or ("credential" in act and "application" in act)
            or (audit_cat == "applicationmanagement" and ("key" in act or "secret" in act or "credential" in act) and "application" in target_types)
        ):
            return {
                "classification": "APP_CREDENTIAL_ADDED",
                "rule": "Application credential or certificate added/modified via directory audit event",
                "supporting_fields": {"activity": act, "category": audit_cat, "target_resources": targets},
                "confidence": 95,
                "is_security_relevant": True,
                "timestamp": observed_at,
                "provenance": prov,
            }

        # 3. Service principal credential additions
        if "federated" not in act and (
            "add service principal credentials" in act
            or ("service principal" in act and "credential" in act)
            or (audit_cat == "applicationmanagement" and ("key" in act or "secret" in act or "credential" in act) and "serviceprincipal" in target_types)
        ):
            return {
                "classification": "SP_CREDENTIAL_ADDED",
                "rule": "Service principal credential added/modified via directory audit event",
                "supporting_fields": {"activity": act, "category": audit_cat, "target_resources": targets},
                "confidence": 95,
                "is_security_relevant": True,
                "timestamp": observed_at,
                "provenance": prov,
            }

        # 4. OAuth permission grant changes
        if (
            "consent to application" in act
            or "delegated permission grant" in act
            or "oauth2permissiongrant" in act
            or "add oauth2permissiongrant" in act
        ):
            return {
                "classification": "OAUTH_GRANT_MODIFIED",
                "rule": "OAuth delegated permission grant consented to or modified",
                "supporting_fields": {"activity": act, "category": audit_cat, "target_resources": targets},
                "confidence": 90,
                "is_security_relevant": True,
                "timestamp": observed_at,
                "provenance": prov,
            }

        # 5. App role assignment changes
        if (
            "app role assignment" in act
            or "approleassignment" in act
        ):
            return {
                "classification": "APP_ROLE_ASSIGNMENT_CHANGED",
                "rule": "Application role (app-only permission) assignment granted or revoked",
                "supporting_fields": {"activity": act, "category": audit_cat, "target_resources": targets},
                "confidence": 90,
                "is_security_relevant": True,
                "timestamp": observed_at,
                "provenance": prov,
            }

        # 6. Directory role assignment changes
        if (
            "member to role" in act
            or "member from role" in act
            or audit_cat == "rolemanagement"
            or "roledefinition" in act
        ):
            return {
                "classification": "DIRECTORY_ROLE_ASSIGNMENT_CHANGED",
                "rule": "Directory/administrator role membership modified",
                "supporting_fields": {"activity": act, "category": audit_cat, "target_resources": targets},
                "confidence": 90,
                "is_security_relevant": True,
                "timestamp": observed_at,
                "provenance": prov,
            }

    elif category in ("userSignIn", "servicePrincipalSignIn", "managedIdentitySignIn"):
        is_success = parsed_event.get("is_success", False)
        error_code = parsed_event.get("error_code", 0)
        risk_agg = str(parsed_event.get("risk_level_aggregated") or "none").lower()
        risk_during = str(parsed_event.get("risk_level_during_sign_in") or "none").lower()
        risk_detail = str(parsed_event.get("risk_detail") or "none").lower()
        risk_state = str(parsed_event.get("risk_state") or "none").lower()

        # 7. Unusual sign-in failures
        if not is_success:
            is_unusual_failure = (
                error_code in (50053, 50126, 50057, 53003, 50074, 50089)
                or risk_agg in ("medium", "high")
                or risk_detail in ("aigeneratedanomaly", "maliciousipaddress", "impossibletravel", "leakedcredentials")
            )
            if is_unusual_failure:
                return {
                    "classification": "UNUSUAL_SIGNIN_FAILURE",
                    "rule": f"Unusual authentication failure (error: {error_code}, reason: {parsed_event.get('failure_reason')}) with elevated risk context",
                    "supporting_fields": {
                        "error_code": error_code,
                        "failure_reason": parsed_event.get("failure_reason"),
                        "risk_level_aggregated": risk_agg,
                        "risk_detail": risk_detail,
                        "ip_address": parsed_event.get("ip_address"),
                    },
                    "confidence": 85,
                    "is_security_relevant": True,
                    "timestamp": observed_at,
                    "provenance": prov,
                }

        # 8. Successful sign-in with relevant risk indicators
        if is_success and (
            risk_agg in ("medium", "high")
            or risk_during in ("medium", "high")
            or risk_state == "atrisk"
        ):
            return {
                "classification": "RISKY_SIGNIN_SUCCESS",
                "rule": f"Successful authentication accompanied by elevated risk level (aggregated: {risk_agg}, during: {risk_during})",
                "supporting_fields": {
                    "risk_level_aggregated": risk_agg,
                    "risk_level_during_sign_in": risk_during,
                    "risk_detail": risk_detail,
                    "ip_address": parsed_event.get("ip_address"),
                    "user_id": parsed_event.get("user_id"),
                },
                "confidence": 80,
                "is_security_relevant": True,
                "timestamp": observed_at,
                "provenance": prov,
            }

        # 9. Managed identity authentication
        if category == "managedIdentitySignIn":
            return {
                "classification": "MANAGED_IDENTITY_AUTHENTICATION",
                "rule": "Authentication session token acquisition by an Azure Managed Identity",
                "supporting_fields": {
                    "service_principal_id": parsed_event.get("service_principal_id"),
                    "resource_id": parsed_event.get("resource_id"),
                    "is_success": is_success,
                },
                "confidence": 75,
                "is_security_relevant": True,
                "timestamp": observed_at,
                "provenance": prov,
            }

        # 10. Service principal authentication
        if category == "servicePrincipalSignIn":
            return {
                "classification": "SERVICE_PRINCIPAL_AUTHENTICATION",
                "rule": "Authentication session token acquisition by an enterprise Service Principal",
                "supporting_fields": {
                    "service_principal_id": parsed_event.get("service_principal_id"),
                    "app_id": parsed_event.get("app_id"),
                    "resource_id": parsed_event.get("resource_id"),
                    "is_success": is_success,
                },
                "confidence": 70,
                "is_security_relevant": True,
                "timestamp": observed_at,
                "provenance": prov,
            }

    return None


# ---------------------------------------------------------------------------
# Database Ingestion & Graph Synchronization
# ---------------------------------------------------------------------------

def ingest_entra_audit_log(
    graph_db: Any,
    raw_record: Union[str, Dict[str, Any]],
    *,
    source_id: str = "entra-audit",
    collected_at: Optional[str] = None,
    published_at: Optional[str] = None,
    tenant_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Ingest a single Entra directory audit event into CTIGraphDB (schema v10).
    Enforces:
      - Deduplication via tenantId:eventId or payload_hash.
      - INVOKED_CONTROL_PLANE relationship creation when initiatedBy and target are resolved.
      - Recording in observation_history for historical as_of audit investigation.
      - Preservation of exact event timestamps.
    """
    parsed = parse_entra_audit_log(
        raw_record,
        collected_at=collected_at,
        published_at=published_at,
        tenant_id=tenant_id,
    )
    if not parsed["is_valid"]:
        return {
            "status": "REJECTED",
            "rejection_reason": parsed.get("rejection_reason"),
            "event_id": parsed.get("id"),
            "payload_hash": parsed.get("payload_hash"),
            "relationship_created": False,
        }

    dedup_key = parsed["dedup_key"]
    conn = graph_db.conn

    # 1. Deduplication check
    existing_ev = conn.execute(
        "SELECT id, relationship_id FROM relationship_evidence WHERE source_reference = ?",
        (dedup_key,),
    ).fetchone()
    if not existing_ev:
        existing_ev = conn.execute(
            "SELECT id FROM observation_history WHERE source_reference = ?",
            (dedup_key,),
        ).fetchone()

    if existing_ev:
        return {
            "status": "DUPLICATE_EVENT",
            "event_id": parsed.get("id"),
            "dedup_key": dedup_key,
            "relationship_created": False,
            "message": "Audit event already ingested (dedup_key match).",
            "payload_hash": parsed["payload_hash"],
        }

    # 2. Resolve InitiatedBy Actor Entity
    actor_id: Optional[str] = None
    actor_cname: Optional[str] = None
    init = parsed["initiated_by"]
    user_init = init.get("user") or {}
    app_init = init.get("app") or {}

    if user_init.get("id"):
        uid = str(user_init["id"]).strip()
        upn = user_init.get("userPrincipalName") or f"User-{uid[:8]}"
        actor_cname = upn
        actor_id, _ = graph_db.upsert_entity(
            canonical_name=upn,
            entity_type="cloud-principal",
            source_id=source_id,
            provider="azure",
            tenant_id=parsed["tenant_id"],
            account_scope_id=parsed["tenant_id"],
            native_id=uid,
            raw_native_id=uid,
            entity_subtype="user",
            observed_at=parsed["observed_at"],
            collected_at=parsed["collected_at"],
        )
    elif app_init.get("servicePrincipalId") or app_init.get("appId"):
        sp_id = str(app_init.get("servicePrincipalId") or app_init.get("appId")).strip()
        sp_name = app_init.get("displayName") or f"ServicePrincipal-{sp_id[:8]}"
        actor_cname = sp_name
        actor_id, _ = graph_db.upsert_entity(
            canonical_name=sp_name,
            entity_type="cloud-principal",
            source_id=source_id,
            provider="azure",
            tenant_id=parsed["tenant_id"],
            account_scope_id=parsed["tenant_id"],
            native_id=sp_id,
            raw_native_id=sp_id,
            entity_subtype="service-principal",
            observed_at=parsed["observed_at"],
            collected_at=parsed["collected_at"],
        )

    # Link actor source IP (if present on Entra audit event) to canonical indicator
    source_ip_indicator_id: Optional[str] = None
    audit_source_ip = user_init.get("ipAddress")
    if actor_id and audit_source_ip:
        source_ip_indicator_id = graph_db.link_runtime_source_ip(
            principal_id=actor_id,
            source_ip=audit_source_ip,
            source_id=source_id,
            principal_label=actor_cname or actor_id,
            observed_at=parsed["observed_at"],
            collected_at=parsed["collected_at"],
            source_reference=dedup_key,
            event_summary=(
                f"Entra directory audit '{parsed['activity_display_name']}' for '{actor_cname}' "
                f"from source IP {audit_source_ip} (result={parsed['result']})."
            ),
        )

    # 3. Resolve Primary Target Resource Entity
    target_id: Optional[str] = None
    target_cname: Optional[str] = None
    target_type: str = "cloud-resource"
    target_subtype: str = "entra-resource"

    targets = parsed.get("target_resources") or []
    if targets:
        first_t = targets[0]
        raw_tid = first_t.get("id")
        if raw_tid:
            raw_tid_str = str(raw_tid).strip()
            t_name = first_t.get("displayName") or f"Resource-{raw_tid_str[:8]}"
            target_cname = t_name
            t_type_str = str(first_t.get("type") or "").strip().lower()

            if t_type_str == "application":
                target_type = "cloud-principal"
                target_subtype = "oauth-application"
            elif t_type_str == "serviceprincipal":
                target_type = "cloud-principal"
                target_subtype = "service-principal"
            elif t_type_str == "user":
                target_type = "cloud-principal"
                target_subtype = "user"
            elif t_type_str in ("role", "directoryrole"):
                target_type = "cloud-policy"
                target_subtype = "directory-role"
            else:
                target_type = "cloud-resource"
                target_subtype = "generic-resource"

            target_id, _ = graph_db.upsert_entity(
                canonical_name=t_name,
                entity_type=target_type,
                source_id=source_id,
                provider="azure",
                tenant_id=parsed["tenant_id"],
                account_scope_id=parsed["tenant_id"],
                native_id=raw_tid_str,
                raw_native_id=raw_tid_str,
                entity_subtype=target_subtype,
                observed_at=parsed["observed_at"],
                collected_at=parsed["collected_at"],
            )

    # 4. Check Operation Outcome (Failures do not create active mutation edges)
    if not parsed["is_success"]:
        # Record failed operation observation on target or actor
        rec_eid = target_id or actor_id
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
                    "Entra Audit Log",
                    parsed["activity_display_name"],
                    parsed["activity_display_name"],
                    "audit-failure",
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
                    f"Audit operation failed ({parsed['result']}): {parsed['activity_display_name']}",
                ),
            )
        return {
            "status": "FAILED_OPERATION",
            "event_id": parsed.get("id"),
            "dedup_key": dedup_key,
            "relationship_created": False,
            "source_ip_indicator_id": source_ip_indicator_id,
            "message": f"Audit operation reported failure ({parsed['result']}); no active relationship created.",
            "parsed_event": parsed,
        }

    # 5. Create INVOKED_CONTROL_PLANE relationship if actor and target are resolved and distinct
    rel_id = None
    if actor_id and target_id and actor_id != target_id:
        ev_snippet = (
            f"Entra directory audit event '{parsed['id']}': actor '{actor_cname}' executed "
            f"'{parsed['activity_display_name']}' targeting '{target_cname}'. Result: Success."
        )
        rel_attrs = {
            "activity_display_name": parsed["activity_display_name"],
            "category": parsed["category"],
            "result": parsed["result"],
            "target_resources": parsed["target_resources"],
            "classification": parsed["classification"],
            "payload_hash": parsed["payload_hash"],
            "event_id": parsed["id"],
        }

        rel_id, _ = graph_db.upsert_relationship(
            source_id=actor_id,
            relationship_type="INVOKED_CONTROL_PLANE",
            target_id=target_id,
            evidence_source_id=source_id,
            evidence_snippet=ev_snippet,
            source_reference=dedup_key,
            observed_at=parsed["observed_at"],
            collected_at=parsed["collected_at"],
            relationship_attributes=rel_attrs,
        )

        return {
            "status": "INVOKED_CONTROL_PLANE_CREATED",
            "event_id": parsed.get("id"),
            "dedup_key": dedup_key,
            "relationship_id": rel_id,
            "relationship_type": "INVOKED_CONTROL_PLANE",
            "actor_entity_id": actor_id,
            "target_entity_id": target_id,
            "source_ip_indicator_id": source_ip_indicator_id,
            "relationship_created": True,
            "observed_at": parsed["observed_at"],
            "classification": parsed["classification"],
            "payload_hash": parsed["payload_hash"],
        }

    # If actor or target is anonymous/system, record in observation_history
    primary_eid = target_id or actor_id
    if primary_eid:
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
                primary_eid,
                source_id,
                "Entra Audit Log",
                parsed["activity_display_name"],
                parsed["activity_display_name"],
                "audit-observation",
                json.dumps(parsed),
                "B",
                "2",
                "REPORTED",
                1,
                parsed["published_at"],
                parsed["observed_at"],
                parsed["observed_at"],
                parsed["collected_at"],
                dedup_key,
                f"Audit event: {parsed['activity_display_name']}",
            ),
        )

    return {
        "status": "AUDIT_OBSERVATION_RECORDED",
        "event_id": parsed.get("id"),
        "dedup_key": dedup_key,
        "source_ip_indicator_id": source_ip_indicator_id,
        "relationship_created": False,
        "message": "Audit event recorded as entity observation without direct relationship.",
        "observed_at": parsed["observed_at"],
        "classification": parsed["classification"],
        "payload_hash": parsed["payload_hash"],
    }


def ingest_entra_signin_log(
    graph_db: Any,
    raw_record: Union[str, Dict[str, Any]],
    *,
    log_type: str = "user",  # "user", "servicePrincipal", or "managedIdentity"
    source_id: str = "entra-signin",
    collected_at: Optional[str] = None,
    published_at: Optional[str] = None,
    tenant_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Ingest a single Entra sign-in record (user, service principal, or managed identity).
    Enforces:
      - Deduplication via tenantId:eventId or payload_hash.
      - Failed authentications NEVER create ASSUMED_IDENTITY relationships.
      - Successful authentications establish ASSUMED_IDENTITY relationships.
      - Managed identities are stored with entity_subtype="managed-identity".
    """
    if log_type == "servicePrincipal":
        parsed = parse_entra_sp_signin(
            raw_record,
            collected_at=collected_at,
            published_at=published_at,
            tenant_id=tenant_id,
        )
    elif log_type == "managedIdentity":
        parsed = parse_entra_managed_identity_signin(
            raw_record,
            collected_at=collected_at,
            published_at=published_at,
            tenant_id=tenant_id,
        )
    else:
        parsed = parse_entra_user_signin(
            raw_record,
            collected_at=collected_at,
            published_at=published_at,
            tenant_id=tenant_id,
        )

    if not parsed["is_valid"]:
        return {
            "status": "REJECTED",
            "rejection_reason": parsed.get("rejection_reason"),
            "event_id": parsed.get("id"),
            "payload_hash": parsed.get("payload_hash"),
            "relationship_created": False,
        }

    dedup_key = parsed["dedup_key"]
    conn = graph_db.conn

    # 1. Deduplication check
    existing_ev = conn.execute(
        "SELECT id, relationship_id FROM relationship_evidence WHERE source_reference = ?",
        (dedup_key,),
    ).fetchone()
    if not existing_ev:
        existing_ev = conn.execute(
            "SELECT id FROM observation_history WHERE source_reference = ?",
            (dedup_key,),
        ).fetchone()

    if existing_ev:
        return {
            "status": "DUPLICATE_EVENT",
            "event_id": parsed.get("id"),
            "dedup_key": dedup_key,
            "relationship_created": False,
            "message": "Sign-in event already ingested (dedup_key match).",
            "payload_hash": parsed["payload_hash"],
        }

    is_success = parsed["is_success"]
    error_code = parsed["error_code"]

    # 2. Resolve Principal Entity
    principal_id: Optional[str] = None
    principal_cname: Optional[str] = None

    if log_type == "user":
        u_id = parsed.get("user_id")
        if u_id:
            u_name = parsed.get("user_principal_name") or parsed.get("user_display_name") or f"User-{u_id[:8]}"
            principal_cname = u_name
            principal_id, _ = graph_db.upsert_entity(
                canonical_name=u_name,
                entity_type="cloud-principal",
                source_id=source_id,
                provider="azure",
                tenant_id=parsed["tenant_id"],
                account_scope_id=parsed["tenant_id"],
                native_id=u_id,
                raw_native_id=u_id,
                entity_subtype="user",
                observed_at=parsed["observed_at"],
                collected_at=parsed["collected_at"],
            )

    elif log_type == "servicePrincipal":
        sp_id = parsed.get("service_principal_id") or parsed.get("app_id")
        if sp_id:
            sp_name = parsed.get("service_principal_name") or f"ServicePrincipal-{sp_id[:8]}"
            principal_cname = sp_name
            principal_id, _ = graph_db.upsert_entity(
                canonical_name=sp_name,
                entity_type="cloud-principal",
                source_id=source_id,
                provider="azure",
                tenant_id=parsed["tenant_id"],
                account_scope_id=parsed["tenant_id"],
                native_id=sp_id,
                raw_native_id=sp_id,
                entity_subtype="service-principal",
                observed_at=parsed["observed_at"],
                collected_at=parsed["collected_at"],
            )

    elif log_type == "managedIdentity":
        mi_id = parsed.get("service_principal_id")
        if mi_id:
            mi_name = parsed.get("service_principal_name") or f"ManagedIdentity-{mi_id[:8]}"
            principal_cname = mi_name
            principal_id, _ = graph_db.upsert_entity(
                canonical_name=mi_name,
                entity_type="cloud-principal",
                source_id=source_id,
                provider="azure",
                tenant_id=parsed["tenant_id"],
                account_scope_id=parsed["tenant_id"],
                native_id=mi_id,
                raw_native_id=mi_id,
                entity_subtype="managed-identity",
                observed_at=parsed["observed_at"],
                collected_at=parsed["collected_at"],
            )

    # 3. Failed Sign-In Handling: NEVER creates ASSUMED_IDENTITY edge
    if not is_success:
        if principal_id:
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
                    principal_id,
                    source_id,
                    "Entra Sign-In Log",
                    f"Authentication Failure ({error_code})",
                    f"Authentication Failure ({error_code})",
                    "signin-failure",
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
                    f"Failed sign-in (error: {error_code}, reason: {parsed.get('failure_reason')}): {principal_cname}",
                ),
            )
            graph_db.link_runtime_source_ip(
                principal_id=principal_id,
                principal_label=principal_cname or "",
                source_ip=parsed.get("ip_address"),
                source_id=source_id,
                observed_at=parsed["observed_at"],
                collected_at=parsed["collected_at"],
                source_reference=dedup_key,
                event_summary=f"Failed Entra sign-in ({error_code}) for '{principal_cname}' from {parsed.get('ip_address')}.",
            )

        return {
            "status": "FAILED_AUTHENTICATION",
            "event_id": parsed.get("id"),
            "dedup_key": dedup_key,
            "error_code": error_code,
            "failure_reason": parsed.get("failure_reason"),
            "relationship_created": False,
            "classification": parsed["classification"],
            "message": f"Sign-in reported failure ({error_code}); no active relationship created.",
            "parsed_event": parsed,
        }

    # 4. Successful Sign-In: Resolve Target Resource / Application
    target_id: Optional[str] = None
    target_cname: Optional[str] = None
    raw_target_guid = parsed.get("resource_id") or parsed.get("app_id")

    if raw_target_guid:
        raw_tg_str = str(raw_target_guid).strip()
        t_name = parsed.get("resource_display_name") or parsed.get("app_display_name") or f"App-{raw_tg_str[:8]}"
        target_cname = t_name
        target_id, _ = graph_db.upsert_entity(
            canonical_name=t_name,
            entity_type="cloud-principal",
            source_id=source_id,
            provider="azure",
            tenant_id=parsed["tenant_id"],
            account_scope_id=parsed["tenant_id"],
            native_id=raw_tg_str,
            raw_native_id=raw_tg_str,
            entity_subtype="service-principal",
            observed_at=parsed["observed_at"],
            collected_at=parsed["collected_at"],
        )

    # 5. Create ASSUMED_IDENTITY Relationship
    if principal_id and target_id and principal_id != target_id:
        ev_snippet = (
            f"Entra sign-in event '{parsed['id']}': principal '{principal_cname}' authenticated "
            f"to application/resource '{target_cname}'. Result: Success."
        )

        rel_attrs = {
            "event_id": parsed["id"],
            "outcome": "Success",
            "ip_address": parsed.get("ip_address"),
            "location": parsed.get("location"),
            "client_app_used": parsed.get("client_app_used"),
            "risk_level_aggregated": parsed.get("risk_level_aggregated"),
            "risk_detail": parsed.get("risk_detail"),
            "conditional_access_status": parsed.get("conditional_access_status"),
            "classification": parsed["classification"],
            "payload_hash": parsed["payload_hash"],
        }

        rel_id, _ = graph_db.upsert_relationship(
            source_id=principal_id,
            relationship_type="ASSUMED_IDENTITY",
            target_id=target_id,
            evidence_source_id=source_id,
            evidence_snippet=ev_snippet,
            source_reference=dedup_key,
            observed_at=parsed["observed_at"],
            collected_at=parsed["collected_at"],
            relationship_attributes=rel_attrs,
        )
        linked_ip_id = graph_db.link_runtime_source_ip(
            principal_id=principal_id,
            principal_label=principal_cname or "",
            source_ip=parsed.get("ip_address"),
            source_id=source_id,
            observed_at=parsed["observed_at"],
            collected_at=parsed["collected_at"],
            source_reference=dedup_key,
            event_summary=f"Successful Entra sign-in ({parsed['id']}) for '{principal_cname}' from {parsed.get('ip_address')} targeting '{target_cname}'.",
        )

        return {
            "status": "ASSUMED_IDENTITY_CREATED",
            "event_id": parsed.get("id"),
            "dedup_key": dedup_key,
            "relationship_id": rel_id,
            "relationship_type": "ASSUMED_IDENTITY",
            "principal_entity_id": principal_id,
            "target_entity_id": target_id,
            "source_ip_indicator_id": linked_ip_id,
            "relationship_created": True,
            "observed_at": parsed["observed_at"],
            "classification": parsed["classification"],
            "payload_hash": parsed["payload_hash"],
        }

    return {
        "status": "SIGNIN_RECORDED_NO_RELATIONSHIP",
        "event_id": parsed.get("id"),
        "dedup_key": dedup_key,
        "relationship_created": False,
        "message": "Sign-in succeeded but target application could not be resolved into a distinct graph endpoint.",
        "observed_at": parsed["observed_at"],
        "classification": parsed["classification"],
        "payload_hash": parsed["payload_hash"],
    }


def ingest_entra_telemetry_record(
    graph_db: Any,
    raw_record: Union[str, Dict[str, Any]],
    *,
    event_category: Optional[str] = None,
    source_id: Optional[str] = None,
    collected_at: Optional[str] = None,
    published_at: Optional[str] = None,
    tenant_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Unified entry point for ingesting any Entra telemetry record.
    Automatically detects category (audit, user, servicePrincipal, managedIdentity) if not provided.
    """
    if isinstance(raw_record, str):
        try:
            event = json.loads(raw_record)
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            return {
                "status": "REJECTED",
                "rejection_reason": f"Malformed JSON: {exc}",
                "relationship_created": False,
            }
    elif isinstance(raw_record, dict):
        event = raw_record
    else:
        return {
            "status": "REJECTED",
            "rejection_reason": f"Expected dict or JSON string; got {type(raw_record).__name__}",
            "relationship_created": False,
        }

    # Category auto-detection
    cat = event_category
    if not cat:
        if "activityDisplayName" in event or "targetResources" in event:
            cat = "audit"
        elif "servicePrincipalCredentialKeyId" in event or "servicePrincipalCredentialThumbprint" in event:
            cat = "servicePrincipal"
        elif "resourceIdentity" in event:
            cat = "managedIdentity"
        elif "userPrincipalName" in event or "userId" in event:
            cat = "user"
        elif "servicePrincipalId" in event:
            cat = "servicePrincipal"
        else:
            cat = "user"

    if cat == "audit":
        return ingest_entra_audit_log(
            graph_db,
            event,
            source_id=source_id or "entra-audit",
            collected_at=collected_at,
            published_at=published_at,
            tenant_id=tenant_id,
        )
    else:
        return ingest_entra_signin_log(
            graph_db,
            event,
            log_type=cat,
            source_id=source_id or "entra-signin",
            collected_at=collected_at,
            published_at=published_at,
            tenant_id=tenant_id,
        )


# ---------------------------------------------------------------------------
# Investigation & OAuth Correlation Subsystem
# ---------------------------------------------------------------------------

def correlate_entra_runtime_telemetry(
    graph_db: Any,
    entity_id_or_native_id: str,
    *,
    reference_time: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    """
    Correlate runtime telemetry for an Entra identity (User, Service Principal, App Registration).
    Evaluates:
      - Direct audit events (where identity is actor or target).
      - Sign-in events (successes and failures).
      - Security-relevant classifications.
      - Correlation with existing Phase 4B.3.4C OAuth grants & app role assignments.
      - Historical as_of temporal filtering: excludes events where observed_at > reference_time.
      - Clear separation of verified facts from analytical hypotheses.
    """
    ref_dt = reference_time or dt.datetime.now(dt.timezone.utc)
    ref_iso = ref_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    ent = graph_db.find_entity(entity_id_or_native_id)
    if not ent:
        row = graph_db.conn.execute(
            "SELECT * FROM entities WHERE native_id = ?",
            (entity_id_or_native_id,),
        ).fetchone()
        ent = dict(row) if row else None

    if not ent:
        return {
            "status": "ENTITY_NOT_FOUND",
            "entity_identifier": entity_id_or_native_id,
            "has_runtime_telemetry": False,
            "audit_events": [],
            "user_signins": [],
            "sp_signins": [],
            "managed_identity_signins": [],
            "authentication_failures": [],
            "security_relevant_events": [],
            "correlated_oauth_summary": None,
            "correlations": [],
        }

    prov = ent.get("provider")
    if prov and prov not in ("azure", "generic-cloud"):
        return {
            "status": "NOT_ENTRA_ENTITY",
            "entity_identifier": entity_id_or_native_id,
            "has_runtime_telemetry": False,
            "audit_events": [],
            "user_signins": [],
            "sp_signins": [],
            "managed_identity_signins": [],
            "authentication_failures": [],
            "security_relevant_events": [],
            "correlated_oauth_summary": None,
            "correlations": [],
        }

    eid = ent["id"]
    nid = ent.get("native_id") or ""
    cname = ent.get("canonical_name") or ""
    tid = ent.get("tenant_id") or ""

    # Query relationships
    rels = graph_db.get_entity_relationships(eid)

    audit_events: List[Dict[str, Any]] = []
    user_signins: List[Dict[str, Any]] = []
    sp_signins: List[Dict[str, Any]] = []
    mi_signins: List[Dict[str, Any]] = []
    auth_failures: List[Dict[str, Any]] = []
    security_relevant: List[Dict[str, Any]] = []

    # 1. Inspect graph relationships (INVOKED_CONTROL_PLANE and ASSUMED_IDENTITY)
    for r in rels:
        ev_sources = {ev.get("source_id") for ev in r.get("evidence", [])}
        if ev_sources and not any(s in ("entra-audit", "entra-signin", "entra-oauth") for s in ev_sources):
            # Exclude non-Entra relationships (e.g. AWS CloudTrail ASSUMED_IDENTITY)
            continue

        r_obs = r.get("first_observed_at") or r.get("created_at") or ""
        if r_obs and r_obs > ref_iso:
            # Exclude future events relative to reference_time
            continue

        rtype = r["relationship_type"]
        attrs = r.get("attributes") or {}
        cls_info = attrs.get("classification")
        if cls_info:
            security_relevant.append(cls_info)

        if rtype == "INVOKED_CONTROL_PLANE":
            audit_events.append({
                "relationship_id": r["id"],
                "actor_id": r["source_id"],
                "actor_name": r["source_name"],
                "target_id": r["target_id"],
                "target_name": r["target_name"],
                "activity": attrs.get("activity_display_name"),
                "category": attrs.get("category"),
                "result": attrs.get("result"),
                "observed_at": r_obs,
                "event_id": attrs.get("event_id"),
            })

        elif rtype == "ASSUMED_IDENTITY":
            entry = {
                "relationship_id": r["id"],
                "principal_id": r["source_id"],
                "principal_name": r["source_name"],
                "target_id": r["target_id"],
                "target_name": r["target_name"],
                "ip_address": attrs.get("ip_address"),
                "location": attrs.get("location"),
                "client_app": attrs.get("client_app_used"),
                "risk_level": attrs.get("risk_level_aggregated"),
                "observed_at": r_obs,
                "event_id": attrs.get("event_id"),
            }
            if r["source_id"] == eid:
                user_signins.append(entry)
            else:
                sp_signins.append(entry)

    # 2. Inspect observation_history for failed authentications and non-relational audit records
    obs_rows = graph_db.conn.execute(
        """
        SELECT * FROM observation_history
        WHERE entity_id = ?
        ORDER BY first_observed_at DESC
        """,
        (eid,),
    ).fetchall()

    for ob in obs_rows:
        ob_dict = dict(ob)
        ob_time = ob_dict.get("first_observed_at") or ""
        if ob_time and ob_time > ref_iso:
            continue

        raw_attrs = ob_dict.get("attributes_json")
        attrs = json.loads(raw_attrs) if raw_attrs else {}
        cls_info = attrs.get("classification")
        if cls_info and cls_info not in security_relevant:
            security_relevant.append(cls_info)

        ttype = ob_dict.get("threat_type")
        if ttype == "signin-failure":
            auth_failures.append({
                "source_reference": ob_dict.get("source_reference"),
                "error_code": attrs.get("error_code"),
                "failure_reason": attrs.get("failure_reason"),
                "ip_address": attrs.get("ip_address"),
                "observed_at": ob_time,
                "classification": cls_info,
            })
        elif ttype in ("audit-observation", "audit-failure"):
            audit_events.append({
                "activity": attrs.get("activity_display_name") or ob_dict.get("original_value"),
                "category": attrs.get("category"),
                "result": attrs.get("result"),
                "observed_at": ob_time,
                "event_id": attrs.get("id"),
                "classification": cls_info,
            })

    # 3. Cross-reference with existing Phase 4B.3.4C OAuth intelligence
    from cti.entra_oauth import get_entra_oauth_analysis
    oauth_summary = get_entra_oauth_analysis(graph_db, eid, reference_time=reference_time)

    # 4. Synthesize contextual correlations
    correlations: List[Dict[str, Any]] = []
    if oauth_summary and oauth_summary.get("has_grants"):
        high_priv_grants = [g for g in oauth_summary.get("delegated_grants", []) if g.get("is_high_privilege")]
        high_priv_roles = [r for r in oauth_summary.get("app_role_assignments", []) if r.get("is_high_privilege")]

        # Credential added to high-privilege entity
        cred_events = [e for e in security_relevant if e.get("classification") in ("APP_CREDENTIAL_ADDED", "SP_CREDENTIAL_ADDED")]
        if cred_events and (high_priv_grants or high_priv_roles):
            correlations.append({
                "type": "CREDENTIAL_ADDED_TO_HIGH_PRIVILEGE_ENTITY",
                "message": (
                    f"Entity '{cname}' possesses high-privilege permissions ({len(high_priv_grants)} grants, "
                    f"{len(high_priv_roles)} roles) and had new credentials added at {cred_events[0].get('timestamp')}. "
                    "Notice: Requires independent operational confirmation before concluding credential hijacking."
                ),
                "severity": "HIGH",
            })

        # Successful risky sign-in to high-privilege entity
        risky_signins = [e for e in security_relevant if e.get("classification") == "RISKY_SIGNIN_SUCCESS"]
        if risky_signins and (high_priv_grants or high_priv_roles):
            correlations.append({
                "type": "RISKY_SIGNIN_TO_HIGH_PRIVILEGE_ENTITY",
                "message": (
                    f"Entity '{cname}' possesses high-privilege permissions and observed successful authentication "
                    f"with elevated risk indicators at {risky_signins[0].get('timestamp')}. "
                    "Notice: Authentication success is not proof of compromise without subsequent anomalous API activity."
                ),
                "severity": "CRITICAL",
            })

    has_telemetry = bool(
        audit_events or user_signins or sp_signins or mi_signins or auth_failures or security_relevant
    )

    return {
        "status": "OK",
        "entity_id": eid,
        "canonical_name": cname,
        "native_id": nid,
        "tenant_id": tid,
        "has_runtime_telemetry": has_telemetry,
        "audit_events": audit_events,
        "user_signins": user_signins,
        "sp_signins": sp_signins,
        "managed_identity_signins": mi_signins,
        "authentication_failures": auth_failures,
        "security_relevant_events": security_relevant,
        "correlated_oauth_summary": oauth_summary,
        "correlations": correlations,
    }


def get_entra_runtime_telemetry(
    graph_db: Any,
    entity_id_or_native_id: str,
    *,
    reference_time: Optional[dt.datetime] = None,
) -> Optional[Dict[str, Any]]:
    """Helper method for ThreatIntelDB / CTIInvestigator."""
    res = correlate_entra_runtime_telemetry(
        graph_db,
        entity_id_or_native_id,
        reference_time=reference_time,
    )
    if res.get("status") == "ENTITY_NOT_FOUND":
        return None
    return res
