"""
Google Cloud Platform (GCP) IAM & Service Account Impersonation Intelligence Engine
==================================================================================
Phase 4B.3.5C: Deterministic parsing of GCP IAM policies, role resolution,
CEL condition evaluation, hierarchy inheritance, service account impersonation
modeling (CAN_ASSUME), cross-project access evaluation, and threat scenario detection.

Strictly zero schema churn. Idempotent, provenance-preserving synchronization.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import sqlite3
import re
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Union

from cti.gcp_ontology import (
    classify_gcp_service_account,
    parse_gcp_iam_role,
)
from cti.normalizer import normalize_cloud_identifier


# Canonical Predefined Roles and Standard Permissions Catalog
GCP_ROLE_CATALOG: Dict[str, Dict[str, Any]] = {
    # Basic / Primitive Roles
    "roles/owner": {
        "title": "Owner",
        "description": "Full access to all resources across the project or organization.",
        "role_type": "BASIC",
        "is_privileged": True,
        "included_permissions": [
            "*",
            "resourcemanager.projects.setIamPolicy",
            "resourcemanager.projects.getIamPolicy",
            "iam.serviceAccounts.actAs",
            "iam.serviceAccounts.getAccessToken",
            "iam.serviceAccountKeys.create",
        ],
    },
    "roles/editor": {
        "title": "Editor",
        "description": "Edit access to all resources; cannot modify IAM policies or billing.",
        "role_type": "BASIC",
        "is_privileged": True,
        "included_permissions": [
            "compute.*",
            "storage.*",
            "iam.serviceAccounts.actAs",
            "iam.serviceAccounts.getAccessToken",
            "iam.serviceAccountKeys.create",
        ],
    },
    "roles/viewer": {
        "title": "Viewer",
        "description": "Read-only access to all resources.",
        "role_type": "BASIC",
        "is_privileged": False,
        "included_permissions": [
            "*.get",
            "*.list",
        ],
    },
    # Service Account Impersonation & User Roles
    "roles/iam.serviceAccountTokenCreator": {
        "title": "Service Account Token Creator",
        "description": "Impersonate service accounts to create OAuth 2.0 access tokens and sign blobs/JWTs.",
        "role_type": "PREDEFINED",
        "is_privileged": True,
        "capability": "IMPERSONATION",
        "included_permissions": [
            "iam.serviceAccounts.getAccessToken",
            "iam.serviceAccounts.getOpenIdToken",
            "iam.serviceAccounts.signBlob",
            "iam.serviceAccounts.signJwt",
            "iam.serviceAccounts.implicitDelegation",
        ],
    },
    "roles/iam.serviceAccountUser": {
        "title": "Service Account User",
        "description": "Attach a service account to a workload resource (actAs) without direct token creation.",
        "role_type": "PREDEFINED",
        "is_privileged": False,
        "capability": "ACT_AS",
        "included_permissions": [
            "iam.serviceAccounts.actAs",
        ],
    },
    "roles/iam.serviceAccountKeyAdmin": {
        "title": "Service Account Key Admin",
        "description": "Create, delete, list, and manage service account private keys.",
        "role_type": "PREDEFINED",
        "is_privileged": True,
        "capability": "KEY_ADMINISTRATION",
        "included_permissions": [
            "iam.serviceAccountKeys.create",
            "iam.serviceAccountKeys.delete",
            "iam.serviceAccountKeys.get",
            "iam.serviceAccountKeys.list",
        ],
    },
    "roles/iam.serviceAccountAdmin": {
        "title": "Service Account Admin",
        "description": "Create, configure, and manage service accounts and their IAM policies.",
        "role_type": "PREDEFINED",
        "is_privileged": True,
        "capability": "IAM_ADMINISTRATION",
        "included_permissions": [
            "iam.serviceAccounts.create",
            "iam.serviceAccounts.delete",
            "iam.serviceAccounts.get",
            "iam.serviceAccounts.getIamPolicy",
            "iam.serviceAccounts.list",
            "iam.serviceAccounts.setIamPolicy",
            "iam.serviceAccounts.update",
        ],
    },
    "roles/iam.securityAdmin": {
        "title": "Security Admin",
        "description": "Manage IAM policies and security configurations across resources.",
        "role_type": "PREDEFINED",
        "is_privileged": True,
        "capability": "POLICY_TAKEOVER",
        "included_permissions": [
            "resourcemanager.projects.getIamPolicy",
            "resourcemanager.projects.setIamPolicy",
            "resourcemanager.organizations.getIamPolicy",
            "resourcemanager.organizations.setIamPolicy",
            "resourcemanager.folders.getIamPolicy",
            "resourcemanager.folders.setIamPolicy",
        ],
    },
    "roles/resourcemanager.organizationAdmin": {
        "title": "Organization Administrator",
        "description": "Full control over all organization resources and hierarchy.",
        "role_type": "PREDEFINED",
        "is_privileged": True,
        "capability": "ORGANIZATION_ADMIN",
        "included_permissions": [
            "*",
            "resourcemanager.organizations.setIamPolicy",
            "resourcemanager.organizations.getIamPolicy",
        ],
    },
    "roles/resourcemanager.folderAdmin": {
        "title": "Folder Admin",
        "description": "Full control over folder resources, child projects, and IAM policies.",
        "role_type": "PREDEFINED",
        "is_privileged": True,
        "capability": "FOLDER_ADMIN",
        "included_permissions": [
            "resourcemanager.folders.setIamPolicy",
            "resourcemanager.folders.getIamPolicy",
            "resourcemanager.projects.create",
        ],
    },
    "roles/resourcemanager.projectIamAdmin": {
        "title": "Project IAM Admin",
        "description": "Administer project IAM policies.",
        "role_type": "PREDEFINED",
        "is_privileged": True,
        "capability": "POLICY_TAKEOVER",
        "included_permissions": [
            "resourcemanager.projects.setIamPolicy",
            "resourcemanager.projects.getIamPolicy",
        ],
    },
    "roles/storage.admin": {
        "title": "Storage Admin",
        "description": "Full control over Cloud Storage buckets and objects.",
        "role_type": "PREDEFINED",
        "is_privileged": True,
        "included_permissions": [
            "storage.buckets.*",
            "storage.objects.*",
        ],
    },
    "roles/storage.objectAdmin": {
        "title": "Storage Object Admin",
        "description": "Full control over Cloud Storage objects.",
        "role_type": "PREDEFINED",
        "is_privileged": False,
        "included_permissions": [
            "storage.objects.create",
            "storage.objects.delete",
            "storage.objects.get",
            "storage.objects.list",
            "storage.objects.update",
        ],
    },
    "roles/compute.admin": {
        "title": "Compute Admin",
        "description": "Full control over Compute Engine instances, disks, and network resources.",
        "role_type": "PREDEFINED",
        "is_privileged": True,
        "included_permissions": [
            "compute.*",
            "compute.instances.create",
            "compute.instances.setServiceAccount",
        ],
    },
}

# High-Risk / Toxic Permission Sets
HIGH_RISK_PERMISSIONS: FrozenSet[str] = frozenset({
    "iam.serviceAccounts.getAccessToken",
    "iam.serviceAccounts.actAs",
    "iam.serviceAccountKeys.create",
    "iam.serviceAccounts.setIamPolicy",
    "resourcemanager.projects.setIamPolicy",
    "resourcemanager.organizations.setIamPolicy",
    "resourcemanager.folders.setIamPolicy",
})


def compute_gcp_policy_hash(policy_doc: Union[str, Dict[str, Any]]) -> str:
    """Compute deterministic SHA-256 hash of a GCP IAM policy document."""
    if isinstance(policy_doc, dict):
        raw = json.dumps(policy_doc, sort_keys=True, separators=(",", ":"))
    else:
        raw = str(policy_doc).strip()
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def normalize_gcp_policy_member(member_str: str) -> Dict[str, Any]:
    """
    Parse and normalize a GCP IAM policy member string.
    Supports:
      - user:<email>
      - serviceAccount:<email>
      - group:<email>
      - domain:<domain>
      - principal://...
      - principalSet://...
      - allUsers
      - allAuthenticatedUsers
    """
    clean = str(member_str or "").strip()
    if not clean:
        return {
            "is_valid": False,
            "member_type": None,
            "raw_member": clean,
            "normalized_identity": None,
            "entity_type": None,
            "entity_subtype": None,
            "rejection_reason": "[INVALID_GCP_POLICY_MEMBER] Empty or missing policy member.",
        }

    # Public / Wildcard members
    if clean == "allUsers":
        return {
            "is_valid": True,
            "member_type": "ALL_USERS",
            "raw_member": clean,
            "normalized_identity": "allUsers",
            "canonical_name": "allUsers",
            "entity_type": "cloud-principal",
            "entity_subtype": "anonymous-principal",
            "account_scope_id": "GLOBAL",
            "tenant_id": "GLOBAL",
            "is_public": True,
            "rejection_reason": None,
        }

    if clean == "allAuthenticatedUsers":
        return {
            "is_valid": True,
            "member_type": "ALL_AUTHENTICATED_USERS",
            "raw_member": clean,
            "normalized_identity": "allAuthenticatedUsers",
            "canonical_name": "allAuthenticatedUsers",
            "entity_type": "cloud-principal",
            "entity_subtype": "wildcard-principal",
            "account_scope_id": "GLOBAL",
            "tenant_id": "GLOBAL",
            "is_public": True,
            "rejection_reason": None,
        }

    # Prefix-based members
    if ":" in clean and not clean.startswith("principal"):
        prefix, value = clean.split(":", 1)
        prefix = prefix.strip().lower()
        value = value.strip()

        if prefix == "user":
            norm = normalize_cloud_identifier("gcp", value, entity_type="cloud-principal", entity_subtype="user")
            return {
                "is_valid": True,
                "member_type": "USER",
                "raw_member": clean,
                "normalized_identity": value.lower(),
                "canonical_name": value.lower(),
                "entity_type": "cloud-principal",
                "entity_subtype": "user",
                "account_scope_id": "GLOBAL",
                "tenant_id": "UNSCOPED",
                "is_public": False,
                "rejection_reason": None,
            }

        elif prefix == "serviceaccount":
            sa_class = classify_gcp_service_account(value)
            if not sa_class["is_valid"]:
                return {
                    "is_valid": False,
                    "member_type": "SERVICE_ACCOUNT",
                    "raw_member": clean,
                    "normalized_identity": None,
                    "entity_type": None,
                    "entity_subtype": None,
                    "rejection_reason": f"[INVALID_GCP_POLICY_MEMBER] Invalid service account '{value}': {sa_class['rejection_reason']}",
                }
            norm = normalize_cloud_identifier("gcp", value, entity_type="cloud-principal", entity_subtype="service-account")
            return {
                "is_valid": True,
                "member_type": "SERVICE_ACCOUNT",
                "raw_member": clean,
                "normalized_identity": norm["native_id"],
                "canonical_name": norm["native_id"],
                "entity_type": "cloud-principal",
                "entity_subtype": "service-account",
                "account_scope_id": norm["account_scope_id"],
                "tenant_id": norm["tenant_id"],
                "is_public": False,
                "metadata": norm.get("metadata", {}),
                "rejection_reason": None,
            }

        elif prefix == "group":
            return {
                "is_valid": True,
                "member_type": "GROUP",
                "raw_member": clean,
                "normalized_identity": value.lower(),
                "canonical_name": value.lower(),
                "entity_type": "cloud-principal",
                "entity_subtype": "group",
                "account_scope_id": "GLOBAL",
                "tenant_id": "UNSCOPED",
                "is_public": False,
                "rejection_reason": None,
            }

        elif prefix == "domain":
            return {
                "is_valid": True,
                "member_type": "DOMAIN",
                "raw_member": clean,
                "normalized_identity": value.lower(),
                "canonical_name": value.lower(),
                "entity_type": "cloud-principal",
                "entity_subtype": "external-account",
                "account_scope_id": "GLOBAL",
                "tenant_id": value.lower(),
                "is_public": False,
                "rejection_reason": None,
            }

    # Workload Identity Federation
    if clean.startswith("principal://") or clean.startswith("principalSet://"):
        return {
            "is_valid": True,
            "member_type": "WORKLOAD_IDENTITY",
            "raw_member": clean,
            "normalized_identity": clean,
            "canonical_name": clean,
            "entity_type": "cloud-principal",
            "entity_subtype": "workload-identity",
            "account_scope_id": "GLOBAL",
            "tenant_id": "GLOBAL",
            "is_public": False,
            "rejection_reason": None,
        }

    # Bare email without prefix (default to user or service account depending on email domain)
    if "@" in clean:
        sa_class = classify_gcp_service_account(clean)
        if sa_class["is_valid"]:
            norm = normalize_cloud_identifier("gcp", clean, entity_type="cloud-principal", entity_subtype="service-account")
            return {
                "is_valid": True,
                "member_type": "SERVICE_ACCOUNT",
                "raw_member": clean,
                "normalized_identity": norm["native_id"],
                "canonical_name": norm["native_id"],
                "entity_type": "cloud-principal",
                "entity_subtype": "service-account",
                "account_scope_id": norm["account_scope_id"],
                "tenant_id": norm["tenant_id"],
                "is_public": False,
                "metadata": norm.get("metadata", {}),
                "rejection_reason": None,
            }
        else:
            return {
                "is_valid": True,
                "member_type": "USER",
                "raw_member": clean,
                "normalized_identity": clean.lower(),
                "canonical_name": clean.lower(),
                "entity_type": "cloud-principal",
                "entity_subtype": "user",
                "account_scope_id": "GLOBAL",
                "tenant_id": "UNSCOPED",
                "is_public": False,
                "rejection_reason": None,
            }

    return {
        "is_valid": False,
        "member_type": None,
        "raw_member": clean,
        "normalized_identity": None,
        "entity_type": None,
        "entity_subtype": None,
        "rejection_reason": f"[INVALID_GCP_POLICY_MEMBER] Unrecognized GCP IAM member format: '{clean}'.",
    }


def evaluate_cel_condition(
    expression: str,
    context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Evaluate Common Expression Language (CEL) IAM condition expression conservatively.
    Returns:
      - SATISFIED: Context proves condition is met.
      - NOT_SATISFIED: Context proves condition is not met.
      - UNKNOWN: Required variable not supplied in context.
      - UNSUPPORTED: Expression uses complex syntax or functions outside supported evaluator.
    Never silently treats UNKNOWN or UNSUPPORTED as SATISFIED.
    """
    expr = str(expression or "").strip()
    ctx = dict(context or {})

    if not expr:
        return {
            "status": "SATISFIED",
            "is_satisfied": True,
            "expression": expr,
            "reason": "Empty condition is unconditionally satisfied.",
        }

    # Literal booleans
    if expr.lower() == "true":
        return {"status": "SATISFIED", "is_satisfied": True, "expression": expr, "reason": "Literal true."}
    if expr.lower() == "false":
        return {"status": "NOT_SATISFIED", "is_satisfied": False, "expression": expr, "reason": "Literal false."}

    # Timestamp comparison: request.time < timestamp("...") or request.time > timestamp("...")
    m_ts = re.match(
        r"^request\.time\s*(?P<op><|<=|>|>=|==|!=)\s*timestamp\([\"'](?P<ts>[^\"']+)[\"']\)$",
        expr,
    )
    if m_ts:
        op = m_ts.group("op")
        target_ts_raw = m_ts.group("ts")
        try:
            target_dt = dt.datetime.fromisoformat(target_ts_raw.replace("Z", "+00:00"))
        except (ValueError, TypeError, OverflowError) as exc:
            return {
                "status": "UNSUPPORTED",
                "is_satisfied": False,
                "expression": expr,
                "reason": f"Malformed timestamp literal in CEL expression: {exc}",
            }

        ref_time = ctx.get("request_time") or ctx.get("reference_time")
        if not ref_time:
            return {
                "status": "UNKNOWN",
                "is_satisfied": False,
                "expression": expr,
                "reason": "Evaluation context lacks 'request_time' or 'reference_time' for temporal comparison.",
            }

        if isinstance(ref_time, str):
            try:
                curr_dt = dt.datetime.fromisoformat(ref_time.replace("Z", "+00:00"))
            except (ValueError, TypeError, OverflowError) as exc:
                return {
                    "status": "UNKNOWN",
                    "is_satisfied": False,
                    "expression": expr,
                    "reason": f"Invalid reference_time in context: {exc}",
                }
        elif isinstance(ref_time, dt.datetime):
            curr_dt = ref_time
            if curr_dt.tzinfo is None:
                curr_dt = curr_dt.replace(tzinfo=dt.timezone.utc)
        else:
            return {
                "status": "UNKNOWN",
                "is_satisfied": False,
                "expression": expr,
                "reason": "Invalid reference_time type in context.",
            }

        if target_dt.tzinfo is None:
            target_dt = target_dt.replace(tzinfo=dt.timezone.utc)

        sat = False
        if op == "<":
            sat = curr_dt < target_dt
        elif op == "<=":
            sat = curr_dt <= target_dt
        elif op == ">":
            sat = curr_dt > target_dt
        elif op == ">=":
            sat = curr_dt >= target_dt
        elif op == "==":
            sat = curr_dt == target_dt
        elif op == "!=":
            sat = curr_dt != target_dt

        return {
            "status": "SATISFIED" if sat else "NOT_SATISFIED",
            "is_satisfied": sat,
            "expression": expr,
            "reason": f"request.time ({curr_dt.isoformat()}) {op} {target_dt.isoformat()}",
        }

    # Resource name comparison: resource.name.startsWith("...")
    m_starts = re.match(
        r"^resource\.name\.startsWith\([\"'](?P<prefix>[^\"']+)[\"']\)$",
        expr,
    )
    if m_starts:
        prefix = m_starts.group("prefix")
        res_name = ctx.get("resource_name")
        if not res_name:
            return {
                "status": "UNKNOWN",
                "is_satisfied": False,
                "expression": expr,
                "reason": "Context missing 'resource_name' for resource.name.startsWith check.",
            }
        sat = str(res_name).startswith(prefix)
        return {
            "status": "SATISFIED" if sat else "NOT_SATISFIED",
            "is_satisfied": sat,
            "expression": expr,
            "reason": f"resource.name ('{res_name}') startsWith '{prefix}' -> {sat}",
        }

    # Resource name equality: resource.name == "..."
    m_eq = re.match(
        r"^resource\.name\s*(?P<op>==|!=)\s*[\"'](?P<target>[^\"']+)[\"']$",
        expr,
    )
    if m_eq:
        op = m_eq.group("op")
        target = m_eq.group("target")
        res_name = ctx.get("resource_name")
        if not res_name:
            return {
                "status": "UNKNOWN",
                "is_satisfied": False,
                "expression": expr,
                "reason": "Context missing 'resource_name' for resource.name equality check.",
            }
        is_equal = str(res_name) == target
        sat = is_equal if op == "==" else not is_equal
        return {
            "status": "SATISFIED" if sat else "NOT_SATISFIED",
            "is_satisfied": sat,
            "expression": expr,
            "reason": f"resource.name ('{res_name}') {op} '{target}' -> {sat}",
        }

    # Resource type comparison: resource.type == "..."
    m_type = re.match(
        r"^resource\.type\s*(?P<op>==|!=)\s*[\"'](?P<target>[^\"']+)[\"']$",
        expr,
    )
    if m_type:
        op = m_type.group("op")
        target = m_type.group("target")
        res_type = ctx.get("resource_type")
        if not res_type:
            return {
                "status": "UNKNOWN",
                "is_satisfied": False,
                "expression": expr,
                "reason": "Context missing 'resource_type' for resource.type equality check.",
            }
        is_equal = str(res_type) == target
        sat = is_equal if op == "==" else not is_equal
        return {
            "status": "SATISFIED" if sat else "NOT_SATISFIED",
            "is_satisfied": sat,
            "expression": expr,
            "reason": f"resource.type ('{res_type}') {op} '{target}' -> {sat}",
        }

    # Compound boolean expressions: expr1 && expr2
    if " && " in expr and " || " not in expr:
        parts = [p.strip() for p in expr.split(" && ") if p.strip()]
        evals = [evaluate_cel_condition(p, context=ctx) for p in parts]
        if any(e["status"] == "NOT_SATISFIED" for e in evals):
            return {
                "status": "NOT_SATISFIED",
                "is_satisfied": False,
                "expression": expr,
                "sub_evaluations": evals,
                "reason": "One or more conjunction clauses evaluated to NOT_SATISFIED.",
            }
        if any(e["status"] == "UNSUPPORTED" for e in evals):
            return {
                "status": "UNSUPPORTED",
                "is_satisfied": False,
                "expression": expr,
                "sub_evaluations": evals,
                "reason": "One or more conjunction clauses use unsupported CEL syntax.",
            }
        if any(e["status"] == "UNKNOWN" for e in evals):
            return {
                "status": "UNKNOWN",
                "is_satisfied": False,
                "expression": expr,
                "sub_evaluations": evals,
                "reason": "One or more conjunction clauses lack required context.",
            }
        return {
            "status": "SATISFIED",
            "is_satisfied": True,
            "expression": expr,
            "sub_evaluations": evals,
            "reason": "All conjunction clauses satisfied.",
        }

    # Compound boolean expressions: expr1 || expr2
    if " || " in expr and " && " not in expr:
        parts = [p.strip() for p in expr.split(" || ") if p.strip()]
        evals = [evaluate_cel_condition(p, context=ctx) for p in parts]
        if any(e["status"] == "SATISFIED" for e in evals):
            return {
                "status": "SATISFIED",
                "is_satisfied": True,
                "expression": expr,
                "sub_evaluations": evals,
                "reason": "At least one disjunction clause satisfied.",
            }
        if all(e["status"] == "NOT_SATISFIED" for e in evals):
            return {
                "status": "NOT_SATISFIED",
                "is_satisfied": False,
                "expression": expr,
                "sub_evaluations": evals,
                "reason": "All disjunction clauses evaluated to NOT_SATISFIED.",
            }
        if any(e["status"] == "UNSUPPORTED" for e in evals):
            return {
                "status": "UNSUPPORTED",
                "is_satisfied": False,
                "expression": expr,
                "sub_evaluations": evals,
                "reason": "One or more disjunction clauses use unsupported CEL syntax.",
            }
        return {
            "status": "UNKNOWN",
            "is_satisfied": False,
            "expression": expr,
            "sub_evaluations": evals,
            "reason": "Disjunction clauses could not be conclusively satisfied.",
        }

    # Unsupported CEL expression
    return {
        "status": "UNSUPPORTED",
        "is_satisfied": False,
        "expression": expr,
        "reason": f"CEL expression '{expr}' uses syntax or functions outside supported conservative subset.",
    }


def resolve_gcp_role(
    role_id: str,
    custom_definitions: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Resolve role identity, definition, and included permissions.
    Distinguishes role identity from effective permissions.
    Classifies unsupplied custom role definitions as UNKNOWN.
    """
    clean_role = str(role_id or "").strip()
    role_parse = parse_gcp_iam_role(clean_role)
    if not role_parse["is_valid"]:
        return {
            "is_valid": False,
            "role_id": clean_role,
            "role_name": None,
            "role_type": None,
            "is_resolved": False,
            "included_permissions": [],
            "rejection_reason": role_parse["rejection_reason"],
        }

    role_type = role_parse["role_type"]
    role_name = role_parse["role_name"]

    # 1. Catalog Predefined / Basic Roles
    if clean_role in GCP_ROLE_CATALOG:
        cat = GCP_ROLE_CATALOG[clean_role]
        return {
            "is_valid": True,
            "role_id": clean_role,
            "role_name": role_name,
            "role_type": cat.get("role_type", role_type),
            "title": cat.get("title", role_name),
            "is_resolved": True,
            "is_privileged": cat.get("is_privileged", False),
            "capability": cat.get("capability"),
            "included_permissions": list(cat.get("included_permissions", [])),
            "definition_source": "GCP_ROLE_CATALOG",
            "rejection_reason": None,
        }

    # 2. Supplied Custom Role Definition
    custom_defs = dict(custom_definitions or {})
    if clean_role in custom_defs:
        c_def = custom_defs[clean_role]
        perms = list(c_def.get("includedPermissions") or c_def.get("included_permissions") or [])
        is_priv = any(p in HIGH_RISK_PERMISSIONS or p == "*" for p in perms)
        return {
            "is_valid": True,
            "role_id": clean_role,
            "role_name": role_name,
            "role_type": role_type,
            "title": c_def.get("title", role_name),
            "is_resolved": True,
            "is_privileged": is_priv,
            "capability": c_def.get("capability"),
            "included_permissions": perms,
            "definition_source": "CUSTOM_SUPPLIED_DEFINITION",
            "rejection_reason": None,
        }

    # 3. Unresolved Role Definition (Preserve role binding but flag effective permissions as UNKNOWN)
    return {
        "is_valid": True,
        "role_id": clean_role,
        "role_name": role_name,
        "role_type": role_type,
        "title": role_name,
        "is_resolved": False,
        "is_privileged": False,
        "capability": None,
        "included_permissions": [],
        "definition_source": "UNRESOLVED",
        "effective_permissions_status": "UNKNOWN",
        "rejection_reason": None,
    }


def parse_gcp_iam_policy(
    policy_doc: Union[str, Dict[str, Any]],
    target_resource_id: str,
    *,
    custom_role_definitions: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Parse a GCP IAM policy document attached to a target resource.
    Extracts version, bindings, members, conditions, and etag.
    Normalizes principals and resolves role definitions without discarding unparsed elements.
    """
    if isinstance(policy_doc, str):
        try:
            doc_dict = json.loads(policy_doc)
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            return {
                "is_valid": False,
                "target_resource_id": target_resource_id,
                "rejection_reason": f"[INVALID_GCP_IAM_POLICY] Malformed JSON policy: {exc}",
                "policy_hash": compute_gcp_policy_hash(policy_doc),
                "bindings": [],
                "unresolved_bindings": [{"raw": str(policy_doc), "reason": f"JSON parse error: {exc}"}],
            }
    elif isinstance(policy_doc, dict):
        doc_dict = policy_doc
    else:
        return {
            "is_valid": False,
            "target_resource_id": target_resource_id,
            "rejection_reason": f"[INVALID_GCP_IAM_POLICY] Expected dict or JSON string, got {type(policy_doc).__name__}.",
            "policy_hash": compute_gcp_policy_hash(str(policy_doc)),
            "bindings": [],
            "unresolved_bindings": [{"raw": str(policy_doc), "reason": "Not a dict or str"}],
        }

    pol_hash = compute_gcp_policy_hash(doc_dict)
    version = doc_dict.get("version", 1)
    etag = doc_dict.get("etag")

    raw_bindings = doc_dict.get("bindings")
    if raw_bindings is None:
        return {
            "is_valid": False,
            "target_resource_id": target_resource_id,
            "rejection_reason": "[INVALID_GCP_IAM_POLICY] Policy missing 'bindings' element.",
            "policy_hash": pol_hash,
            "version": version,
            "etag": etag,
            "bindings": [],
            "unresolved_bindings": [],
        }

    if not isinstance(raw_bindings, list):
        return {
            "is_valid": False,
            "target_resource_id": target_resource_id,
            "rejection_reason": f"[INVALID_GCP_IAM_POLICY] 'bindings' must be a list; got {type(raw_bindings).__name__}.",
            "policy_hash": pol_hash,
            "version": version,
            "etag": etag,
            "bindings": [],
            "unresolved_bindings": [],
        }

    parsed_bindings: List[Dict[str, Any]] = []
    unresolved_bindings: List[Dict[str, Any]] = []

    for idx, b_item in enumerate(raw_bindings):
        if not isinstance(b_item, dict):
            unresolved_bindings.append({
                "binding_index": idx,
                "raw": b_item,
                "reason": f"Binding item is not a dictionary; got {type(b_item).__name__}.",
            })
            continue

        role_str = b_item.get("role")
        if not role_str or not isinstance(role_str, str):
            unresolved_bindings.append({
                "binding_index": idx,
                "raw": b_item,
                "reason": "Binding missing required 'role' string.",
            })
            continue

        resolved_role = resolve_gcp_role(role_str, custom_definitions=custom_role_definitions)

        raw_members = b_item.get("members", [])
        if not isinstance(raw_members, list):
            unresolved_bindings.append({
                "binding_index": idx,
                "raw": b_item,
                "reason": f"Binding 'members' must be a list; got {type(raw_members).__name__}.",
            })
            continue

        cond_obj = b_item.get("condition")
        parsed_cond: Optional[Dict[str, Any]] = None
        if cond_obj is not None:
            if isinstance(cond_obj, dict):
                parsed_cond = {
                    "title": cond_obj.get("title", ""),
                    "description": cond_obj.get("description", ""),
                    "expression": cond_obj.get("expression", ""),
                }
            else:
                unresolved_bindings.append({
                    "binding_index": idx,
                    "raw": cond_obj,
                    "reason": "Condition element is not a dictionary.",
                })

        normalized_members: List[Dict[str, Any]] = []
        for m_str in raw_members:
            m_res = normalize_gcp_policy_member(str(m_str))
            normalized_members.append(m_res)

        parsed_bindings.append({
            "binding_index": idx,
            "role": role_str,
            "role_resolution": resolved_role,
            "raw_members": raw_members,
            "members": normalized_members,
            "condition": parsed_cond,
            "has_condition": parsed_cond is not None,
            "target_resource_id": target_resource_id,
        })

    return {
        "is_valid": True,
        "target_resource_id": target_resource_id,
        "policy_hash": pol_hash,
        "version": version,
        "etag": etag,
        "bindings": parsed_bindings,
        "unresolved_bindings": unresolved_bindings,
        "total_bindings": len(parsed_bindings),
        "total_unresolved": len(unresolved_bindings),
        "rejection_reason": None,
    }


def evaluate_effective_permissions(
    target_resource_id: str,
    policies: Sequence[Dict[str, Any]],
    hierarchy_evidence: Optional[Dict[str, str]] = None,
    context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Evaluate direct and inherited IAM permissions for a target resource.
    Inherits permissions down Organization -> Folder -> Project only when
    the hierarchy is backed by explicit evidence in hierarchy_evidence.
    Never invents hierarchy relationships. Explains the origin of each permission.
    """
    hierarchy = dict(hierarchy_evidence or {})
    ctx = dict(context or {})
    ctx["resource_name"] = ctx.get("resource_name") or target_resource_id

    # Determine ancestors for target resource from explicit evidence
    ancestor_path: List[str] = [target_resource_id]
    curr = target_resource_id
    visited: Set[str] = {curr}
    while curr in hierarchy:
        parent = hierarchy[curr]
        if parent in visited:
            break
        visited.add(parent)
        ancestor_path.append(parent)
        curr = parent

    effective_by_principal: Dict[str, List[Dict[str, Any]]] = {}
    direct_grants_count = 0
    inherited_grants_count = 0

    for pol in policies:
        pol_res = pol.get("target_resource_id")
        if not pol_res or pol_res not in ancestor_path:
            continue

        is_direct = (pol_res == target_resource_id)
        inheritance_chain = ancestor_path[ancestor_path.index(target_resource_id) : ancestor_path.index(pol_res) + 1] if not is_direct else [target_resource_id]

        for b in pol.get("bindings", []):
            role_info = b.get("role_resolution", {})
            perms = role_info.get("included_permissions", [])
            role_id = b.get("role")

            cond_eval = None
            if b.get("has_condition") and b.get("condition"):
                cond_eval = evaluate_cel_condition(b["condition"]["expression"], context=ctx)
                if cond_eval["status"] == "NOT_SATISFIED":
                    continue

            for m in b.get("members", []):
                if not m.get("is_valid"):
                    continue
                p_ident = m["normalized_identity"]
                if p_ident not in effective_by_principal:
                    effective_by_principal[p_ident] = []

                if is_direct:
                    direct_grants_count += 1
                else:
                    inherited_grants_count += 1

                effective_by_principal[p_ident].append({
                    "principal": p_ident,
                    "member_type": m.get("member_type"),
                    "role": role_id,
                    "role_title": role_info.get("title", role_id),
                    "is_privileged": role_info.get("is_privileged", False),
                    "is_resolved": role_info.get("is_resolved", False),
                    "permissions": list(perms),
                    "binding_scope": pol_res,
                    "target_resource": target_resource_id,
                    "is_inherited": not is_direct,
                    "inherited_from": pol_res if not is_direct else None,
                    "hierarchy_path": list(reversed(inheritance_chain)) if not is_direct else [target_resource_id],
                    "condition": b.get("condition"),
                    "condition_evaluation": cond_eval,
                })

    return {
        "target_resource_id": target_resource_id,
        "ancestor_hierarchy_path": list(reversed(ancestor_path)),
        "has_hierarchy_parent": len(ancestor_path) > 1,
        "direct_grants_count": direct_grants_count,
        "inherited_grants_count": inherited_grants_count,
        "effective_by_principal": effective_by_principal,
        "total_principals": len(effective_by_principal),
    }


def analyze_gcp_iam_threat_scenarios(
    parsed_policies: Sequence[Dict[str, Any]],
    hierarchy_evidence: Optional[Dict[str, str]] = None,
    context: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """
    Evaluate deterministic GCP IAM threat scenarios across parsed policies.
    Identifies:
      1. External principal with privileged project access.
      2. Service account impersonation (Token Creator).
      3. Privileged service account token creation.
      4. Service account key creation capability.
      5. Service account key administration.
      6. Cross-project privilege escalation.
      7. Organization-level IAM privilege assignment.
      8. Inherited excessive permissions.
      9. Conditional IAM policy exposure.
      10. Dangerous combinations of IAM permissions.
    """
    findings: List[Dict[str, Any]] = []
    hierarchy = dict(hierarchy_evidence or {})
    ctx = dict(context or {})

    for pol in parsed_policies:
        target_res = pol.get("target_resource_id", "")
        for b in pol.get("bindings", []):
            role_str = b.get("role", "")
            role_res = b.get("role_resolution", {})
            perms = role_res.get("included_permissions", [])
            is_priv = role_res.get("is_privileged", False)

            cond = b.get("condition")
            cond_eval = evaluate_cel_condition(cond["expression"], context=ctx) if cond else None

            # 7. Organization-Level IAM Privilege Assignment
            if target_res.startswith("organizations/") and is_priv:
                for m in b.get("members", []):
                    if not m.get("is_valid"):
                        continue
                    findings.append({
                        "risk_code": "ORGANIZATION_LEVEL_PRIVILEGE_ASSIGNMENT",
                        "severity": "CRITICAL",
                        "principal": m["normalized_identity"],
                        "target_resource": target_res,
                        "role": role_str,
                        "message": (
                            f"Principal '{m['normalized_identity']}' is assigned privileged role '{role_str}' "
                            f"at organization scope '{target_res}', granting broad authority over all child projects."
                        ),
                        "remediation": "Review organization-level IAM role bindings; apply least-privilege scoping at folder or project level.",
                    })

            for m in b.get("members", []):
                if not m.get("is_valid"):
                    continue
                p_ident = m["normalized_identity"]
                p_scope = m.get("account_scope_id", "GLOBAL")
                p_type = m.get("member_type")

                # 1. External Principal Privileged Access
                is_external_email = bool(
                    p_type == "USER"
                    and ("@gmail.com" in p_ident or "@yahoo.com" in p_ident or "@outlook.com" in p_ident)
                )
                if (is_external_email or m.get("is_public")) and is_priv:
                    findings.append({
                        "risk_code": "EXTERNAL_PRINCIPAL_PRIVILEGED_ACCESS",
                        "severity": "HIGH",
                        "principal": p_ident,
                        "target_resource": target_res,
                        "role": role_str,
                        "message": (
                            f"External or public principal '{p_ident}' possesses privileged role '{role_str}' "
                            f"on resource '{target_res}'."
                        ),
                        "remediation": "Remove external identities from privileged IAM bindings; mandate corporate identity provider federation.",
                    })

                # 2. Service Account Impersonation (Token Creator)
                has_token_creator = bool(
                    role_str == "roles/iam.serviceAccountTokenCreator"
                    or "iam.serviceAccounts.getAccessToken" in perms
                )
                if has_token_creator:
                    is_direct_sa = "/serviceAccounts/" in target_res or "@" in target_res
                    findings.append({
                        "risk_code": "SERVICE_ACCOUNT_IMPERSONATION",
                        "severity": "HIGH" if is_direct_sa else "CRITICAL",
                        "principal": p_ident,
                        "target_resource": target_res,
                        "role": role_str,
                        "message": (
                            f"Principal '{p_ident}' has Token Creator capability ('{role_str}') on '{target_res}', "
                            f"allowing direct generation of short-lived OAuth access tokens."
                        ),
                        "remediation": "Restrict roles/iam.serviceAccountTokenCreator; require explicit approval and temporal limits.",
                    })

                # 3. Privileged Service Account Token Creation
                if has_token_creator and (is_priv or "roles/owner" in role_str or "roles/editor" in role_str):
                    findings.append({
                        "risk_code": "PRIVILEGED_TOKEN_CREATION",
                        "severity": "CRITICAL",
                        "principal": p_ident,
                        "target_resource": target_res,
                        "role": role_str,
                        "message": (
                            f"Principal '{p_ident}' can generate access tokens for a highly privileged identity or container '{target_res}'."
                        ),
                        "remediation": "Eliminate direct token creation permissions on privileged administrative service accounts.",
                    })

                # 4. Service Account Key Creation Capability
                has_key_create = "iam.serviceAccountKeys.create" in perms or role_str == "roles/iam.serviceAccountKeyAdmin"
                if has_key_create:
                    findings.append({
                        "risk_code": "SERVICE_ACCOUNT_KEY_CREATION",
                        "severity": "HIGH",
                        "principal": p_ident,
                        "target_resource": target_res,
                        "role": role_str,
                        "message": (
                            f"Principal '{p_ident}' can create new private service account keys on '{target_res}', "
                            f"enabling persistent credential extraction outside the cloud environment."
                        ),
                        "remediation": "Enforce organization policy 'iam.disableServiceAccountKeyCreation' and revoke key creation permissions.",
                    })

                # 5. Service Account Key Administration
                has_key_admin = bool(
                    role_str == "roles/iam.serviceAccountKeyAdmin"
                    or all(k in perms for k in ("iam.serviceAccountKeys.create", "iam.serviceAccountKeys.delete", "iam.serviceAccountKeys.list"))
                )
                if has_key_admin:
                    findings.append({
                        "risk_code": "SERVICE_ACCOUNT_KEY_ADMINISTRATION",
                        "severity": "HIGH",
                        "principal": p_ident,
                        "target_resource": target_res,
                        "role": role_str,
                        "message": (
                            f"Principal '{p_ident}' has full service account key administration on '{target_res}'."
                        ),
                        "remediation": "Restrict key admin role; audit all existing active keys and enforce automated key rotation.",
                    })

                # 6. Cross-Project Privilege Escalation
                if p_scope != "GLOBAL" and p_scope != "UNSCOPED":
                    target_proj = None
                    if target_res.startswith("projects/"):
                        target_proj = target_res[len("projects/"):].split("/")[0]
                    if target_proj and p_scope != target_proj and is_priv:
                        findings.append({
                            "risk_code": "CROSS_PROJECT_PRIVILEGE_ESCALATION",
                            "severity": "HIGH",
                            "principal": p_ident,
                            "source_scope": p_scope,
                            "target_resource": target_res,
                            "role": role_str,
                            "message": (
                                f"Cross-project privilege: Principal from project '{p_scope}' possesses privileged "
                                f"role '{role_str}' in target project '{target_proj}'."
                            ),
                            "remediation": "Audit cross-project IAM grants; ensure separation of duties between environments.",
                        })

                # 9. Conditional IAM Policy Exposure
                if cond:
                    if cond_eval and cond_eval["status"] == "UNSUPPORTED":
                        findings.append({
                            "risk_code": "CONDITIONAL_IAM_EXPOSURE",
                            "severity": "MEDIUM",
                            "principal": p_ident,
                            "target_resource": target_res,
                            "role": role_str,
                            "message": (
                                f"Policy granting '{role_str}' to '{p_ident}' contains unsupported CEL condition "
                                f"'{cond['expression']}'. Condition cannot be verified deterministically."
                            ),
                            "remediation": "Refactor complex CEL expressions to standard validated condition patterns.",
                        })

                # 10. Dangerous combinations of permissions
                has_policy_set = "resourcemanager.projects.setIamPolicy" in perms or role_str == "roles/resourcemanager.projectIamAdmin"
                if has_policy_set:
                    findings.append({
                        "risk_code": "DANGEROUS_PERMISSION_COMBINATIONS",
                        "severity": "CRITICAL",
                        "principal": p_ident,
                        "target_resource": target_res,
                        "role": role_str,
                        "message": (
                            f"Principal '{p_ident}' possesses 'setIamPolicy' authority on '{target_res}', "
                            f"allowing direct arbitrary grant of any IAM role to themselves or other identities."
                        ),
                        "remediation": "Restrict projectIamAdmin and setIamPolicy permissions to Break-Glass or automated CI/CD pipelines.",
                    })

    # 8. Inherited Excessive Permissions (Check via hierarchy evaluation)
    for child_res, parent_scope in hierarchy.items():
        eff = evaluate_effective_permissions(child_res, parsed_policies, hierarchy_evidence=hierarchy, context=ctx)
        for p_id, p_grants in eff.get("effective_by_principal", []):
            inherited_priv = [g for g in p_grants if g["is_inherited"] and g["is_privileged"]]
            if inherited_priv:
                roles_list = sorted(list({g["role"] for g in inherited_priv}))
                findings.append({
                    "risk_code": "INHERITED_EXCESSIVE_PERMISSIONS",
                    "severity": "HIGH",
                    "principal": p_id,
                    "target_resource": child_res,
                    "inherited_from": parent_scope,
                    "message": (
                        f"Principal '{p_id}' inherits privileged access ({', '.join(roles_list)}) down "
                        f"from '{parent_scope}' onto child resource '{child_res}'."
                    ),
                    "remediation": "Evaluate resource hierarchy boundaries; verify if broad parent-level roles should be scoped narrower.",
                })

    return findings


def sync_gcp_iam_policy(
    graph_db: Any,
    resource_id: str,
    policy_doc: Union[str, Dict[str, Any]],
    *,
    source_id: str = "gcp-audit",
    observed_at: Optional[str] = None,
    published_at: Optional[str] = None,
    collected_at: Optional[str] = None,
    evidence_snippet: Optional[str] = None,
    hierarchy_parent_id: Optional[str] = None,
    reference_time: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    """
    Parse a GCP IAM policy document and synchronize its structural relationships into CTIGraphDB:
      - GRANTS_PERMISSION_ON: Role -> Target Resource
      - CAN_ASSUME: Principal -> Target Service Account (for Token Creator, actAs, Key Admin)
      - BELONGS_TO_SCOPE: Target Resource -> Parent Hierarchy Scope (if hierarchy_parent_id provided)
    Zero schema migrations. Strictly preserves temporal provenance.
    Never creates runtime ASSUMED_IDENTITY relationships from static configuration.
    """
    parsed = parse_gcp_iam_policy(policy_doc, resource_id)
    if not parsed["is_valid"]:
        raise ValueError(f"Failed to parse GCP IAM policy for '{resource_id}': {parsed.get('rejection_reason')}")

    # 1. Upsert target resource entity
    norm_target = normalize_cloud_identifier("gcp", resource_id)
    target_etype = "cloud-principal" if norm_target["entity_subtype"] in ("service-account", "user", "human-user", "group", "workload-identity") else "cloud-resource"
    target_entity_id, _ = graph_db.upsert_entity(
        entity_type=target_etype,
        canonical_name=resource_id,
        source_id=source_id,
        provider="gcp",
        account_scope_id=norm_target["account_scope_id"],
        tenant_id=norm_target["tenant_id"],
        entity_subtype=norm_target["entity_subtype"] or "generic-resource",
        native_id=norm_target["native_id"],
    )

    synced_relationships: List[str] = []

    # 2. Hierarchy link: Target Resource -> BELONGS_TO_SCOPE -> Parent (if provided)
    if hierarchy_parent_id:
        norm_parent = normalize_cloud_identifier("gcp", hierarchy_parent_id)
        parent_entity_id, _ = graph_db.upsert_entity(
            entity_type="cloud-resource",
            canonical_name=hierarchy_parent_id,
            source_id=source_id,
            provider="gcp",
            account_scope_id=norm_parent["account_scope_id"],
            tenant_id=norm_parent["tenant_id"],
            entity_subtype=norm_parent["entity_subtype"] or "generic-resource",
            native_id=norm_parent["native_id"],
        )
        rel_scope_id, _ = graph_db.upsert_relationship(
            source_id=target_entity_id,
            relationship_type="BELONGS_TO_SCOPE",
            target_id=parent_entity_id,
            evidence_source_id=source_id,
            evidence_snippet=evidence_snippet or f"GCP resource hierarchy: {resource_id} is scoped under {hierarchy_parent_id}.",
            observed_at=observed_at,
            published_at=published_at,
            collected_at=collected_at,
            cross_account=True,
        )
        synced_relationships.append(rel_scope_id)

    # 3. Process each binding
    is_target_sa = bool("/serviceAccounts/" in resource_id or "@" in resource_id)

    for b in parsed["bindings"]:
        role_str = b["role"]
        role_res = b["role_resolution"]
        norm_role = normalize_cloud_identifier("gcp", role_str, entity_type="cloud-policy", entity_subtype="iam-policy")

        # Upsert role entity
        role_entity_id, _ = graph_db.upsert_entity(
            entity_type="cloud-policy",
            canonical_name=role_str,
            source_id=source_id,
            provider="gcp",
            account_scope_id=norm_role["account_scope_id"],
            tenant_id=norm_role["tenant_id"],
            entity_subtype="iam-policy",
            native_id=norm_role["native_id"],
        )

        # Role -> GRANTS_PERMISSION_ON -> Target Resource
        rel_grant_id, _ = graph_db.upsert_relationship(
            source_id=role_entity_id,
            relationship_type="GRANTS_PERMISSION_ON",
            target_id=target_entity_id,
            evidence_source_id=source_id,
            evidence_snippet=evidence_snippet or f"GCP IAM policy binding grants '{role_str}' on '{resource_id}'.",
            observed_at=observed_at,
            published_at=published_at,
            collected_at=collected_at,
            cross_account=True,
        )
        synced_relationships.append(rel_grant_id)

        # Check for impersonation permissions on service account
        has_token_creator = bool(
            role_str == "roles/iam.serviceAccountTokenCreator"
            or "iam.serviceAccounts.getAccessToken" in role_res.get("included_permissions", [])
        )
        has_act_as = bool(
            role_str == "roles/iam.serviceAccountUser"
            or "iam.serviceAccounts.actAs" in role_res.get("included_permissions", [])
        )
        has_key_create = bool(
            role_str == "roles/iam.serviceAccountKeyAdmin"
            or "iam.serviceAccountKeys.create" in role_res.get("included_permissions", [])
        )

        for m in b["members"]:
            if not m["is_valid"]:
                continue

            # Upsert principal entity
            p_ident = m["normalized_identity"]
            p_entity_id, _ = graph_db.upsert_entity(
                entity_type=m["entity_type"],
                canonical_name=m["canonical_name"],
                source_id=source_id,
                provider="gcp",
                account_scope_id=m["account_scope_id"],
                tenant_id=m.get("tenant_id", "UNSCOPED"),
                entity_subtype=m["entity_subtype"],
                native_id=p_ident,
            )

            # Role -> ATTACHED_TO -> Principal
            rel_attach_id, _ = graph_db.upsert_relationship(
                source_id=role_entity_id,
                relationship_type="ATTACHED_TO",
                target_id=p_entity_id,
                evidence_source_id=source_id,
                evidence_snippet=evidence_snippet or f"GCP IAM role '{role_str}' attached to member '{p_ident}'.",
                observed_at=observed_at,
                published_at=published_at,
                collected_at=collected_at,
                cross_account=True,
            )
            synced_relationships.append(rel_attach_id)

            # If target is a service account and member has impersonation/actAs/key-creation
            if is_target_sa and (has_token_creator or has_act_as or has_key_create):
                imp_type = "token-creator" if has_token_creator else ("act-as" if has_act_as else "key-creation")
                imp_attrs = {
                    "impersonation_type": imp_type,
                    "role": role_str,
                    "binding_scope": resource_id,
                    "is_cross_account": bool(m["account_scope_id"] != norm_target["account_scope_id"]),
                    "has_condition": b.get("has_condition", False),
                }
                if b.get("condition"):
                    imp_attrs["condition"] = b["condition"]

                rel_assume_id, _ = graph_db.upsert_relationship(
                    source_id=p_entity_id,
                    relationship_type="CAN_ASSUME",
                    target_id=target_entity_id,
                    evidence_source_id=source_id,
                    evidence_snippet=evidence_snippet or (
                        f"GCP IAM binding: '{p_ident}' can impersonate '{resource_id}' via '{role_str}' ({imp_type})."
                    ),
                    observed_at=observed_at,
                    published_at=published_at,
                    collected_at=collected_at,
                    cross_account=True,
                    relationship_attributes=imp_attrs,
                )
                synced_relationships.append(rel_assume_id)

    # 4. Run threat scenario analysis
    scenarios = analyze_gcp_iam_threat_scenarios(
        [parsed],
        hierarchy_evidence={resource_id: hierarchy_parent_id} if hierarchy_parent_id else {},
        context={"reference_time": reference_time},
    )

    return {
        "is_valid": True,
        "target_resource_id": resource_id,
        "policy_hash": parsed["policy_hash"],
        "synced_relationships": synced_relationships,
        "total_synced_relationships": len(synced_relationships),
        "threat_findings": scenarios,
    }


def get_gcp_iam_analysis(
    graph_db: Any,
    entity_id: str,
    reference_time: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    """
    Retrieve explainable GCP IAM intelligence for an entity for analyst reporting and investigator integration.
    """
    conn = graph_db.conn
    try:
        entity_row = conn.execute(
            "SELECT * FROM entities WHERE id = ? OR native_id = ? OR canonical_name = ?",
            (entity_id, entity_id, entity_id),
        ).fetchone()
    except (sqlite3.Error, ValueError, TypeError):
        entity_row = None
    if not entity_row:
        e_dict = graph_db.find_entity(entity_id)
        if not e_dict:
            return {"has_gcp_iam": False, "reason": "Entity not found"}
    else:
        e_dict = dict(entity_row)
    eid = e_dict["id"]
    cname = e_dict.get("canonical_name", "")
    prov = e_dict.get("provider", "")
    sub = e_dict.get("entity_subtype", "")

    ent_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(entities)").fetchall()}
    sub_col = "entity_subtype" if "entity_subtype" in ent_cols else "sub_type"

    # Inbound impersonations (who can assume this entity)
    inbound_assumes = conn.execute(
        f"""
        SELECT r.*, s.canonical_name AS source_name, s.{sub_col} AS source_subtype
        FROM relationships r
        JOIN entities s ON r.source_id = s.id
        WHERE r.target_id = ? AND r.relationship_type = 'CAN_ASSUME'
        """,
        (eid,),
    ).fetchall()

    # Outbound impersonations (who this entity can assume)
    outbound_assumes = conn.execute(
        f"""
        SELECT r.*, t.canonical_name AS target_name, t.{sub_col} AS target_subtype
        FROM relationships r
        JOIN entities t ON r.target_id = t.id
        WHERE r.source_id = ? AND r.relationship_type = 'CAN_ASSUME'
        """,
        (eid,),
    ).fetchall()

    # Direct role grants on or to this entity
    role_grants = conn.execute(
        """
        SELECT r.*, s.canonical_name AS policy_name, t.canonical_name AS target_name
        FROM relationships r
        JOIN entities s ON r.source_id = s.id
        JOIN entities t ON r.target_id = t.id
        WHERE (r.target_id = ? OR r.source_id = ?) AND r.relationship_type IN ('GRANTS_PERMISSION_ON', 'ATTACHED_TO')
        """,
        (eid, eid),
    ).fetchall()

    has_iam = bool(inbound_assumes or outbound_assumes or role_grants or prov == "gcp")

    return {
        "has_gcp_iam": has_iam,
        "entity_id": entity_id,
        "canonical_name": cname,
        "provider": prov,
        "entity_subtype": sub,
        "inbound_impersonations": [dict(r) for r in inbound_assumes],
        "outbound_impersonations": [dict(r) for r in outbound_assumes],
        "role_grants": [dict(r) for r in role_grants],
        "total_inbound_impersonations": len(inbound_assumes),
        "total_outbound_impersonations": len(outbound_assumes),
    }
