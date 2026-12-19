"""
Google Cloud Platform (GCP) Ontology & Identity Normalization Foundations
========================================================================
Phase 4B.3.5B: Foundational GCP identity ontology, hierarchy representation,
service account classification, IAM role parsing, and deterministic resource
normalization.

Zero database modifications. Strictly deterministic, side-effect free parsing.
"""

from __future__ import annotations

import re
from typing import Any, Dict, FrozenSet, Optional, Tuple

# Supported GCP Entity Subtypes
GCP_PRINCIPAL_SUBTYPES: FrozenSet[str] = frozenset({
    "human-user",
    "user",
    "service-account",
    "workload-identity",
    "external-account",
    "federated-user",
    "group",
    "anonymous-principal",
    "wildcard-principal",
})

GCP_RESOURCE_SUBTYPES: FrozenSet[str] = frozenset({
    "organization",
    "folder",
    "project",
    "tenant",
    "service-account-key",
    "kms-key",
    "gcs-bucket",
    "storage-bucket",
    "compute-instance",
    "container-cluster",
    "generic-resource",
})

GCP_POLICY_SUBTYPES: FrozenSet[str] = frozenset({
    "iam-policy",
    "rbac-role-definition",
    "rbac-role-binding",
    "trust-policy",
    "resource-based-policy",
})

# Hierarchy & Scope Patterns
GCP_ORGANIZATION_RE = re.compile(r"^organizations/(?P<org_id>\d{1,32})$")
GCP_FOLDER_RE = re.compile(r"^folders/(?P<folder_id>\d{1,32})$")
GCP_PROJECT_RESOURCE_RE = re.compile(r"^projects/(?P<project>[a-z0-9-]{1,63})$")
# Project ID: 6-30 characters, lowercase letters, digits, hyphens, starts with letter, ends with letter or digit
GCP_PROJECT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
GCP_PROJECT_NUMBER_RE = re.compile(r"^\d{1,32}$")

# Service Account Patterns
# User-Managed Service Account: <name>@<project>.iam.gserviceaccount.com
GCP_SA_USER_MANAGED_RE = re.compile(
    r"^(?P<name>[a-z][a-z0-9-]{0,28}[a-z0-9]?)@(?P<project>[a-z0-9-]{1,63})\.iam\.gserviceaccount\.com$"
)
# Default Compute Engine: <project_number>-compute@developer.gserviceaccount.com
GCP_SA_COMPUTE_DEFAULT_RE = re.compile(
    r"^(?P<project_number>\d{1,32})-compute@developer\.gserviceaccount\.com$"
)
# Google-Managed Service Agent: service-<project_number>@<service>.iam.gserviceaccount.com
GCP_SA_SERVICE_AGENT_RE = re.compile(
    r"^service-(?P<project_number>\d{1,32})@(?P<service>[a-z0-9-]+)\.iam\.gserviceaccount\.com$"
)
# Cloud Storage Agent: service-<project_number>@gs-project-accounts.iam.gserviceaccount.com
GCP_SA_GS_AGENT_RE = re.compile(
    r"^service-(?P<project_number>\d{1,32})@gs-project-accounts\.iam\.gserviceaccount\.com$"
)
# App Engine Default: <project>@appspot.gserviceaccount.com
GCP_SA_APPSPOT_RE = re.compile(
    r"^(?P<project>[a-z0-9-]{1,63})@appspot\.gserviceaccount\.com$"
)
# Cloud Build: <project_number>@cloudbuild.gserviceaccount.com
GCP_SA_CLOUDBUILD_RE = re.compile(
    r"^(?P<project_number>\d{1,32})@cloudbuild\.gserviceaccount\.com$"
)

# Relative Service Account Resource Name: projects/<project>/serviceAccounts/<email>
GCP_SA_RESOURCE_RE = re.compile(
    r"^projects/(?P<project>[a-z0-9-]{1,63})/serviceAccounts/(?P<email>[^/]+)$"
)

# Service Account Key: projects/<project>/serviceAccounts/<sa>/keys/<key_id>
GCP_SA_KEY_RE = re.compile(
    r"^projects/(?P<project>[a-z0-9-]{1,63})/serviceAccounts/(?P<sa>[^/]+)/keys/(?P<key_id>[a-zA-Z0-9_-]+)$"
)

# Private key markers that MUST be rejected to prevent credential leakage
PRIVATE_KEY_MARKERS: Tuple[str, ...] = (
    "PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "BEGIN EC PRIVATE KEY",
    "-----BEGIN",
    "private_key_id",
    "\"private_key\":",
)

# IAM Roles
GCP_ROLE_PREDEFINED_RE = re.compile(r"^roles/(?P<role_name>[a-zA-Z0-9_.]+)$")
GCP_ROLE_PROJECT_CUSTOM_RE = re.compile(
    r"^projects/(?P<project>[a-z0-9-]{1,63})/roles/(?P<role_name>[a-zA-Z0-9_.]+)$"
)
GCP_ROLE_ORG_CUSTOM_RE = re.compile(
    r"^organizations/(?P<org_id>\d{1,32})/roles/(?P<role_name>[a-zA-Z0-9_.]+)$"
)

# Canonical GCP Resource Name: //service.googleapis.com/...
GCP_CANONICAL_RESOURCE_RE = re.compile(
    r"^//(?P<authority>[a-zA-Z0-9_.-]+)/(?P<resource_path>.+)$"
)


def validate_gcp_subtype(entity_type: str, subtype: str) -> bool:
    """Validate whether an entity subtype is permitted for GCP."""
    sub = (subtype or "").strip()
    if not sub:
        return True
    if entity_type == "cloud-principal":
        return sub in GCP_PRINCIPAL_SUBTYPES
    elif entity_type == "cloud-resource":
        return sub in GCP_RESOURCE_SUBTYPES
    elif entity_type == "cloud-policy":
        return sub in GCP_POLICY_SUBTYPES
    return True


def classify_gcp_service_account(email: str) -> Dict[str, Any]:
    """
    Validate and classify a GCP service account canonical email address.
    Distinguishes:
      - USER_MANAGED_SERVICE_ACCOUNT
      - DEFAULT_COMPUTE_SERVICE_ACCOUNT
      - GOOGLE_MANAGED_SERVICE_AGENT
    Never classifies an account as Google-managed merely because its name contains 'service'.
    """
    clean = str(email or "").strip().lower()
    if not clean or "@" not in clean:
        return {
            "is_valid": False,
            "classification": None,
            "service_account_type": None,
            "email": clean,
            "metadata": {},
            "rejection_reason": f"[INVALID_GCP_SERVICE_ACCOUNT] Missing or empty email address: '{email}'.",
        }

    # 1. Default Compute Engine: <project_number>-compute@developer.gserviceaccount.com
    m_comp = GCP_SA_COMPUTE_DEFAULT_RE.match(clean)
    if m_comp:
        p_num = m_comp.group("project_number")
        return {
            "is_valid": True,
            "classification": "DEFAULT_COMPUTE_SERVICE_ACCOUNT",
            "service_account_type": "compute-default",
            "email": clean,
            "metadata": {
                "classification": "DEFAULT_COMPUTE_SERVICE_ACCOUNT",
                "service_account_type": "compute-default",
                "project_number": p_num,
                "is_default": True,
                "is_service_agent": False,
                "email": clean,
            },
            "rejection_reason": None,
        }

    # 2. Google-Managed Service Agents:
    # a. service-<project_number>@<service>.iam.gserviceaccount.com
    m_agent = GCP_SA_SERVICE_AGENT_RE.match(clean)
    if m_agent:
        p_num = m_agent.group("project_number")
        svc = m_agent.group("service")
        return {
            "is_valid": True,
            "classification": "GOOGLE_MANAGED_SERVICE_AGENT",
            "service_account_type": "service-agent",
            "email": clean,
            "metadata": {
                "classification": "GOOGLE_MANAGED_SERVICE_AGENT",
                "service_account_type": "service-agent",
                "project_number": p_num,
                "service_name": svc,
                "is_default": False,
                "is_service_agent": True,
                "email": clean,
            },
            "rejection_reason": None,
        }

    # b. Cloud Storage service agent: service-<project_number>@gs-project-accounts.iam.gserviceaccount.com
    m_gs = GCP_SA_GS_AGENT_RE.match(clean)
    if m_gs:
        p_num = m_gs.group("project_number")
        return {
            "is_valid": True,
            "classification": "GOOGLE_MANAGED_SERVICE_AGENT",
            "service_account_type": "service-agent",
            "email": clean,
            "metadata": {
                "classification": "GOOGLE_MANAGED_SERVICE_AGENT",
                "service_account_type": "service-agent",
                "project_number": p_num,
                "service_name": "gs-project-accounts",
                "is_default": False,
                "is_service_agent": True,
                "email": clean,
            },
            "rejection_reason": None,
        }

    # c. App Engine default service account: <project>@appspot.gserviceaccount.com
    m_app = GCP_SA_APPSPOT_RE.match(clean)
    if m_app:
        proj = m_app.group("project")
        return {
            "is_valid": True,
            "classification": "GOOGLE_MANAGED_SERVICE_AGENT",
            "service_account_type": "appspot-default",
            "email": clean,
            "metadata": {
                "classification": "GOOGLE_MANAGED_SERVICE_AGENT",
                "service_account_type": "appspot-default",
                "project_id": proj,
                "service_name": "appspot",
                "is_default": True,
                "is_service_agent": True,
                "email": clean,
            },
            "rejection_reason": None,
        }

    # d. Cloud Build service account: <project_number>@cloudbuild.gserviceaccount.com
    m_build = GCP_SA_CLOUDBUILD_RE.match(clean)
    if m_build:
        p_num = m_build.group("project_number")
        return {
            "is_valid": True,
            "classification": "GOOGLE_MANAGED_SERVICE_AGENT",
            "service_account_type": "cloudbuild-default",
            "email": clean,
            "metadata": {
                "classification": "GOOGLE_MANAGED_SERVICE_AGENT",
                "service_account_type": "cloudbuild-default",
                "project_number": p_num,
                "service_name": "cloudbuild",
                "is_default": False,
                "is_service_agent": True,
                "email": clean,
            },
            "rejection_reason": None,
        }

    # 3. User-Managed Service Account: <name>@<project>.iam.gserviceaccount.com
    m_user = GCP_SA_USER_MANAGED_RE.match(clean)
    if m_user:
        name = m_user.group("name")
        proj = m_user.group("project")
        if proj.startswith("-") or proj.endswith("-"):
            return {
                "is_valid": False,
                "classification": None,
                "service_account_type": None,
                "email": clean,
                "metadata": {},
                "rejection_reason": (
                    f"[INVALID_GCP_SERVICE_ACCOUNT] Project ID '{proj}' in service account email "
                    f"cannot start or end with a hyphen."
                ),
            }
        return {
            "is_valid": True,
            "classification": "USER_MANAGED_SERVICE_ACCOUNT",
            "service_account_type": "user-managed",
            "email": clean,
            "metadata": {
                "classification": "USER_MANAGED_SERVICE_ACCOUNT",
                "service_account_type": "user-managed",
                "account_name": name,
                "project_id": proj,
                "is_default": False,
                "is_service_agent": False,
                "email": clean,
            },
            "rejection_reason": None,
        }

    # 4. Unrecognized or invalid format
    return {
        "is_valid": False,
        "classification": None,
        "service_account_type": None,
        "email": clean,
        "metadata": {},
        "rejection_reason": (
            f"[INVALID_GCP_SERVICE_ACCOUNT] '{email}' is not a valid GCP service account email. "
            f"Expected canonical GCP service account domain (*.iam.gserviceaccount.com, "
            f"developer.gserviceaccount.com, or appspot.gserviceaccount.com)."
        ),
    }


def validate_gcp_service_account_email(email: str) -> bool:
    """Return True if email is a valid GCP service account email."""
    res = classify_gcp_service_account(email)
    return bool(res["is_valid"])


def parse_gcp_service_account_key(key_path: str) -> Dict[str, Any]:
    """
    Validate and parse a canonical GCP service account key resource path:
    projects/<project>/serviceAccounts/<sa-email>/keys/<key_id>
    Rejects private key material.
    """
    clean = str(key_path or "").strip()

    # Reject private key material
    for marker in PRIVATE_KEY_MARKERS:
        if marker in clean:
            return {
                "is_valid": False,
                "project_id": None,
                "service_account": None,
                "key_id": None,
                "metadata": {},
                "rejection_reason": (
                    "[SECURITY_VIOLATION] Private key material detected in service account key identifier. "
                    "Private keys must never be collected or stored."
                ),
            }

    m = GCP_SA_KEY_RE.match(clean)
    if not m:
        return {
            "is_valid": False,
            "project_id": None,
            "service_account": None,
            "key_id": None,
            "metadata": {},
            "rejection_reason": (
                f"[INVALID_GCP_SERVICE_ACCOUNT_KEY] '{clean}' does not match expected format "
                f"'projects/<project>/serviceAccounts/<sa-email>/keys/<key_id>'."
            ),
        }

    project = m.group("project")
    sa = m.group("sa")
    key_id = m.group("key_id")

    sa_class = classify_gcp_service_account(sa)
    if not sa_class["is_valid"]:
        return {
            "is_valid": False,
            "project_id": project,
            "service_account": sa,
            "key_id": key_id,
            "metadata": {},
            "rejection_reason": f"[INVALID_GCP_SERVICE_ACCOUNT_KEY] Invalid service account in key path: {sa_class['rejection_reason']}",
        }

    return {
        "is_valid": True,
        "project_id": project,
        "service_account": sa,
        "key_id": key_id,
        "metadata": {
            "classification": "SERVICE_ACCOUNT_KEY",
            "resource_type": "service-account-key",
            "key_id": key_id,
            "service_account": sa,
            "project_id": project,
            "contains_private_key": False,
        },
        "rejection_reason": None,
    }


def parse_gcp_iam_role(role_id: str) -> Dict[str, Any]:
    """
    Parse and validate a GCP IAM role identifier.
    Supports:
      - Predefined: roles/<role_name>
      - Custom Project: projects/<project>/roles/<role_name>
      - Custom Organization: organizations/<org_id>/roles/<role_name>
    """
    clean = str(role_id or "").strip()
    if not clean:
        return {
            "is_valid": False,
            "role_type": None,
            "role_name": None,
            "account_scope_id": None,
            "tenant_id": None,
            "metadata": {},
            "rejection_reason": "[INVALID_GCP_IAM_ROLE] Missing or empty role identifier.",
        }

    # 1. Predefined role: roles/<role_name>
    m_pre = GCP_ROLE_PREDEFINED_RE.match(clean)
    if m_pre:
        r_name = m_pre.group("role_name")
        return {
            "is_valid": True,
            "role_type": "PREDEFINED",
            "role_name": r_name,
            "account_scope_id": "GLOBAL",
            "tenant_id": "GLOBAL",
            "metadata": {
                "role_type": "PREDEFINED",
                "role_name": r_name,
                "is_predefined": True,
                "is_custom": False,
            },
            "rejection_reason": None,
        }

    # 2. Project custom role: projects/<project>/roles/<role_name>
    m_proj = GCP_ROLE_PROJECT_CUSTOM_RE.match(clean)
    if m_proj:
        proj = m_proj.group("project")
        r_name = m_proj.group("role_name")
        return {
            "is_valid": True,
            "role_type": "CUSTOM_PROJECT",
            "role_name": r_name,
            "account_scope_id": proj,
            "tenant_id": "UNSCOPED",
            "metadata": {
                "role_type": "CUSTOM_PROJECT",
                "role_name": r_name,
                "project_id": proj,
                "is_predefined": False,
                "is_custom": True,
            },
            "rejection_reason": None,
        }

    # 3. Organization custom role: organizations/<org_id>/roles/<role_name>
    m_org = GCP_ROLE_ORG_CUSTOM_RE.match(clean)
    if m_org:
        org_id = m_org.group("org_id")
        r_name = m_org.group("role_name")
        return {
            "is_valid": True,
            "role_type": "CUSTOM_ORGANIZATION",
            "role_name": r_name,
            "account_scope_id": "GLOBAL",
            "tenant_id": f"organizations/{org_id}",
            "metadata": {
                "role_type": "CUSTOM_ORGANIZATION",
                "role_name": r_name,
                "organization_id": org_id,
                "is_predefined": False,
                "is_custom": True,
            },
            "rejection_reason": None,
        }

    return {
        "is_valid": False,
        "role_type": None,
        "role_name": None,
        "account_scope_id": None,
        "tenant_id": None,
        "metadata": {},
        "rejection_reason": (
            f"[INVALID_GCP_IAM_ROLE] '{clean}' is not a valid GCP IAM role identifier. "
            f"Predefined roles must match 'roles/<name>', project custom roles must match "
            f"'projects/<project>/roles/<name>', and organization custom roles must match "
            f"'organizations/<org_id>/roles/<name>'."
        ),
    }


def validate_gcp_canonical_resource(resource_name: str) -> Dict[str, Any]:
    """
    Validate a provider-specific canonical GCP resource name:
    //service.googleapis.com/resource/path
    """
    clean = str(resource_name or "").strip()
    m = GCP_CANONICAL_RESOURCE_RE.match(clean)
    if not m:
        return {
            "is_valid": False,
            "authority": None,
            "service_name": None,
            "resource_path": None,
            "project_id": None,
            "metadata": {},
            "rejection_reason": (
                f"[INVALID_GCP_CANONICAL_RESOURCE] '{clean}' does not match canonical resource format "
                f"'//service.googleapis.com/<resource_path>'."
            ),
        }

    authority = m.group("authority")
    resource_path = m.group("resource_path")

    # Validate authority ends with .googleapis.com
    auth_lower = authority.lower()
    if not auth_lower.endswith(".googleapis.com") or auth_lower == ".googleapis.com":
        return {
            "is_valid": False,
            "authority": authority,
            "service_name": None,
            "resource_path": resource_path,
            "project_id": None,
            "metadata": {},
            "rejection_reason": (
                f"[INVALID_GCP_CANONICAL_RESOURCE] Authority '{authority}' is not a valid Google Cloud API service. "
                f"Authority must end with '.googleapis.com'."
            ),
        }

    service_name = auth_lower[:-len(".googleapis.com")]
    if not service_name:
        return {
            "is_valid": False,
            "authority": authority,
            "service_name": None,
            "resource_path": resource_path,
            "project_id": None,
            "metadata": {},
            "rejection_reason": "[INVALID_GCP_CANONICAL_RESOURCE] Missing service prefix before '.googleapis.com'.",
        }

    if not resource_path or resource_path.startswith("/"):
        return {
            "is_valid": False,
            "authority": authority,
            "service_name": service_name,
            "resource_path": resource_path,
            "project_id": None,
            "metadata": {},
            "rejection_reason": "[INVALID_GCP_CANONICAL_RESOURCE] Empty or invalid resource path segment.",
        }

    metadata: Dict[str, Any] = {
        "authority": authority,
        "service": service_name,
        "resource_path": resource_path,
    }

    # Extract project if present
    extracted_proj: Optional[str] = None
    m_proj = re.search(r"/projects/(?P<project>[^/]+)", "/" + resource_path)
    if m_proj:
        proj_val = m_proj.group("project")
        if proj_val != "_":
            extracted_proj = proj_val
            if proj_val.isdigit():
                metadata["project_number"] = proj_val
            else:
                metadata["project_id"] = proj_val

    return {
        "is_valid": True,
        "authority": authority,
        "service_name": service_name,
        "resource_path": resource_path,
        "project_id": extracted_proj,
        "metadata": metadata,
        "rejection_reason": None,
    }


def parse_gcp_scope(raw_id: str) -> Dict[str, Any]:
    """
    Parse GCP hierarchy scope identifiers:
      - organizations/<org_id>
      - folders/<folder_id>
      - projects/<project_id_or_number>
    """
    clean = str(raw_id or "").strip()

    if clean.startswith("organizations/"):
        m_org = GCP_ORGANIZATION_RE.match(clean)
        if not m_org:
            return {
                "is_valid": False,
                "scope_type": "organization",
                "id": clean,
                "numeric_id": None,
                "tenant_id": "UNSCOPED",
                "account_scope_id": "UNSCOPED",
                "metadata": {},
                "rejection_reason": (
                    f"[INVALID_GCP_ORGANIZATION_ID] Organization identifier must be in the format "
                    f"'organizations/<numeric_id>'; got '{clean}'."
                ),
            }
        org_id = m_org.group("org_id")
        return {
            "is_valid": True,
            "scope_type": "organization",
            "id": clean,
            "numeric_id": org_id,
            "tenant_id": clean,
            "account_scope_id": "GLOBAL",
            "metadata": {
                "organization_id": org_id,
                "is_organization": True,
                "resource_type": "organization",
            },
            "rejection_reason": None,
        }

    if clean.startswith("folders/"):
        m_fold = GCP_FOLDER_RE.match(clean)
        if not m_fold:
            return {
                "is_valid": False,
                "scope_type": "folder",
                "id": clean,
                "numeric_id": None,
                "tenant_id": "UNSCOPED",
                "account_scope_id": "UNSCOPED",
                "metadata": {},
                "rejection_reason": (
                    f"[INVALID_GCP_FOLDER_ID] Folder identifier must be in the format "
                    f"'folders/<numeric_id>'; got '{clean}'."
                ),
            }
        folder_id = m_fold.group("folder_id")
        return {
            "is_valid": True,
            "scope_type": "folder",
            "id": clean,
            "numeric_id": folder_id,
            "tenant_id": "UNSCOPED",
            "account_scope_id": clean,
            "metadata": {
                "folder_id": folder_id,
                "resource_type": "folder",
            },
            "rejection_reason": None,
        }

    if clean.startswith("projects/"):
        proj = clean[len("projects/"):].strip()
        if not proj or "/" in proj:
            return {
                "is_valid": False,
                "scope_type": "project",
                "id": clean,
                "numeric_id": None,
                "tenant_id": "UNSCOPED",
                "account_scope_id": "UNSCOPED",
                "metadata": {},
                "rejection_reason": f"[INVALID_GCP_PROJECT_ID] Malformed project identifier: '{clean}'.",
            }
        if proj.isdigit():
            return {
                "is_valid": True,
                "scope_type": "project",
                "id": clean,
                "numeric_id": proj,
                "tenant_id": "UNSCOPED",
                "account_scope_id": clean,
                "metadata": {
                    "project_number": proj,
                    "is_project_number": True,
                    "resource_type": "project",
                },
                "rejection_reason": None,
            }
        else:
            if not GCP_PROJECT_ID_RE.match(proj):
                return {
                    "is_valid": False,
                    "scope_type": "project",
                    "id": clean,
                    "numeric_id": None,
                    "tenant_id": "UNSCOPED",
                    "account_scope_id": "UNSCOPED",
                    "metadata": {},
                    "rejection_reason": (
                        f"[INVALID_GCP_PROJECT_ID] Project ID '{proj}' must be 6 to 30 lowercase alphanumeric "
                        f"characters or hyphens, starting with a letter and ending with an alphanumeric character."
                    ),
                }
            return {
                "is_valid": True,
                "scope_type": "project",
                "id": clean,
                "numeric_id": None,
                "tenant_id": "UNSCOPED",
                "account_scope_id": proj,
                "metadata": {
                    "project_id": proj,
                    "is_project_number": False,
                    "resource_type": "project",
                },
                "rejection_reason": None,
            }

    return {
        "is_valid": False,
        "scope_type": None,
        "id": clean,
        "numeric_id": None,
        "tenant_id": "UNSCOPED",
        "account_scope_id": "UNSCOPED",
        "metadata": {},
        "rejection_reason": f"[INVALID_GCP_SCOPE] '{clean}' is not a recognized GCP scope identifier.",
    }


def normalize_gcp_identifier_internal(
    clean_raw: str,
    raw_val: Any,
    entity_type: str = "",
    entity_subtype: str = "",
    account_scope_id: Optional[str] = None,
    tenant_id: Optional[str] = None,
    region: Optional[str] = None,
    **kwargs: Any,
) -> Dict[str, Any]:
    """
    Deterministic normalizer engine for GCP cloud identifiers.
    Routes to canonical scope, service account, key, IAM role, or canonical resource handler.
    """
    sub = (entity_subtype or "").strip()
    resolved_account = (account_scope_id or "").strip() or "UNSCOPED"
    resolved_tenant = (tenant_id or "").strip() or "UNSCOPED"
    resolved_region = (region or "").strip().lower() or "global"
    metadata: Dict[str, Any] = {}

    # 1. Guard against private key material
    for marker in PRIVATE_KEY_MARKERS:
        if marker in clean_raw:
            return {
                "is_valid": False,
                "provider": "gcp",
                "native_id": None,
                "raw_native_id": clean_raw,
                "account_scope_id": None,
                "tenant_id": None,
                "region": None,
                "entity_subtype": None,
                "rejection_reason": (
                    "[SECURITY_VIOLATION] Private key material detected in GCP identifier. "
                    "Private keys must never be collected or stored."
                ),
                "metadata": {},
                "attributes": {},
            }

    # 2. Canonical GCP Resource Name: //service.googleapis.com/...
    if clean_raw.startswith("//"):
        canon_res = validate_gcp_canonical_resource(clean_raw)
        if not canon_res["is_valid"]:
            return {
                "is_valid": False,
                "provider": "gcp",
                "native_id": None,
                "raw_native_id": clean_raw,
                "account_scope_id": None,
                "tenant_id": None,
                "region": None,
                "entity_subtype": None,
                "rejection_reason": canon_res["rejection_reason"],
                "metadata": {},
                "attributes": {},
            }

        authority = canon_res["authority"]
        res_path = canon_res["resource_path"]
        metadata.update(canon_res["metadata"])

        # Preserve compatibility with existing test 133 for //cloudresourcemanager.googleapis.com/projects/...
        if authority.lower() == "cloudresourcemanager.googleapis.com" and res_path.startswith("projects/"):
            norm_native_id = res_path
            proj_val = res_path[len("projects/"):].split("/")[0]
            if resolved_account == "UNSCOPED":
                resolved_account = proj_val
            sub = sub or "project"
        else:
            norm_native_id = clean_raw
            if canon_res.get("project_id") and resolved_account == "UNSCOPED":
                resolved_account = canon_res["project_id"]
            if not sub:
                if "/buckets/" in res_path:
                    sub = "gcs-bucket"
                elif "/instances/" in res_path:
                    sub = "compute-instance"
                else:
                    sub = "generic-resource"

        return {
            "is_valid": True,
            "provider": "gcp",
            "native_id": norm_native_id,
            "raw_native_id": clean_raw,
            "account_scope_id": resolved_account,
            "tenant_id": resolved_tenant,
            "region": resolved_region,
            "entity_subtype": sub,
            "metadata": metadata,
            "attributes": metadata,
            "rejection_reason": None,
        }

    # 3. Service Account Key: projects/<project>/serviceAccounts/<sa>/keys/<key_id>
    if "/serviceAccounts/" in clean_raw and "/keys/" in clean_raw and clean_raw.startswith("projects/"):
        key_res = parse_gcp_service_account_key(clean_raw)
        if not key_res["is_valid"]:
            return {
                "is_valid": False,
                "provider": "gcp",
                "native_id": None,
                "raw_native_id": clean_raw,
                "account_scope_id": None,
                "tenant_id": None,
                "region": None,
                "entity_subtype": None,
                "rejection_reason": key_res["rejection_reason"],
                "metadata": {},
                "attributes": {},
            }

        metadata.update(key_res["metadata"])
        if resolved_account == "UNSCOPED":
            resolved_account = key_res["project_id"]
        sub = sub or "service-account-key"

        return {
            "is_valid": True,
            "provider": "gcp",
            "native_id": clean_raw,
            "raw_native_id": clean_raw,
            "account_scope_id": resolved_account,
            "tenant_id": resolved_tenant,
            "region": resolved_region,
            "entity_subtype": sub,
            "metadata": metadata,
            "attributes": metadata,
            "rejection_reason": None,
        }

    # 4. Service Account Relative Resource: projects/<project>/serviceAccounts/<sa-email>
    m_sa_rel = GCP_SA_RESOURCE_RE.match(clean_raw)
    if m_sa_rel:
        proj_val = m_sa_rel.group("project")
        sa_email = m_sa_rel.group("email")
        sa_class = classify_gcp_service_account(sa_email)
        if not sa_class["is_valid"]:
            return {
                "is_valid": False,
                "provider": "gcp",
                "native_id": None,
                "raw_native_id": clean_raw,
                "account_scope_id": None,
                "tenant_id": None,
                "region": None,
                "entity_subtype": None,
                "rejection_reason": sa_class["rejection_reason"],
                "metadata": {},
                "attributes": {},
            }

        metadata.update(sa_class["metadata"])
        metadata["resource_path"] = clean_raw
        if resolved_account == "UNSCOPED":
            resolved_account = proj_val
        sub = sub or "service-account"

        return {
            "is_valid": True,
            "provider": "gcp",
            "native_id": clean_raw,
            "raw_native_id": clean_raw,
            "account_scope_id": resolved_account,
            "tenant_id": resolved_tenant,
            "region": resolved_region,
            "entity_subtype": sub,
            "metadata": metadata,
            "attributes": metadata,
            "rejection_reason": None,
        }

    # 5. Service Account or User/Group Email: <name>@<domain>
    if "@" in clean_raw and not clean_raw.startswith("projects/"):
        if sub in ("user", "human-user", "group"):
            return {
                "is_valid": True,
                "provider": "gcp",
                "native_id": clean_raw.lower(),
                "raw_native_id": clean_raw,
                "account_scope_id": resolved_account if resolved_account != "UNSCOPED" else "GLOBAL",
                "tenant_id": resolved_tenant,
                "region": resolved_region,
                "entity_subtype": sub,
                "metadata": {"email": clean_raw.lower(), "member_type": sub.upper()},
                "attributes": {"email": clean_raw.lower(), "member_type": sub.upper()},
                "rejection_reason": None,
            }

        sa_class = classify_gcp_service_account(clean_raw)
        if not sa_class["is_valid"]:
            return {
                "is_valid": False,
                "provider": "gcp",
                "native_id": None,
                "raw_native_id": clean_raw,
                "account_scope_id": None,
                "tenant_id": None,
                "region": None,
                "entity_subtype": None,
                "rejection_reason": sa_class["rejection_reason"],
                "metadata": {},
                "attributes": {},
            }

        metadata.update(sa_class["metadata"])
        if resolved_account == "UNSCOPED":
            if sa_class["metadata"].get("project_id"):
                resolved_account = sa_class["metadata"]["project_id"]
            elif sa_class["metadata"].get("project_number"):
                resolved_account = f"projects/{sa_class['metadata']['project_number']}"

        sub = sub or "service-account"
        return {
            "is_valid": True,
            "provider": "gcp",
            "native_id": clean_raw.lower(),
            "raw_native_id": clean_raw,
            "account_scope_id": resolved_account,
            "tenant_id": resolved_tenant,
            "region": resolved_region,
            "entity_subtype": sub,
            "metadata": metadata,
            "attributes": metadata,
            "rejection_reason": None,
        }

    # 6. IAM Roles: roles/... or projects/.../roles/... or organizations/.../roles/...
    if (
        clean_raw.startswith("roles/")
        or "/roles/" in clean_raw
        or entity_type == "cloud-policy"
        or sub in ("iam-policy", "rbac-role-definition")
    ):
        role_res = parse_gcp_iam_role(clean_raw)
        if not role_res["is_valid"]:
            return {
                "is_valid": False,
                "provider": "gcp",
                "native_id": None,
                "raw_native_id": clean_raw,
                "account_scope_id": None,
                "tenant_id": None,
                "region": None,
                "entity_subtype": None,
                "rejection_reason": role_res["rejection_reason"],
                "metadata": {},
                "attributes": {},
            }

        metadata.update(role_res["metadata"])
        if resolved_account == "UNSCOPED":
            resolved_account = role_res["account_scope_id"]
        if resolved_tenant == "UNSCOPED" and role_res.get("tenant_id"):
            resolved_tenant = role_res["tenant_id"]

        sub = sub or "iam-policy"
        return {
            "is_valid": True,
            "provider": "gcp",
            "native_id": clean_raw,
            "raw_native_id": clean_raw,
            "account_scope_id": resolved_account,
            "tenant_id": resolved_tenant,
            "region": resolved_region,
            "entity_subtype": sub,
            "metadata": metadata,
            "attributes": metadata,
            "rejection_reason": None,
        }

    # 7. Hierarchy Scopes: organizations/<org_id>, folders/<folder_id>, projects/<proj>
    if (
        clean_raw.startswith("organizations/")
        or clean_raw.startswith("folders/")
        or clean_raw.startswith("projects/")
    ):
        scope_res = parse_gcp_scope(clean_raw)
        if not scope_res["is_valid"]:
            return {
                "is_valid": False,
                "provider": "gcp",
                "native_id": None,
                "raw_native_id": clean_raw,
                "account_scope_id": None,
                "tenant_id": None,
                "region": None,
                "entity_subtype": None,
                "rejection_reason": scope_res["rejection_reason"],
                "metadata": {},
                "attributes": {},
            }

        metadata.update(scope_res["metadata"])
        if resolved_account == "UNSCOPED":
            resolved_account = scope_res["account_scope_id"]
        if resolved_tenant == "UNSCOPED" and scope_res.get("tenant_id") != "UNSCOPED":
            resolved_tenant = scope_res["tenant_id"]

        sub = sub or scope_res["scope_type"]
        return {
            "is_valid": True,
            "provider": "gcp",
            "native_id": scope_res["id"],
            "raw_native_id": clean_raw,
            "account_scope_id": resolved_account,
            "tenant_id": resolved_tenant,
            "region": resolved_region,
            "entity_subtype": sub,
            "metadata": metadata,
            "attributes": metadata,
            "rejection_reason": None,
        }

    # 8. Unrecognized or ambiguous identifier
    return {
        "is_valid": False,
        "provider": "gcp",
        "native_id": None,
        "raw_native_id": clean_raw,
        "account_scope_id": None,
        "tenant_id": None,
        "region": None,
        "entity_subtype": None,
        "rejection_reason": (
            f"[INVALID_GCP_IDENTIFIER] Ambiguous or unrecognized GCP identifier '{clean_raw}'. "
            f"Expected a GCP organization, folder, project, service account email, key path, "
            f"IAM role, or canonical resource URI."
        ),
        "metadata": {},
        "attributes": {},
    }


def normalize_gcp_identifier(
    raw_id: str,
    *,
    entity_type: str = "",
    entity_subtype: str = "",
    account_scope_id: Optional[str] = None,
    tenant_id: Optional[str] = None,
    region: Optional[str] = None,
    **kwargs: Any,
) -> Dict[str, Any]:
    """
    Deterministic normalizer for Google Cloud Platform (GCP) identifiers (Phase 4B.3.5B).
    Provides consistent scope, service account classification, IAM role parsing, and
    resource normalization.
    """
    from cti.normalizer import normalize_cloud_identifier
    return normalize_cloud_identifier(
        raw_id=raw_id,
        provider="gcp",
        entity_type=entity_type,
        entity_subtype=entity_subtype,
        account_scope_id=account_scope_id,
        tenant_id=tenant_id,
        region=region,
        **kwargs,
    )
