"""
Microsoft Entra ID OAuth Permission & Consent Intelligence Engine
===================================================================
Phase 4B.3.4C: Deterministic normalization, schema v10 persistence,
permission classification, risk analysis, and graph synchronization for:
  - Delegated OAuth 2.0 permission grants (oauth2PermissionGrants)
  - Application permission grants (appRoleAssignments)
  - Principal-specific user consent vs tenant-wide administrator consent
  - Workload identity federation credentials (federatedIdentityCredentials)
  - Microsoft Graph and enterprise resource high-privilege permissions catalog
"""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from cti.normalizer import GUID_RE


# =============================================================================
# Well-Known Resource APIs & Application IDs
# =============================================================================

WELL_KNOWN_RESOURCE_APIS: Dict[str, Dict[str, str]] = {
    "00000003-0000-0000-c000-000000000000": {
        "name": "Microsoft Graph",
        "app_id": "00000003-0000-0000-c000-000000000000",
        "service": "graph",
    },
    "00000002-0000-0ff1-ce00-000000000000": {
        "name": "Office 365 Exchange Online",
        "app_id": "00000002-0000-0ff1-ce00-000000000000",
        "service": "exchange",
    },
    "797f3446-a400-466a-9631-f81dd6121c66": {
        "name": "Azure Service Management (ARM)",
        "app_id": "797f3446-a400-466a-9631-f81dd6121c66",
        "service": "arm",
    },
    "00000003-0000-0ff1-ce00-000000000000": {
        "name": "Office 365 SharePoint Online",
        "app_id": "00000003-0000-0ff1-ce00-000000000000",
        "service": "sharepoint",
    },
}

# =============================================================================
# Well-Known Microsoft Graph App Role GUIDs -> Names & Privileges
# =============================================================================

WELL_KNOWN_GRAPH_APP_ROLES: Dict[str, Dict[str, Any]] = {
    "1bfefb4e-e0b5-418b-a88f-7304a240c1e4": {
        "role_name": "Application.ReadWrite.All",
        "is_high_privilege": True,
        "severity": "CRITICAL",
        "category": "CREDENTIAL_ACCESS",
        "description": "Allows the app to create and manage applications and service principals, and manage their credentials.",
    },
    "06b708a9-e830-4db3-a914-8e69da51d44f": {
        "role_name": "AppRoleAssignment.ReadWrite.All",
        "is_high_privilege": True,
        "severity": "CRITICAL",
        "category": "PRIVILEGE_ESCALATION",
        "description": "Allows the app to grant any app roles or permissions to any principal without administrator interaction.",
    },
    "9e3f62cf-ca93-4989-b6ce-bf83e28f9e8c": {
        "role_name": "RoleManagement.ReadWrite.Directory",
        "is_high_privilege": True,
        "severity": "CRITICAL",
        "category": "DIRECTORY_TAKEOVER",
        "description": "Allows the app to manage directory roles and role assignments, leading directly to full tenant takeover.",
    },
    "78000570-87a3-4b69-bb19-485906373b57": {
        "role_name": "Directory.ReadWrite.All",
        "is_high_privilege": True,
        "severity": "HIGH",
        "category": "DIRECTORY_TAKEOVER",
        "description": "Allows the app to read and write directory data without signed-in user consent.",
    },
    "e2a3a72e-5f79-4c64-b1b1-878b674786c9": {
        "role_name": "Mail.ReadWrite",
        "is_high_privilege": True,
        "severity": "CRITICAL",
        "category": "DATA_EXFILTRATION",
        "description": "Allows the app to read, create, update, and delete email in all mailboxes without a signed-in user.",
    },
    "81079e63-4b20-42f0-bc97-7009781222cf": {
        "role_name": "Mail.Read",
        "is_high_privilege": True,
        "severity": "CRITICAL",
        "category": "DATA_EXFILTRATION",
        "description": "Allows the app to read mail in all mailboxes without a signed-in user.",
    },
    "69566ab5-25f8-49f3-8646-03c635036f0d": {
        "role_name": "Mail.Send",
        "is_high_privilege": True,
        "severity": "HIGH",
        "category": "DATA_EXFILTRATION",
        "description": "Allows the app to send mail as any user without a signed-in user.",
    },
    "75359482-378d-4052-8f01-80520e7db3cd": {
        "role_name": "Files.ReadWrite.All",
        "is_high_privilege": True,
        "severity": "HIGH",
        "category": "DATA_EXFILTRATION",
        "description": "Allows the app to read, create, update, and delete all files in all SharePoint document libraries and OneDrive.",
    },
    "01d44a72-6694-4d49-aa61-52e37e61e369": {
        "role_name": "Files.Read.All",
        "is_high_privilege": True,
        "severity": "HIGH",
        "category": "DATA_EXFILTRATION",
        "description": "Allows the app to read all files in all SharePoint document libraries and OneDrive without a signed-in user.",
    },
    "741f803b-c850-494e-b5df-cde7c675a1ca": {
        "role_name": "User.ReadWrite.All",
        "is_high_privilege": True,
        "severity": "HIGH",
        "category": "ELEVATED_USER_MANAGEMENT",
        "description": "Allows the app to read and write full profiles of all users without a signed-in user.",
    },
    "df021288-bdef-4463-88db-d430b7ce8e41": {
        "role_name": "User.Read.All",
        "is_high_privilege": False,
        "severity": "MEDIUM",
        "category": "RECONNAISSANCE",
        "description": "Allows the app to read full user profiles without a signed-in user.",
    },
    "62a82d76-70ea-41e2-9197-37047d887e88": {
        "role_name": "Group.ReadWrite.All",
        "is_high_privilege": True,
        "severity": "HIGH",
        "category": "PRIVILEGE_ESCALATION",
        "description": "Allows the app to create, update, and delete groups, and manage role-assignable groups.",
    },
    "5b567255-7703-4780-807c-7be8301ae99b": {
        "role_name": "Group.Read.All",
        "is_high_privilege": False,
        "severity": "MEDIUM",
        "category": "RECONNAISSANCE",
        "description": "Allows the app to read all group properties and memberships.",
    },
    "eba72ab5-73ee-4045-88ff-c07a3c318218": {
        "role_name": "Chat.Read.All",
        "is_high_privilege": True,
        "severity": "HIGH",
        "category": "DATA_EXFILTRATION",
        "description": "Allows the app to read all 1-on-1 and group chat messages across the organization.",
    },
    "b0271790-a359-4081-9b8e-365261899144": {
        "role_name": "AuditLog.Read.All",
        "is_high_privilege": False,
        "severity": "MEDIUM",
        "category": "RECONNAISSANCE",
        "description": "Allows the app to read audit log data without a signed-in user.",
    },
    "ef54d2bf-783f-4e0f-bca1-3210c0444d99": {
        "role_name": "Domain.ReadWrite.All",
        "is_high_privilege": True,
        "severity": "CRITICAL",
        "category": "DIRECTORY_TAKEOVER",
        "description": "Allows the app to read and write domain properties without a signed-in user.",
    },
}

# =============================================================================
# High-Privilege Permissions Catalog (Delegated & Application)
# =============================================================================

HIGH_PRIVILEGE_PERMISSIONS: Dict[str, Dict[str, Any]] = {
    "RoleManagement.ReadWrite.Directory": {
        "is_high_privilege": True,
        "app_severity": "CRITICAL",
        "delegated_severity": "CRITICAL",
        "category": "DIRECTORY_TAKEOVER",
        "description": "Direct full control over tenant directory roles and assignments.",
    },
    "AppRoleAssignment.ReadWrite.All": {
        "is_high_privilege": True,
        "app_severity": "CRITICAL",
        "delegated_severity": "CRITICAL",
        "category": "PRIVILEGE_ESCALATION",
        "description": "Allows granting any app role to any principal without admin approval.",
    },
    "Application.ReadWrite.All": {
        "is_high_privilege": True,
        "app_severity": "CRITICAL",
        "delegated_severity": "CRITICAL",
        "category": "CREDENTIAL_ACCESS",
        "description": "Allows resetting passwords and adding client secrets to any application.",
    },
    "Directory.ReadWrite.All": {
        "is_high_privilege": True,
        "app_severity": "HIGH",
        "delegated_severity": "HIGH",
        "category": "DIRECTORY_TAKEOVER",
        "description": "Full read/write directory access.",
    },
    "Mail.ReadWrite": {
        "is_high_privilege": True,
        "app_severity": "CRITICAL",
        "delegated_severity": "HIGH",
        "category": "DATA_EXFILTRATION",
        "description": "Full read/write access to all mailboxes (application) or delegated mailbox access.",
    },
    "Mail.Read": {
        "is_high_privilege": True,
        "app_severity": "CRITICAL",
        "delegated_severity": "MEDIUM",
        "category": "DATA_EXFILTRATION",
        "description": "Read all mail across tenant (app-only) or user mailbox (delegated).",
    },
    "Mail.Send": {
        "is_high_privilege": True,
        "app_severity": "HIGH",
        "delegated_severity": "MEDIUM",
        "category": "DATA_EXFILTRATION",
        "description": "Send mail as any user (app-only) or on behalf of user (delegated).",
    },
    "Files.ReadWrite.All": {
        "is_high_privilege": True,
        "app_severity": "HIGH",
        "delegated_severity": "HIGH",
        "category": "DATA_EXFILTRATION",
        "description": "Read and write all files across SharePoint and OneDrive.",
    },
    "Files.Read.All": {
        "is_high_privilege": True,
        "app_severity": "HIGH",
        "delegated_severity": "MEDIUM",
        "category": "DATA_EXFILTRATION",
        "description": "Read all files across SharePoint and OneDrive.",
    },
    "User.ReadWrite.All": {
        "is_high_privilege": True,
        "app_severity": "HIGH",
        "delegated_severity": "HIGH",
        "category": "ELEVATED_USER_MANAGEMENT",
        "description": "Update all user profiles, credentials, and settings.",
    },
    "User.Export.All": {
        "is_high_privilege": True,
        "app_severity": "HIGH",
        "delegated_severity": "HIGH",
        "category": "DATA_EXFILTRATION",
        "description": "Export all user directory data.",
    },
    "Group.ReadWrite.All": {
        "is_high_privilege": True,
        "app_severity": "HIGH",
        "delegated_severity": "MEDIUM",
        "category": "PRIVILEGE_ESCALATION",
        "description": "Manage groups, memberships, and role assignments.",
    },
    "GroupMember.ReadWrite.All": {
        "is_high_privilege": True,
        "app_severity": "HIGH",
        "delegated_severity": "MEDIUM",
        "category": "PRIVILEGE_ESCALATION",
        "description": "Add members to any group, including privileged groups.",
    },
    "Chat.Read.All": {
        "is_high_privilege": True,
        "app_severity": "HIGH",
        "delegated_severity": "MEDIUM",
        "category": "DATA_EXFILTRATION",
        "description": "Read all Teams chats and channel messages.",
    },
    "ChannelMessage.Read.All": {
        "is_high_privilege": True,
        "app_severity": "HIGH",
        "delegated_severity": "MEDIUM",
        "category": "DATA_EXFILTRATION",
        "description": "Read all channel messages across all Teams.",
    },
    "AuditLog.Read.All": {
        "is_high_privilege": False,
        "app_severity": "MEDIUM",
        "delegated_severity": "LOW",
        "category": "RECONNAISSANCE",
        "description": "Read tenant audit logs.",
    },
    "Domain.ReadWrite.All": {
        "is_high_privilege": True,
        "app_severity": "CRITICAL",
        "delegated_severity": "HIGH",
        "category": "DIRECTORY_TAKEOVER",
        "description": "Manage verified domains in tenant.",
    },
}


# =============================================================================
# Dataclasses
# =============================================================================

@dataclass
class OAuthPermissionGrant:
    """Represents a delegated OAuth 2.0 permission grant (oauth2PermissionGrant)."""
    id: str
    grant_native_id: str
    tenant_id: str
    client_sp_id: str
    resource_sp_id: str
    consent_type: str  # "Principal" or "AllPrincipals"
    principal_id: Optional[str]  # User entity ID when consent_type == "Principal", else None
    scope_string: str  # Space-delimited scopes
    is_high_privilege: bool
    source_reference: Optional[str] = None
    observed_at: Optional[str] = None
    collected_at: str = ""
    attributes: Dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    updated_at: str = ""

    def scopes_list(self) -> List[str]:
        return [s for s in self.scope_string.split() if s]


@dataclass
class AppRoleAssignment:
    """Represents an application permission assignment (appRoleAssignment)."""
    id: str
    assignment_native_id: str
    tenant_id: str
    principal_id: str  # Service principal or user entity ID
    resource_sp_id: str  # Target resource service principal entity ID
    app_role_id: str  # App role GUID
    role_name: Optional[str] = None  # Human-readable role value, or None if unresolved
    principal_type: Optional[str] = "ServicePrincipal"
    is_high_privilege: bool = False
    source_reference: Optional[str] = None
    observed_at: Optional[str] = None
    collected_at: str = ""
    attributes: Dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    updated_at: str = ""


@dataclass
class FederatedIdentityCredential:
    """Represents workload identity federation configuration."""
    id: str
    tenant_id: str
    app_object_id: str  # App registration entity ID
    credential_name: str
    issuer: str
    subject: str
    audiences: List[str]
    source_reference: Optional[str] = None
    observed_at: Optional[str] = None
    collected_at: str = ""
    attributes: Dict[str, Any] = field(default_factory=dict)
    created_at: str = ""


@dataclass
class OAuthRiskFinding:
    """Deterministic explainable risk finding identified during OAuth analysis."""
    risk_id: str
    severity: str  # "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"
    category: str
    entity_id: str
    description: str
    evidence: Dict[str, Any] = field(default_factory=dict)


# =============================================================================
# Permission Classification Helpers
# =============================================================================

def is_high_privilege_permission(permission_name_or_scope: str, permission_type: str = "app") -> bool:
    """
    Check if a permission name or space-delimited scope string contains
    any known high-privilege permissions.
    """
    scopes = [s for s in permission_name_or_scope.split() if s]
    for s in scopes:
        spec = HIGH_PRIVILEGE_PERMISSIONS.get(s)
        if spec and spec.get("is_high_privilege", False):
            return True
        # Check against app role catalog
        role_spec = WELL_KNOWN_GRAPH_APP_ROLES.get(s.lower())
        if role_spec and role_spec.get("is_high_privilege", False):
            return True
    return False


def classify_permission(permission_name: str, permission_type: str = "app") -> Dict[str, Any]:
    """
    Classify a permission name into privilege level, severity, category, and explanation.
    """
    spec = HIGH_PRIVILEGE_PERMISSIONS.get(permission_name)
    if spec:
        sev = spec.get("app_severity" if permission_type == "app" else "delegated_severity", "MEDIUM")
        return {
            "name": permission_name,
            "is_known": True,
            "is_high_privilege": spec.get("is_high_privilege", False),
            "severity": sev,
            "category": spec.get("category", "GENERAL"),
            "description": spec.get("description", ""),
        }

    # Check known app role GUIDs
    role_spec = WELL_KNOWN_GRAPH_APP_ROLES.get(permission_name.lower())
    if role_spec:
        return {
            "name": role_spec["role_name"],
            "role_guid": permission_name.lower(),
            "is_known": True,
            "is_high_privilege": role_spec.get("is_high_privilege", False),
            "severity": role_spec.get("severity", "MEDIUM"),
            "category": role_spec.get("category", "GENERAL"),
            "description": role_spec.get("description", ""),
        }

    return {
        "name": permission_name,
        "is_known": False,
        "is_high_privilege": False,
        "severity": "LOW",
        "category": "UNRESOLVED",
        "description": "Custom or uncataloged permission definition.",
    }


def resolve_app_role_name(app_role_id: str, provided_name: Optional[str] = None) -> Tuple[Optional[str], bool]:
    """
    Resolve an app role ID (GUID) to a canonical role name and high-privilege status.
    If the role ID is not known in the registry and no name was provided in the telemetry,
    returns (None, False). NEVER guesses or fabricates role names!
    """
    clean_guid = app_role_id.strip("{}").lower() if GUID_RE.match(app_role_id) else app_role_id.strip().lower()
    if clean_guid in WELL_KNOWN_GRAPH_APP_ROLES:
        info = WELL_KNOWN_GRAPH_APP_ROLES[clean_guid]
        return info["role_name"], bool(info.get("is_high_privilege", False))

    if provided_name and str(provided_name).strip():
        c_name = str(provided_name).strip()
        is_hp = is_high_privilege_permission(c_name, permission_type="app")
        return c_name, is_hp

    # Unresolved: preserve as None (never guess!)
    return None, False


# =============================================================================
# Normalization Functions
# =============================================================================

def normalize_oauth_grant(
    record: Dict[str, Any],
    tenant_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Deterministic normalizer for Microsoft Entra delegated OAuth 2.0 permission grants.
    Validates standards-compliant GUIDs, enforces strict consent semantics:
      - consentType == 'Principal' -> requires principal_id (User object ID).
      - consentType == 'AllPrincipals' -> tenant-wide; principal_id must be NULL.
    Rejects inconsistent combinations with ValueError.
    """
    # 1. Tenant ID
    tid = record.get("tenant_id") or record.get("tenantId") or tenant_id
    if not tid or not GUID_RE.match(str(tid)):
        raise ValueError(f"[INVALID_ENTRA_TENANT_ID] Entra tenant_id must be a valid GUID; got '{tid}'.")
    norm_tid = str(tid).strip("{}").lower()

    # 2. Grant Native ID
    gid = record.get("id") or record.get("grant_id") or record.get("grant_native_id")
    if not gid or not str(gid).strip():
        raise ValueError("[INVALID_OAUTH_GRANT_ID] OAuth permission grant requires a non-empty native ID.")
    clean_gid = str(gid).strip()

    # 3. Client SP ID (app calling the resource)
    cid = record.get("clientId") or record.get("client_id") or record.get("client_sp_id")
    if not cid or not GUID_RE.match(str(cid)):
        raise ValueError(f"[INVALID_OAUTH_CLIENT_ID] OAuth client service principal ID must be a valid GUID; got '{cid}'.")
    norm_client_id = str(cid).strip("{}").lower()

    # 4. Resource SP ID (API being called, e.g. Graph)
    rid = record.get("resourceId") or record.get("resource_id") or record.get("resource_sp_id")
    if not rid or not GUID_RE.match(str(rid)):
        raise ValueError(f"[INVALID_OAUTH_RESOURCE_ID] OAuth resource service principal ID must be a valid GUID; got '{rid}'.")
    norm_res_id = str(rid).strip("{}").lower()

    # 5. Consent Type and Principal ID validation
    c_type_raw = record.get("consentType") or record.get("consent_type")
    if not c_type_raw:
        raise ValueError("[MISSING_CONSENT_TYPE] OAuth permission grant requires consentType ('Principal' or 'AllPrincipals').")
    c_type_clean = str(c_type_raw).strip()
    if c_type_clean.lower() == "principal":
        norm_consent_type = "Principal"
    elif c_type_clean.lower() in ("allprincipals", "all_principals", "admin", "administrator"):
        norm_consent_type = "AllPrincipals"
    else:
        raise ValueError(f"[INVALID_CONSENT_TYPE] Unknown consent type '{c_type_clean}'. Must be 'Principal' or 'AllPrincipals'.")

    pid_raw = record.get("principalId") or record.get("principal_id")
    norm_principal_id: Optional[str] = None
    if pid_raw is not None and str(pid_raw).strip():
        clean_pid = str(pid_raw).strip()
        if not GUID_RE.match(clean_pid):
            raise ValueError(f"[INVALID_ENTRA_OBJECT_ID] Principal ID must be a valid GUID; got '{clean_pid}'.")
        norm_principal_id = clean_pid.strip("{}").lower()

    if norm_consent_type == "Principal":
        if not norm_principal_id:
            raise ValueError("[INVALID_CONSENT_SEMANTICS] Principal consent requires principal_id.")
    elif norm_consent_type == "AllPrincipals":
        if norm_principal_id is not None:
            raise ValueError("[INVALID_CONSENT_SEMANTICS] AllPrincipals (tenant-wide) consent requires principal_id to be NULL.")

    # 6. Scope String
    raw_scope = record.get("scope") or record.get("scope_string") or record.get("scopes") or ""
    scope_tokens = sorted(list({s for s in str(raw_scope).split() if s}))
    norm_scope_string = " ".join(scope_tokens)

    # 7. High-Privilege Evaluation
    is_hp = is_high_privilege_permission(norm_scope_string, permission_type="delegated")

    # 8. Timestamps and Source
    obs_at = record.get("observed_at")
    col_at = record.get("collected_at") or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    src_ref = record.get("source_reference") or record.get("source_id") or "entra-oauth"

    attrs = record.get("attributes") or {}
    if isinstance(attrs, str):
        attrs = json.loads(attrs)

    return {
        "grant_native_id": clean_gid,
        "tenant_id": norm_tid,
        "client_sp_id": norm_client_id,
        "resource_sp_id": norm_res_id,
        "consent_type": norm_consent_type,
        "principal_id": norm_principal_id,
        "scope_string": norm_scope_string,
        "is_high_privilege": is_hp,
        "source_reference": src_ref,
        "observed_at": obs_at,
        "collected_at": col_at,
        "attributes": attrs,
    }


def normalize_app_role_assignment(
    record: Dict[str, Any],
    tenant_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Deterministic normalizer for Microsoft Entra application permission assignments (appRoleAssignments).
    Maps known role GUIDs while preserving uncataloged role GUIDs as unresolved.
    """
    # 1. Tenant ID
    tid = record.get("tenant_id") or record.get("tenantId") or tenant_id
    if not tid or not GUID_RE.match(str(tid)):
        raise ValueError(f"[INVALID_ENTRA_TENANT_ID] Entra tenant_id must be a valid GUID; got '{tid}'.")
    norm_tid = str(tid).strip("{}").lower()

    # 2. Assignment Native ID
    aid = record.get("id") or record.get("assignment_id") or record.get("assignment_native_id")
    if not aid or not str(aid).strip():
        raise ValueError("[INVALID_APP_ROLE_ASSIGNMENT_ID] App role assignment requires a non-empty native ID.")
    clean_aid = str(aid).strip()

    # 3. Principal ID (service principal or user receiving the role)
    pid = record.get("principalId") or record.get("principal_id")
    if not pid or not GUID_RE.match(str(pid)):
        raise ValueError(f"[INVALID_ENTRA_OBJECT_ID] Principal ID must be a valid GUID; got '{pid}'.")
    norm_pid = str(pid).strip("{}").lower()

    # 4. Resource SP ID (API granting the role, e.g. Graph)
    rid = record.get("resourceId") or record.get("resource_id") or record.get("resource_sp_id")
    if not rid or not GUID_RE.match(str(rid)):
        raise ValueError(f"[INVALID_OAUTH_RESOURCE_ID] Resource service principal ID must be a valid GUID; got '{rid}'.")
    norm_rid = str(rid).strip("{}").lower()

    # 5. App Role ID (role GUID)
    roid = record.get("appRoleId") or record.get("app_role_id")
    if not roid or not GUID_RE.match(str(roid)):
        raise ValueError(f"[INVALID_APP_ROLE_ID] App role ID must be a valid GUID; got '{roid}'.")
    norm_roid = str(roid).strip("{}").lower()

    # 6. Role Name Resolution (preserves uncataloged as None)
    provided_name = record.get("role_name") or record.get("appRoleName") or record.get("roleName")
    role_name, is_hp = resolve_app_role_name(norm_roid, provided_name)

    # 7. Principal Type
    ptype = record.get("principalType") or record.get("principal_type") or "ServicePrincipal"
    norm_ptype = "User" if str(ptype).strip().lower() == "user" else "ServicePrincipal"

    obs_at = record.get("observed_at")
    col_at = record.get("collected_at") or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    src_ref = record.get("source_reference") or record.get("source_id") or "entra-oauth"

    attrs = record.get("attributes") or {}
    if isinstance(attrs, str):
        attrs = json.loads(attrs)

    return {
        "assignment_native_id": clean_aid,
        "tenant_id": norm_tid,
        "principal_id": norm_pid,
        "resource_sp_id": norm_rid,
        "app_role_id": norm_roid,
        "role_name": role_name,
        "principal_type": norm_ptype,
        "is_high_privilege": is_hp,
        "source_reference": src_ref,
        "observed_at": obs_at,
        "collected_at": col_at,
        "attributes": attrs,
    }


def normalize_federated_credential(
    record: Dict[str, Any],
    tenant_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Deterministic normalizer for Microsoft Entra workload identity federation credentials.
    Separates issuer, subject, and audience parameters deterministically.
    """
    tid = record.get("tenant_id") or record.get("tenantId") or tenant_id
    if not tid or not GUID_RE.match(str(tid)):
        raise ValueError(f"[INVALID_ENTRA_TENANT_ID] Entra tenant_id must be a valid GUID; got '{tid}'.")
    norm_tid = str(tid).strip("{}").lower()

    app_id = record.get("app_object_id") or record.get("appId") or record.get("application_id")
    if not app_id or not GUID_RE.match(str(app_id)):
        raise ValueError(f"[INVALID_ENTRA_OBJECT_ID] App object ID must be a valid GUID; got '{app_id}'.")
    norm_app_id = str(app_id).strip("{}").lower()

    c_name = record.get("credential_name") or record.get("name")
    if not c_name or not str(c_name).strip():
        raise ValueError("[INVALID_FEDERATED_CREDENTIAL_NAME] Federated credential requires a non-empty name.")
    clean_cname = str(c_name).strip()

    issuer = record.get("issuer")
    if not issuer or not str(issuer).strip():
        raise ValueError("[INVALID_FEDERATED_ISSUER] Federated credential requires a valid issuer URL.")
    norm_issuer = str(issuer).strip().rstrip("/")

    subject = record.get("subject")
    if not subject or not str(subject).strip():
        raise ValueError("[INVALID_FEDERATED_SUBJECT] Federated credential requires a subject claim.")
    clean_subject = str(subject).strip()

    audiences_raw = record.get("audiences") or record.get("audiences_json") or []
    if isinstance(audiences_raw, str):
        try:
            audiences = json.loads(audiences_raw)
        except (json.JSONDecodeError, TypeError, ValueError):
            audiences = [s.strip() for s in audiences_raw.split(",") if s.strip()]
    else:
        audiences = list(audiences_raw)
    if not audiences:
        audiences = ["api://AzureADTokenExchange"]

    obs_at = record.get("observed_at")
    col_at = record.get("collected_at") or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    src_ref = record.get("source_reference") or "entra-oauth"

    attrs = record.get("attributes") or {}
    if isinstance(attrs, str):
        attrs = json.loads(attrs)

    return {
        "tenant_id": norm_tid,
        "app_object_id": norm_app_id,
        "credential_name": clean_cname,
        "issuer": norm_issuer,
        "subject": clean_subject,
        "audiences": audiences,
        "source_reference": src_ref,
        "observed_at": obs_at,
        "collected_at": col_at,
        "attributes": attrs,
    }


# =============================================================================
# Database Persistence & Graph Synchronization
# =============================================================================

def sync_oauth_permission_grant(
    graph_db: Any,
    grant_record: Dict[str, Any],
    *,
    tenant_id: Optional[str] = None,
    client_sp_entity_id: Optional[str] = None,
    resource_sp_entity_id: Optional[str] = None,
    principal_entity_id: Optional[str] = None,
) -> OAuthPermissionGrant:
    """
    Persist an OAuth delegated permission grant in the database and synchronize
    structural property graph relationships (CONSENTED_TO, GRANTS_PERMISSION_ON).
    Preserves historical modifications without destructive overwrites.
    """
    norm = normalize_oauth_grant(grant_record, tenant_id=tenant_id)
    conn = graph_db.conn

    # 1. Resolve or verify entity IDs
    # Client SP
    c_sp_id = client_sp_entity_id
    if not c_sp_id:
        c_sp_id, _ = graph_db.upsert_entity(
            canonical_name=f"ServicePrincipal-{norm['client_sp_id'][:8]}",
            entity_type="cloud-principal",
            source_id=norm["source_reference"] or "entra-oauth",
            provider="azure",
            tenant_id=norm["tenant_id"],
            account_scope_id=norm["tenant_id"],
            native_id=norm["client_sp_id"],
            raw_native_id=norm["client_sp_id"],
            entity_subtype="service-principal",
        )

    # Resource SP
    r_sp_id = resource_sp_entity_id
    if not r_sp_id:
        api_info = WELL_KNOWN_RESOURCE_APIS.get(norm["resource_sp_id"], {})
        r_name = api_info.get("name") or f"ResourceAPI-{norm['resource_sp_id'][:8]}"
        r_sp_id, _ = graph_db.upsert_entity(
            canonical_name=r_name,
            entity_type="cloud-principal",
            source_id=norm["source_reference"] or "entra-oauth",
            provider="azure",
            tenant_id=norm["tenant_id"],
            account_scope_id=norm["tenant_id"],
            native_id=norm["resource_sp_id"],
            raw_native_id=norm["resource_sp_id"],
            entity_subtype="service-principal",
        )

    # Principal (User) if consent_type == "Principal"
    p_id = principal_entity_id
    if norm["consent_type"] == "Principal" and norm["principal_id"] and not p_id:
        p_id, _ = graph_db.upsert_entity(
            canonical_name=f"User-{norm['principal_id'][:8]}",
            entity_type="cloud-principal",
            source_id=norm["source_reference"] or "entra-oauth",
            provider="azure",
            tenant_id=norm["tenant_id"],
            account_scope_id=norm["tenant_id"],
            native_id=norm["principal_id"],
            raw_native_id=norm["principal_id"],
            entity_subtype="user",
        )

    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # 2. Check existing grant in oauth_permission_grants
    existing = conn.execute(
        "SELECT * FROM oauth_permission_grants WHERE tenant_id = ? AND grant_native_id = ?",
        (norm["tenant_id"], norm["grant_native_id"]),
    ).fetchone()

    record_id = existing["id"] if existing else f"grant--{norm['tenant_id'][:8]}-{norm['grant_native_id'][:12]}"
    created_at = existing["created_at"] if existing else now_iso

    # Handle modification history tracking in attributes
    attrs = dict(norm["attributes"])
    if existing:
        prev_scopes = existing["scope_string"]
        if prev_scopes != norm["scope_string"]:
            scope_history = attrs.get("scope_history", [])
            scope_history.append({
                "previous_scope_string": prev_scopes,
                "modified_at": norm["observed_at"] or now_iso,
                "new_scope_string": norm["scope_string"],
            })
            attrs["scope_history"] = scope_history

    conn.execute(
        """
        INSERT INTO oauth_permission_grants (
            id, grant_native_id, tenant_id, client_sp_id, resource_sp_id,
            consent_type, principal_id, scope_string, is_high_privilege,
            source_reference, observed_at, collected_at, attributes_json,
            created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(tenant_id, grant_native_id) DO UPDATE SET
            client_sp_id = excluded.client_sp_id,
            resource_sp_id = excluded.resource_sp_id,
            consent_type = excluded.consent_type,
            principal_id = excluded.principal_id,
            scope_string = excluded.scope_string,
            is_high_privilege = excluded.is_high_privilege,
            source_reference = excluded.source_reference,
            observed_at = COALESCE(excluded.observed_at, oauth_permission_grants.observed_at),
            collected_at = excluded.collected_at,
            attributes_json = excluded.attributes_json,
            updated_at = excluded.updated_at
        """,
        (
            record_id,
            norm["grant_native_id"],
            norm["tenant_id"],
            c_sp_id,
            r_sp_id,
            norm["consent_type"],
            p_id,
            norm["scope_string"],
            1 if norm["is_high_privilege"] else 0,
            norm["source_reference"],
            norm["observed_at"],
            norm["collected_at"],
            json.dumps(attrs),
            created_at,
            now_iso,
        ),
    )

    # 3. Synchronize structural graph relationships
    ev_snippet = (
        f"OAuth2 delegated grant '{norm['grant_native_id']}' ({norm['consent_type']}): "
        f"scopes='{norm['scope_string']}' on resource {norm['resource_sp_id']}"
    )

    # Upsert policy entity for the delegated grant
    grant_pol_id, _ = graph_db.upsert_entity(
        canonical_name=f"OAuthGrant-{norm['grant_native_id'][:12]}",
        entity_type="cloud-policy",
        source_id=norm["source_reference"] or "entra-oauth",
        provider="azure",
        tenant_id=norm["tenant_id"],
        account_scope_id=norm["tenant_id"],
        native_id=f"grant--{norm['tenant_id'][:8]}-{norm['grant_native_id']}",
        raw_native_id=norm["grant_native_id"],
        entity_subtype="oauth2-permission-grant",
    )

    # Policy GRANTS_PERMISSION_ON resource SP
    r_row = conn.execute("SELECT tenant_id FROM cloud_metadata WHERE entity_id = ?", (r_sp_id,)).fetchone()
    r_tenant = r_row["tenant_id"] if r_row else norm["tenant_id"]
    is_cross_r = bool(r_tenant and r_tenant not in ("UNSCOPED", "GLOBAL", norm["tenant_id"]))

    rel_attrs_r = {
        "consent_type": norm["consent_type"],
        "scopes": norm["scope_string"],
        "is_high_privilege": norm["is_high_privilege"],
        "grant_native_id": norm["grant_native_id"],
    }
    if is_cross_r:
        rel_attrs_r["cross_tenant"] = True
        rel_attrs_r["cross_account"] = True
        rel_attrs_r["cross_scope"] = True

    graph_db.upsert_relationship(
        source_id=grant_pol_id,
        relationship_type="GRANTS_PERMISSION_ON",
        target_id=r_sp_id,
        evidence_source_id=norm["source_reference"] or "entra-oauth",
        evidence_snippet=ev_snippet,
        relationship_attributes=rel_attrs_r,
        cross_account=is_cross_r,
        observed_at=norm["observed_at"],
        collected_at=norm["collected_at"],
    )

    # Policy ATTACHED_TO client SP
    c_row = conn.execute("SELECT tenant_id FROM cloud_metadata WHERE entity_id = ?", (c_sp_id,)).fetchone()
    c_tenant = c_row["tenant_id"] if c_row else norm["tenant_id"]
    is_cross_c = bool(c_tenant and c_tenant not in ("UNSCOPED", "GLOBAL", norm["tenant_id"]))

    rel_attrs_c = {
        "grant_native_id": norm["grant_native_id"],
        "scopes": norm["scope_string"],
    }
    if is_cross_c:
        rel_attrs_c["cross_tenant"] = True
        rel_attrs_c["cross_account"] = True
        rel_attrs_c["cross_scope"] = True

    graph_db.upsert_relationship(
        source_id=grant_pol_id,
        relationship_type="ATTACHED_TO",
        target_id=c_sp_id,
        evidence_source_id=norm["source_reference"] or "entra-oauth",
        evidence_snippet=ev_snippet,
        relationship_attributes=rel_attrs_c,
        cross_account=is_cross_c,
        observed_at=norm["observed_at"],
        collected_at=norm["collected_at"],
    )

    # If principal consent, also record CONSENTED_TO from User to client SP
    if norm["consent_type"] == "Principal" and p_id:
        p_row = conn.execute("SELECT tenant_id FROM cloud_metadata WHERE entity_id = ?", (p_id,)).fetchone()
        p_tenant = p_row["tenant_id"] if p_row else norm["tenant_id"]
        is_cross_p = bool(p_tenant and c_tenant and p_tenant not in ("UNSCOPED", "GLOBAL") and c_tenant not in ("UNSCOPED", "GLOBAL") and p_tenant != c_tenant)

        rel_attrs_p = {
            "consent_type": "Principal",
            "scopes": norm["scope_string"],
            "resource_sp_id": norm["resource_sp_id"],
            "is_high_privilege": norm["is_high_privilege"],
            "grant_native_id": norm["grant_native_id"],
        }
        if is_cross_p:
            rel_attrs_p["cross_tenant"] = True
            rel_attrs_p["cross_account"] = True
            rel_attrs_p["cross_scope"] = True

        graph_db.upsert_relationship(
            source_id=p_id,
            relationship_type="CONSENTED_TO",
            target_id=c_sp_id,
            evidence_source_id=norm["source_reference"] or "entra-oauth",
            evidence_snippet=ev_snippet,
            relationship_attributes=rel_attrs_p,
            cross_account=is_cross_p,
            observed_at=norm["observed_at"],
            collected_at=norm["collected_at"],
        )

    return OAuthPermissionGrant(
        id=record_id,
        grant_native_id=norm["grant_native_id"],
        tenant_id=norm["tenant_id"],
        client_sp_id=c_sp_id,
        resource_sp_id=r_sp_id,
        consent_type=norm["consent_type"],
        principal_id=p_id,
        scope_string=norm["scope_string"],
        is_high_privilege=norm["is_high_privilege"],
        source_reference=norm["source_reference"],
        observed_at=norm["observed_at"],
        collected_at=norm["collected_at"],
        attributes=attrs,
        created_at=created_at,
        updated_at=now_iso,
    )


def sync_app_role_assignment(
    graph_db: Any,
    role_record: Dict[str, Any],
    *,
    tenant_id: Optional[str] = None,
    principal_entity_id: Optional[str] = None,
    resource_sp_entity_id: Optional[str] = None,
) -> AppRoleAssignment:
    """
    Persist an app role assignment in the database and synchronize
    structural property graph relationships (ASSIGNED_ROLE, GRANTS_PERMISSION_ON).
    """
    norm = normalize_app_role_assignment(role_record, tenant_id=tenant_id)
    conn = graph_db.conn

    # 1. Resolve Principal Entity
    p_id = principal_entity_id
    if not p_id:
        sub = "service-principal" if norm["principal_type"] == "ServicePrincipal" else "user"
        p_id, _ = graph_db.upsert_entity(
            canonical_name=f"{norm['principal_type']}-{norm['principal_id'][:8]}",
            entity_type="cloud-principal",
            source_id=norm["source_reference"] or "entra-oauth",
            provider="azure",
            tenant_id=norm["tenant_id"],
            account_scope_id=norm["tenant_id"],
            native_id=norm["principal_id"],
            raw_native_id=norm["principal_id"],
            entity_subtype=sub,
        )

    # 2. Resolve Resource Entity
    r_id = resource_sp_entity_id
    if not r_id:
        api_info = WELL_KNOWN_RESOURCE_APIS.get(norm["resource_sp_id"], {})
        r_name = api_info.get("name") or f"ResourceAPI-{norm['resource_sp_id'][:8]}"
        r_id, _ = graph_db.upsert_entity(
            canonical_name=r_name,
            entity_type="cloud-principal",
            source_id=norm["source_reference"] or "entra-oauth",
            provider="azure",
            tenant_id=norm["tenant_id"],
            account_scope_id=norm["tenant_id"],
            native_id=norm["resource_sp_id"],
            raw_native_id=norm["resource_sp_id"],
            entity_subtype="service-principal",
        )

    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    existing = conn.execute(
        "SELECT * FROM app_role_assignments WHERE tenant_id = ? AND assignment_native_id = ?",
        (norm["tenant_id"], norm["assignment_native_id"]),
    ).fetchone()

    record_id = existing["id"] if existing else f"approle--{norm['tenant_id'][:8]}-{norm['assignment_native_id'][:12]}"
    created_at = existing["created_at"] if existing else now_iso

    conn.execute(
        """
        INSERT INTO app_role_assignments (
            id, assignment_native_id, tenant_id, principal_id, resource_sp_id,
            app_role_id, role_name, principal_type, is_high_privilege,
            source_reference, observed_at, collected_at, attributes_json,
            created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(tenant_id, assignment_native_id) DO UPDATE SET
            principal_id = excluded.principal_id,
            resource_sp_id = excluded.resource_sp_id,
            app_role_id = excluded.app_role_id,
            role_name = excluded.role_name,
            principal_type = excluded.principal_type,
            is_high_privilege = excluded.is_high_privilege,
            source_reference = excluded.source_reference,
            observed_at = COALESCE(excluded.observed_at, app_role_assignments.observed_at),
            collected_at = excluded.collected_at,
            attributes_json = excluded.attributes_json,
            updated_at = excluded.updated_at
        """,
        (
            record_id,
            norm["assignment_native_id"],
            norm["tenant_id"],
            p_id,
            r_id,
            norm["app_role_id"],
            norm["role_name"],
            norm["principal_type"],
            1 if norm["is_high_privilege"] else 0,
            norm["source_reference"],
            norm["observed_at"],
            norm["collected_at"],
            json.dumps(norm["attributes"]),
            created_at,
            now_iso,
        ),
    )

    ev_snippet = (
        f"AppRoleAssignment '{norm['assignment_native_id']}': role='{norm['role_name'] or norm['app_role_id']}' "
        f"granted to principal {norm['principal_id']} on resource {norm['resource_sp_id']}"
    )

    # Upsert policy entity for the app role assignment
    role_pol_id, _ = graph_db.upsert_entity(
        canonical_name=f"AppRole-{norm['role_name'] or norm['app_role_id'][:8]}",
        entity_type="cloud-policy",
        source_id=norm["source_reference"] or "entra-oauth",
        provider="azure",
        tenant_id=norm["tenant_id"],
        account_scope_id=norm["tenant_id"],
        native_id=f"approle--{norm['tenant_id'][:8]}-{norm['assignment_native_id']}",
        raw_native_id=norm["assignment_native_id"],
        entity_subtype="app-role-assignment",
    )

    # Policy GRANTS_PERMISSION_ON resource SP
    r_row = conn.execute("SELECT tenant_id FROM cloud_metadata WHERE entity_id = ?", (r_id,)).fetchone()
    r_tenant = r_row["tenant_id"] if r_row else norm["tenant_id"]
    is_cross_r = bool(r_tenant and r_tenant not in ("UNSCOPED", "GLOBAL", norm["tenant_id"]))

    rel_attrs_r = {
        "app_role_id": norm["app_role_id"],
        "role_name": norm["role_name"],
        "is_high_privilege": norm["is_high_privilege"],
        "assignment_native_id": norm["assignment_native_id"],
    }
    if is_cross_r:
        rel_attrs_r["cross_tenant"] = True
        rel_attrs_r["cross_account"] = True
        rel_attrs_r["cross_scope"] = True

    graph_db.upsert_relationship(
        source_id=role_pol_id,
        relationship_type="GRANTS_PERMISSION_ON",
        target_id=r_id,
        evidence_source_id=norm["source_reference"] or "entra-oauth",
        evidence_snippet=ev_snippet,
        relationship_attributes=rel_attrs_r,
        cross_account=is_cross_r,
        observed_at=norm["observed_at"],
        collected_at=norm["collected_at"],
    )

    # Policy ATTACHED_TO principal (service principal or user)
    p_row = conn.execute("SELECT tenant_id FROM cloud_metadata WHERE entity_id = ?", (p_id,)).fetchone()
    p_tenant = p_row["tenant_id"] if p_row else norm["tenant_id"]
    is_cross_p = bool(p_tenant and p_tenant not in ("UNSCOPED", "GLOBAL", norm["tenant_id"]))

    rel_attrs_p = {
        "app_role_id": norm["app_role_id"],
        "role_name": norm["role_name"],
        "is_high_privilege": norm["is_high_privilege"],
        "assignment_native_id": norm["assignment_native_id"],
    }
    if is_cross_p:
        rel_attrs_p["cross_tenant"] = True
        rel_attrs_p["cross_account"] = True
        rel_attrs_p["cross_scope"] = True

    graph_db.upsert_relationship(
        source_id=role_pol_id,
        relationship_type="ATTACHED_TO",
        target_id=p_id,
        evidence_source_id=norm["source_reference"] or "entra-oauth",
        evidence_snippet=ev_snippet,
        relationship_attributes=rel_attrs_p,
        cross_account=is_cross_p,
        observed_at=norm["observed_at"],
        collected_at=norm["collected_at"],
    )

    return AppRoleAssignment(
        id=record_id,
        assignment_native_id=norm["assignment_native_id"],
        tenant_id=norm["tenant_id"],
        principal_id=p_id,
        resource_sp_id=r_id,
        app_role_id=norm["app_role_id"],
        role_name=norm["role_name"],
        principal_type=norm["principal_type"],
        is_high_privilege=norm["is_high_privilege"],
        source_reference=norm["source_reference"],
        observed_at=norm["observed_at"],
        collected_at=norm["collected_at"],
        attributes=norm["attributes"],
        created_at=created_at,
        updated_at=now_iso,
    )


def sync_federated_identity_credential(
    graph_db: Any,
    cred_record: Dict[str, Any],
    *,
    tenant_id: Optional[str] = None,
    app_entity_id: Optional[str] = None,
) -> FederatedIdentityCredential:
    """
    Persist workload identity federation credential in the database and synchronize
    CAN_ASSUME trust relationship from external identity provider to application registration.
    """
    norm = normalize_federated_credential(cred_record, tenant_id=tenant_id)
    conn = graph_db.conn

    # 1. Resolve Application Entity
    a_id = app_entity_id
    if not a_id:
        a_id, _ = graph_db.upsert_entity(
            canonical_name=f"AppRegistration-{norm['app_object_id'][:8]}",
            entity_type="cloud-principal",
            source_id=norm["source_reference"] or "entra-oauth",
            provider="azure",
            tenant_id=norm["tenant_id"],
            account_scope_id=norm["tenant_id"],
            native_id=norm["app_object_id"],
            raw_native_id=norm["app_object_id"],
            entity_subtype="oauth-application",
        )

    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    existing = conn.execute(
        "SELECT * FROM federated_identity_credentials WHERE app_object_id = ? AND credential_name = ?",
        (a_id, norm["credential_name"]),
    ).fetchone()

    record_id = existing["id"] if existing else f"fedcred--{norm['tenant_id'][:8]}-{norm['credential_name'][:12]}"
    created_at = existing["created_at"] if existing else now_iso

    conn.execute(
        """
        INSERT INTO federated_identity_credentials (
            id, tenant_id, app_object_id, credential_name, issuer, subject,
            audiences_json, source_reference, observed_at, collected_at,
            attributes_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(app_object_id, credential_name) DO UPDATE SET
            tenant_id = excluded.tenant_id,
            issuer = excluded.issuer,
            subject = excluded.subject,
            audiences_json = excluded.audiences_json,
            source_reference = excluded.source_reference,
            observed_at = COALESCE(excluded.observed_at, federated_identity_credentials.observed_at),
            collected_at = excluded.collected_at,
            attributes_json = excluded.attributes_json
        """,
        (
            record_id,
            norm["tenant_id"],
            a_id,
            norm["credential_name"],
            norm["issuer"],
            norm["subject"],
            json.dumps(norm["audiences"]),
            norm["source_reference"],
            norm["observed_at"],
            norm["collected_at"],
            json.dumps(norm["attributes"]),
            created_at,
        ),
    )

    # Resolve External IdP Entity
    idp_name = norm["issuer"].replace("https://", "").replace("http://", "").rstrip("/")
    idp_id, _ = graph_db.upsert_entity(
        canonical_name=f"IdP-{idp_name}",
        entity_type="cloud-principal",
        source_id=norm["source_reference"] or "entra-oauth",
        provider="azure",
        tenant_id="GLOBAL",
        account_scope_id="GLOBAL",
        native_id=norm["issuer"],
        raw_native_id=norm["issuer"],
        entity_subtype="external-identity-provider",
    )

    ev_snippet = (
        f"Workload identity federation credential '{norm['credential_name']}': "
        f"issuer='{norm['issuer']}', subject='{norm['subject']}', audiences={norm['audiences']}"
    )

    graph_db.upsert_relationship(
        source_id=idp_id,
        relationship_type="CAN_ASSUME",
        target_id=a_id,
        evidence_source_id=norm["source_reference"] or "entra-oauth",
        evidence_snippet=ev_snippet,
        relationship_attributes={
            "credential_name": norm["credential_name"],
            "issuer": norm["issuer"],
            "subject": norm["subject"],
            "audiences": norm["audiences"],
            "is_federated_workload": True,
            "cross_tenant": True,
            "cross_account": True,
            "cross_scope": True,
        },
        cross_account=True,
        observed_at=norm["observed_at"],
        collected_at=norm["collected_at"],
    )

    return FederatedIdentityCredential(
        id=record_id,
        tenant_id=norm["tenant_id"],
        app_object_id=a_id,
        credential_name=norm["credential_name"],
        issuer=norm["issuer"],
        subject=norm["subject"],
        audiences=norm["audiences"],
        source_reference=norm["source_reference"],
        observed_at=norm["observed_at"],
        collected_at=norm["collected_at"],
        attributes=norm["attributes"],
        created_at=created_at,
    )


# =============================================================================
# Risk Analysis Engine (10 Risk Vectors)
# =============================================================================

def analyze_entra_oauth_risk(
    graph_db: Any,
    entity_id_or_native_id: str,
    *,
    reference_time: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    """
    Deterministic risk analysis covering 10 distinct Entra OAuth & consent risk vectors:
      1. Tenant-wide high-privilege delegated grants (AllPrincipals with high-priv scopes)
      2. Broad delegated scopes (User consent with excessive data permissions)
      3. Sensitive Graph app permissions (AppRoleAssignment for directory/role/app management)
      4. Unexpected third-party applications with high privileges
      5. Multi-permission accumulation on a single principal
      6. Federated credential risks (wildcard subject, permissive claims)
      7. Grant modifications / scope expansions over time
      8. Missing provenance or untrusted export telemetry
      9. Inconsistent consent configurations
      10. Unresolved / suspicious custom app roles
    Strictly distinguishes authorization configuration from observed runtime token activity.
    """
    ref_dt = reference_time or dt.datetime.now(dt.timezone.utc)
    ref_iso = ref_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    ent = graph_db.find_entity(entity_id_or_native_id)
    if not ent:
        ent_cols = {r[1] for r in graph_db.conn.execute("PRAGMA table_info(entities)").fetchall()}
        if "native_id" in ent_cols:
            row = graph_db.conn.execute("SELECT * FROM entities WHERE native_id = ?", (entity_id_or_native_id,)).fetchone()
            ent = dict(row) if row else None
    if not ent:
        return {
            "entity_id": entity_id_or_native_id,
            "has_grants": False,
            "delegated_grants": [],
            "app_role_assignments": [],
            "federated_credentials": [],
            "risk_findings": [],
            "risk_score": 0.0,
            "highest_severity": "INFO",
            "evaluated_at": ref_iso,
        }

    eid = ent["id"]
    conn = graph_db.conn
    conn.row_factory = sqlite3.Row

    # Check if v10 oauth tables exist in this database
    existing_tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    if "oauth_permission_grants" not in existing_tables:
        return {
            "entity_id": eid,
            "has_grants": False,
            "delegated_grants": [],
            "app_role_assignments": [],
            "federated_credentials": [],
            "risk_findings": [],
            "risk_score": 0.0,
            "highest_severity": "INFO",
            "evaluated_at": ref_iso,
        }

    # Query delegated grants where entity is client or principal
    # Apply temporal filter: observed_at <= ref_iso (or collected_at <= ref_iso)
    grants_rows = conn.execute(
        """
        SELECT * FROM oauth_permission_grants
        WHERE (client_sp_id = ? OR principal_id = ? OR resource_sp_id = ?)
          AND (observed_at IS NULL OR observed_at <= ?)
          AND collected_at <= ?
        ORDER BY created_at DESC
        """,
        (eid, eid, eid, ref_iso, ref_iso),
    ).fetchall()

    delegated_grants = [dict(r) for r in grants_rows]

    # Query app role assignments where entity is principal or resource
    role_rows = conn.execute(
        """
        SELECT * FROM app_role_assignments
        WHERE (principal_id = ? OR resource_sp_id = ?)
          AND (observed_at IS NULL OR observed_at <= ?)
          AND collected_at <= ?
        ORDER BY created_at DESC
        """,
        (eid, eid, ref_iso, ref_iso),
    ).fetchall()

    app_roles = [dict(r) for r in role_rows]

    # Query federated credentials where entity is app
    fed_rows = conn.execute(
        """
        SELECT * FROM federated_identity_credentials
        WHERE app_object_id = ?
          AND (observed_at IS NULL OR observed_at <= ?)
          AND collected_at <= ?
        ORDER BY created_at DESC
        """,
        (eid, ref_iso, ref_iso),
    ).fetchall()

    fed_creds = [dict(r) for r in fed_rows]

    risk_findings: List[OAuthRiskFinding] = []

    # 1. Vector 1: Tenant-wide High-Privilege Grants
    for g in delegated_grants:
        if g["client_sp_id"] == eid and g["consent_type"] == "AllPrincipals" and g["is_high_privilege"]:
            scopes = g["scope_string"].split()
            hp_scopes = [s for s in scopes if is_high_privilege_permission(s, "delegated")]
            risk_findings.append(
                OAuthRiskFinding(
                    risk_id=f"RISK-TENANT-WIDE-HIGH-PRIV-{g['grant_native_id'][:8]}",
                    severity="CRITICAL" if any(HIGH_PRIVILEGE_PERMISSIONS.get(s, {}).get("delegated_severity") == "CRITICAL" for s in hp_scopes) else "HIGH",
                    category="TENANT_WIDE_HIGH_PRIVILEGE",
                    entity_id=eid,
                    description=(
                        f"Tenant-wide administrator consent granted to application for high-privilege scopes: {', '.join(hp_scopes)}. "
                        "All users in the tenant can be impersonated without individual consent."
                    ),
                    evidence={
                        "grant_native_id": g["grant_native_id"],
                        "consent_type": g["consent_type"],
                        "high_privilege_scopes": hp_scopes,
                        "resource_sp_id": g["resource_sp_id"],
                    },
                )
            )

    # 2. Vector 2: Broad Delegated Scopes on User Consent
    for g in delegated_grants:
        if g["consent_type"] == "Principal":
            scopes = g["scope_string"].split()
            sensitive = [s for s in scopes if is_high_privilege_permission(s, "delegated")]
            if sensitive:
                risk_findings.append(
                    OAuthRiskFinding(
                        risk_id=f"RISK-BROAD-DELEGATED-{g['grant_native_id'][:8]}",
                        severity="HIGH" if any(HIGH_PRIVILEGE_PERMISSIONS.get(s, {}).get("delegated_severity") in ("CRITICAL", "HIGH") for s in sensitive) else "MEDIUM",
                        category="BROAD_DELEGATED_SCOPE",
                        entity_id=eid,
                        description=(
                            f"User granted delegated access to sensitive permissions: {', '.join(sensitive)}. "
                            "May facilitate data exfiltration or credential access in the user context."
                        ),
                        evidence={
                            "grant_native_id": g["grant_native_id"],
                            "principal_id": g["principal_id"],
                            "sensitive_scopes": sensitive,
                        },
                    )
                )

    # 3. Vector 3: Sensitive Graph Application Permissions
    for r in app_roles:
        if r["principal_id"] == eid and r["is_high_privilege"]:
            rname = r["role_name"] or r["app_role_id"]
            spec = HIGH_PRIVILEGE_PERMISSIONS.get(rname) or WELL_KNOWN_GRAPH_APP_ROLES.get(r["app_role_id"], {})
            sev = spec.get("app_severity") or spec.get("severity") or "CRITICAL"
            cat = spec.get("category", "SENSITIVE_GRAPH_PERMISSION")
            risk_findings.append(
                OAuthRiskFinding(
                    risk_id=f"RISK-HIGH-PRIV-APP-ROLE-{r['assignment_native_id'][:8]}",
                    severity=sev,
                    category=cat,
                    entity_id=eid,
                    description=(
                        f"Application has been assigned high-privilege role '{rname}' on resource {r['resource_sp_id']}. "
                        "Allows app to access tenant data without signed-in user."
                    ),
                    evidence={
                        "assignment_native_id": r["assignment_native_id"],
                        "app_role_id": r["app_role_id"],
                        "role_name": rname,
                        "resource_sp_id": r["resource_sp_id"],
                    },
                )
            )

    # 4. Vector 4: Unexpected Third-Party App with High Privileges
    ent_attrs = json.loads(ent.get("attributes_json") or "{}") if isinstance(ent.get("attributes_json"), str) else (ent.get("attributes") or {})
    publisher = ent_attrs.get("publisher_domain") or ent_attrs.get("publisher") or ""
    is_third_party = bool(publisher and "microsoft.com" not in publisher.lower())
    if is_third_party:
        has_hp = any(g["is_high_privilege"] for g in delegated_grants if g["client_sp_id"] == eid) or any(r["is_high_privilege"] for r in app_roles if r["principal_id"] == eid)
        if has_hp:
            risk_findings.append(
                OAuthRiskFinding(
                    risk_id=f"RISK-THIRD-PARTY-HIGH-PRIV-{eid[:8]}",
                    severity="HIGH",
                    category="UNEXPECTED_THIRD_PARTY_APP",
                    entity_id=eid,
                    description=(
                        f"Third-party multi-tenant application from publisher '{publisher}' holds elevated tenant permissions. "
                        "Posits supply-chain and consent-phishing exposure."
                    ),
                    evidence={
                        "publisher": publisher,
                        "delegated_grant_count": len(delegated_grants),
                        "app_role_count": len(app_roles),
                    },
                )
            )

    # 5. Vector 5: Multi-Permission Accumulation
    total_distinct_scopes: Set[str] = set()
    for g in delegated_grants:
        if g["client_sp_id"] == eid:
            total_distinct_scopes.update(g["scope_string"].split())
    roles_held = [r for r in app_roles if r["principal_id"] == eid]
    if len(total_distinct_scopes) >= 5 or (len(total_distinct_scopes) >= 3 and len(roles_held) >= 2):
        risk_findings.append(
            OAuthRiskFinding(
                risk_id=f"RISK-PERMISSION-ACCUMULATION-{eid[:8]}",
                severity="MEDIUM",
                category="PERMISSION_ACCUMULATION",
                entity_id=eid,
                description=(
                    f"Application has accumulated {len(total_distinct_scopes)} distinct delegated scopes and {len(roles_held)} application roles. "
                    "Violates principle of least privilege."
                ),
                evidence={
                    "total_distinct_scopes": sorted(list(total_distinct_scopes)),
                    "app_roles_count": len(roles_held),
                },
            )
        )

    # 6. Vector 6: Federated Credential Risks
    for fc in fed_creds:
        sub = fc["subject"]
        if "*" in sub or sub in ("", "repo:*", "branch:*"):
            risk_findings.append(
                OAuthRiskFinding(
                    risk_id=f"RISK-FEDERATED-WILDCARD-{fc['id'][:8]}",
                    severity="CRITICAL",
                    category="FEDERATED_CREDENTIAL_RISK",
                    entity_id=eid,
                    description=(
                        f"Workload identity federation credential '{fc['credential_name']}' specifies wildcard or unconstrained subject '{sub}'. "
                        "Allows arbitrary external workflows from issuer to assume this identity."
                    ),
                    evidence={
                        "credential_name": fc["credential_name"],
                        "issuer": fc["issuer"],
                        "subject": sub,
                    },
                )
            )

    # 7. Vector 7: Grant Modifications / Scope Expansions Over Time
    for g in delegated_grants:
        g_attrs = json.loads(g["attributes_json"] or "{}") if isinstance(g.get("attributes_json"), str) else (g.get("attributes") or {})
        history = g_attrs.get("scope_history", [])
        if history:
            risk_findings.append(
                OAuthRiskFinding(
                    risk_id=f"RISK-GRANT-MODIFICATION-{g['grant_native_id'][:8]}",
                    severity="MEDIUM",
                    category="GRANT_MODIFICATION",
                    entity_id=eid,
                    description=(
                        f"Delegated grant '{g['grant_native_id']}' has been modified {len(history)} times. "
                        "Possible silent permission creep or post-consent scope expansion."
                    ),
                    evidence={
                        "grant_native_id": g["grant_native_id"],
                        "modification_history": history,
                        "current_scopes": g["scope_string"],
                    },
                )
            )

    # 8. Vector 8: Missing Provenance / Untrusted Telemetry
    for g in delegated_grants:
        if not g.get("observed_at"):
            risk_findings.append(
                OAuthRiskFinding(
                    risk_id=f"RISK-UNKNOWN-PROVENANCE-{g['grant_native_id'][:8]}",
                    severity="LOW",
                    category="MISSING_PROVENANCE",
                    entity_id=eid,
                    description=(
                        f"Grant '{g['grant_native_id']}' lacks independent observation timestamp (`observed_at` is NULL). "
                        "Timestamp provenance cannot be independently verified."
                    ),
                    evidence={"grant_native_id": g["grant_native_id"]},
                )
            )

    # 9. Vector 9: Inconsistent Consent Configurations
    for g in delegated_grants:
        if g["consent_type"] == "Principal" and not g.get("principal_id"):
            risk_findings.append(
                OAuthRiskFinding(
                    risk_id=f"RISK-INCONSISTENT-CONSENT-{g['grant_native_id'][:8]}",
                    severity="HIGH",
                    category="INCONSISTENT_CONSENT",
                    entity_id=eid,
                    description=f"Grant '{g['grant_native_id']}' has consentType 'Principal' but missing principal_id.",
                    evidence={"grant_native_id": g["grant_native_id"]},
                )
            )

    # 10. Vector 10: Unresolved Custom App Roles
    for r in app_roles:
        if r["principal_id"] == eid and r["role_name"] is None:
            risk_findings.append(
                OAuthRiskFinding(
                    risk_id=f"RISK-UNRESOLVED-APP-ROLE-{r['assignment_native_id'][:8]}",
                    severity="LOW",
                    category="SUSPICIOUS_APP_ROLE",
                    entity_id=eid,
                    description=(
                        f"Application assigned unrecognized role GUID '{r['app_role_id']}' on resource {r['resource_sp_id']}. "
                        "Role definition is not cataloged in standard Microsoft Graph registry."
                    ),
                    evidence={
                        "assignment_native_id": r["assignment_native_id"],
                        "app_role_id": r["app_role_id"],
                    },
                )
            )

    # Calculate overall risk score
    severity_weights = {"CRITICAL": 1.0, "HIGH": 0.75, "MEDIUM": 0.5, "LOW": 0.25, "INFO": 0.0}
    highest_sev = "INFO"
    score = 0.0
    for f in risk_findings:
        w = severity_weights.get(f.severity, 0.0)
        score = max(score, w)
        if f.severity == "CRITICAL":
            highest_sev = "CRITICAL"
        elif f.severity == "HIGH" and highest_sev != "CRITICAL":
            highest_sev = "HIGH"
        elif f.severity == "MEDIUM" and highest_sev not in ("CRITICAL", "HIGH"):
            highest_sev = "MEDIUM"
        elif f.severity == "LOW" and highest_sev not in ("CRITICAL", "HIGH", "MEDIUM"):
            highest_sev = "LOW"

    return {
        "entity_id": eid,
        "has_grants": len(delegated_grants) > 0 or len(app_roles) > 0 or len(fed_creds) > 0,
        "delegated_grants": delegated_grants,
        "app_role_assignments": app_roles,
        "federated_credentials": fed_creds,
        "risk_findings": [asdict(f) for f in risk_findings],
        "risk_score": score,
        "highest_severity": highest_sev,
        "evaluated_at": ref_iso,
    }


def get_entra_oauth_analysis(
    graph_db: Any,
    entity_id_or_native_id: str,
    *,
    reference_time: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    """
    Public API to retrieve full Entra OAuth permissions, app role assignments,
    federated identity credentials, and risk analysis for an entity.
    """
    return analyze_entra_oauth_risk(graph_db, entity_id_or_native_id, reference_time=reference_time)
