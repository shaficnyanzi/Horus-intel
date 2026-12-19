"""
CloudSentinel — Kubernetes Security Intelligence, RBAC, Workload Identity & Audit Engine
=======================================================================================
Deterministic ingestion, normalization, and bounded attack-path correlation for:

1. Kubernetes RBAC & Workload Resources (`ServiceAccount`, `Pod`, `Secret`,
   `Role`, `ClusterRole`, `RoleBinding`, `ClusterRoleBinding`).
2. Cross-Cloud Workload Identity Federation Bridges:
   - AWS EKS IRSA (`eks.amazonaws.com/role-arn`)
   - GCP GKE Workload Identity (`iam.gke.io/gcp-service-account`)
   - Azure AKS Workload Identity (`azure.workload.identity/client-id`)
3. Kubernetes API Server Audit Logs (`audit.k8s.io/v1` Event / EventList),
   including `pods/exec`, `secrets` reads, `impersonate` calls, RBAC mutations,
   and automatic `sourceIPs` indicator correlation against ThreatBook / CTI feeds.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

from cti.models import now_utc_iso
from cti.scoring import parse_and_validate_timestamp
from cti.temporal import (
    TemporalEligibilityStatus,
    evaluate_path_temporal_eligibility,
    parse_as_of_timestamp,
)


DANGEROUS_RBAC_VERBS = frozenset({"*", "escalate", "bind", "impersonate"})
SENSITIVE_RBAC_RESOURCES = frozenset({
    "*",
    "secrets",
    "pods/exec",
    "pods/attach",
    "pods/portforward",
    "clusterroles",
    "clusterrolebindings",
    "roles",
    "rolebindings",
    "serviceaccounts/token",
    "nodes/proxy",
    "daemonsets",
    "deployments",
    "pods",
})

K8S_TRAVERSABLE_REL_TYPES = frozenset({
    "CAN_ASSUME",
    "ASSIGNED_ROLE",
    "GRANTS_PERMISSION_ON",
    "BELONGS_TO_SCOPE",
    "ASSUMED_IDENTITY",
    "INVOKED_CONTROL_PLANE",
    "ACCESSED_RESOURCE",
})

_SA_USERNAME_RE = re.compile(r"^system:serviceaccount:([^:]+):([^:]+)$")
_AWS_ACCOUNT_FROM_ARN_RE = re.compile(r"^arn:aws(?:-[a-z]+)?:iam::(\d{12}):role/.+$")


def _normalize_utc_ts(raw_ts: Optional[str]) -> str:
    if raw_ts is None or not str(raw_ts).strip():
        return now_utc_iso()
    res = parse_and_validate_timestamp(str(raw_ts).strip())
    if res.get("is_valid") and res.get("normalized_utc"):
        return str(res["normalized_utc"])
    return now_utc_iso()


def _parse_json_safe(raw: Any) -> Dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            obj = json.loads(raw)
            return obj if isinstance(obj, dict) else {}
        except (json.JSONDecodeError, TypeError, ValueError):
            return {}
    return {}


def _ensure_k8s_source(graph_db: Any, source_id: str) -> None:
    if not graph_db.conn.execute("SELECT id FROM sources WHERE id = ?", (source_id,)).fetchone():
        graph_db.register_source(
            source_id=source_id,
            name="Kubernetes Security & Audit Telemetry",
            admiralty_reliability="B",
            source_type="cloud-telemetry",
            url="https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/",
            reliability_rationale="Kubernetes API server audit logs and cluster RBAC/workload manifests.",
        )


def _k8s_native_id(cluster: str, kind: str, name: str, namespace: Optional[str] = None) -> str:
    c = (cluster or "default-cluster").strip()
    k = kind.lower()
    if namespace:
        return f"k8s://{c}/ns/{namespace}/{k}/{name}"
    return f"k8s://{c}/{k}/{name}"


def _analyze_rbac_rules(rules: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Identify high-risk Kubernetes RBAC rule capabilities deterministically."""
    dangerous_findings: List[Dict[str, Any]] = []
    has_wildcard = False
    has_escalation_verb = False
    has_secret_access = False
    has_pod_exec = False
    has_token_mint = False

    for rule in rules or []:
        if not isinstance(rule, dict):
            continue
        verbs = {str(v).lower() for v in (rule.get("verbs") or [])}
        resources = {str(r).lower() for r in (rule.get("resources") or [])}

        if "*" in verbs or "*" in resources:
            has_wildcard = True
            dangerous_findings.append({"reason": "WILDCARD_RBAC", "verbs": sorted(verbs), "resources": sorted(resources)})

        esc_verbs = verbs & {"escalate", "bind", "impersonate"}
        if esc_verbs:
            has_escalation_verb = True
            dangerous_findings.append({"reason": "PRIVILEGE_ESCALATION_VERB", "verbs": sorted(esc_verbs), "resources": sorted(resources)})

        if ("secrets" in resources or "*" in resources) and (verbs & {"get", "list", "watch", "*"}):
            has_secret_access = True
            dangerous_findings.append({"reason": "SECRET_READ_ACCESS", "verbs": sorted(verbs), "resources": sorted(resources)})

        if ("pods/exec" in resources or "pods/attach" in resources or "pods/*" in resources) and (verbs & {"create", "get", "*"}):
            has_pod_exec = True
            dangerous_findings.append({"reason": "POD_EXEC_ACCESS", "verbs": sorted(verbs), "resources": sorted(resources)})

        if "serviceaccounts/token" in resources and (verbs & {"create", "*"}):
            has_token_mint = True
            dangerous_findings.append({"reason": "SA_TOKEN_MINT", "verbs": sorted(verbs), "resources": sorted(resources)})

    return {
        "is_privileged": bool(dangerous_findings),
        "has_wildcard": has_wildcard,
        "has_escalation_verb": has_escalation_verb,
        "has_secret_access": has_secret_access,
        "has_pod_exec": has_pod_exec,
        "has_token_mint": has_token_mint,
        "findings": dangerous_findings,
    }


def _extract_pod_escape_flags(pod_spec: Dict[str, Any]) -> Dict[str, Any]:
    """Inspect a Pod/Workload spec for host escape vectors."""
    host_pid = bool(pod_spec.get("hostPID"))
    host_ipc = bool(pod_spec.get("hostIPC"))
    host_network = bool(pod_spec.get("hostNetwork"))
    privileged_containers: List[str] = []
    dangerous_mounts: List[str] = []

    for c in pod_spec.get("containers") or []:
        if not isinstance(c, dict):
            continue
        sc = c.get("securityContext") or {}
        if sc.get("privileged"):
            privileged_containers.append(str(c.get("name") or "container"))
        caps = ((sc.get("capabilities") or {}).get("add")) or []
        if any(str(cap).upper() in ("SYS_ADMIN", "SYS_PTRACE", "ALL") for cap in caps):
            privileged_containers.append(str(c.get("name") or "container"))

    for vol in pod_spec.get("volumes") or []:
        if not isinstance(vol, dict):
            continue
        hp = (vol.get("hostPath") or {}).get("path")
        if hp and hp in ("/", "/var/run/docker.sock", "/run/containerd/containerd.sock", "/etc", "/root"):
            dangerous_mounts.append(str(hp))

    return {
        "is_escape_capable": bool(privileged_containers or host_pid or host_ipc or host_network or dangerous_mounts),
        "privileged_containers": sorted(set(privileged_containers)),
        "host_pid": host_pid,
        "host_ipc": host_ipc,
        "host_network": host_network,
        "dangerous_host_paths": sorted(set(dangerous_mounts)),
    }


def _flatten_k8s_objects(payload: Any) -> List[Dict[str, Any]]:
    if isinstance(payload, str):
        payload = json.loads(payload)
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if not isinstance(payload, dict):
        return []
    if isinstance(payload.get("items"), list):
        return [x for x in payload["items"] if isinstance(x, dict)]
    if payload.get("kind") and isinstance(payload.get("metadata"), dict):
        return [payload]

    # Snapshot bundle keys: serviceAccounts, roles, clusterRoles, roleBindings, clusterRoleBindings, pods, secrets
    collected: List[Dict[str, Any]] = []
    kind_defaults = {
        "serviceAccounts": "ServiceAccount",
        "roles": "Role",
        "clusterRoles": "ClusterRole",
        "roleBindings": "RoleBinding",
        "clusterRoleBindings": "ClusterRoleBinding",
        "pods": "Pod",
        "secrets": "Secret",
        "nodes": "Node",
    }
    for key, default_kind in kind_defaults.items():
        if isinstance(payload.get(key), list):
            for obj in payload[key]:
                if isinstance(obj, dict):
                    item = dict(obj)
                    item.setdefault("kind", default_kind)
                    collected.append(item)
    return collected


def _upsert_cluster_and_ns(
    graph_db: Any,
    cluster_name: str,
    namespace: Optional[str],
    provider_platform: Optional[str],
    source_id: str,
    obs_ts: str,
) -> Tuple[str, Optional[str]]:
    cluster_nid = f"k8s://{cluster_name}"
    cluster_id, _ = graph_db.upsert_entity(
        canonical_name=cluster_name,
        entity_type="cloud-resource",
        source_id=source_id,
        provider="kubernetes",
        account_scope_id=cluster_name,
        native_id=cluster_nid,
        raw_native_id=cluster_nid,
        entity_subtype="container-cluster",
        observed_at=obs_ts,
        attributes={"platform": provider_platform or "kubernetes"},
    )
    ns_id: Optional[str] = None
    if namespace:
        ns_nid = _k8s_native_id(cluster_name, "namespace", namespace)
        ns_id, _ = graph_db.upsert_entity(
            canonical_name=f"{cluster_name}/{namespace}",
            entity_type="cloud-resource",
            source_id=source_id,
            provider="kubernetes",
            account_scope_id=cluster_name,
            native_id=ns_nid,
            raw_native_id=ns_nid,
            entity_subtype="k8s-namespace",
            observed_at=obs_ts,
        )
        graph_db.upsert_relationship(
            source_id=ns_id,
            relationship_type="BELONGS_TO_SCOPE",
            target_id=cluster_id,
            evidence_source_id=source_id,
            epistemic_claim="CONFIGURED",
            evidence_snippet=f"Kubernetes namespace '{namespace}' belongs to cluster '{cluster_name}'.",
            observed_at=obs_ts,
            source_reference=f"k8s_scope:{ns_nid}",
        )
    return cluster_id, ns_id


def _link_workload_identity(
    graph_db: Any,
    *,
    sa_entity_id: str,
    sa_name: str,
    annotations: Dict[str, Any],
    source_id: str,
    obs_ts: str,
) -> Optional[Dict[str, str]]:
    """Bridge annotated K8s ServiceAccounts to AWS IAM Roles, GCP SAs, or Azure Managed Identities."""
    eks_role = annotations.get("eks.amazonaws.com/role-arn")
    gke_sa = annotations.get("iam.gke.io/gcp-service-account")
    aks_cid = annotations.get("azure.workload.identity/client-id")

    if eks_role:
        role_arn = str(eks_role).strip()
        m = _AWS_ACCOUNT_FROM_ARN_RE.match(role_arn)
        aws_acct = m.group(1) if m else "UNSCOPED"
        aws_id, _ = graph_db.upsert_entity(
            canonical_name=role_arn.rsplit("/", 1)[-1],
            entity_type="cloud-principal",
            source_id=source_id,
            provider="aws",
            account_scope_id=aws_acct,
            native_id=role_arn,
            raw_native_id=role_arn,
            entity_subtype="iam-role",
            observed_at=obs_ts,
        )
        graph_db.upsert_relationship(
            source_id=sa_entity_id,
            relationship_type="CAN_ASSUME",
            target_id=aws_id,
            evidence_source_id=source_id,
            epistemic_claim="CONFIGURED",
            evidence_snippet=f"EKS IRSA annotation on K8s ServiceAccount '{sa_name}' binds to AWS IAM Role '{role_arn}'.",
            observed_at=obs_ts,
            source_reference=f"k8s_irsa:{sa_entity_id}:{role_arn}",
            cross_account=True,
            relationship_attributes={"cross_cloud": True, "bridge_type": "EKS_IRSA", "target_role_arn": role_arn},
        )
        return {"platform": "eks-irsa", "target_id": aws_id, "target_native_id": role_arn}

    if gke_sa:
        gcp_email = str(gke_sa).strip().lower()
        proj = "UNSCOPED"
        if "@" in gcp_email and ".iam.gserviceaccount.com" in gcp_email:
            proj = gcp_email.split("@", 1)[1].split(".iam.gserviceaccount.com")[0]
        gcp_id, _ = graph_db.upsert_entity(
            canonical_name=gcp_email,
            entity_type="cloud-principal",
            source_id=source_id,
            provider="gcp",
            account_scope_id=proj,
            native_id=gcp_email,
            raw_native_id=gcp_email,
            entity_subtype="service-account",
            observed_at=obs_ts,
        )
        graph_db.upsert_relationship(
            source_id=sa_entity_id,
            relationship_type="CAN_ASSUME",
            target_id=gcp_id,
            evidence_source_id=source_id,
            epistemic_claim="CONFIGURED",
            evidence_snippet=f"GKE Workload Identity annotation on '{sa_name}' binds to GCP Service Account '{gcp_email}'.",
            observed_at=obs_ts,
            source_reference=f"k8s_gke_wi:{sa_entity_id}:{gcp_email}",
            cross_account=True,
            relationship_attributes={"cross_cloud": True, "bridge_type": "GKE_WORKLOAD_IDENTITY", "target_sa": gcp_email},
        )
        return {"platform": "gke-workload-identity", "target_id": gcp_id, "target_native_id": gcp_email}

    if aks_cid:
        client_id = str(aks_cid).strip()
        azure_id, _ = graph_db.upsert_entity(
            canonical_name=f"AKS-MI-{client_id[:12]}",
            entity_type="cloud-principal",
            source_id=source_id,
            provider="azure",
            account_scope_id=str(annotations.get("azure.workload.identity/tenant-id") or "UNSCOPED"),
            native_id=client_id,
            raw_native_id=client_id,
            entity_subtype="managed-identity",
            observed_at=obs_ts,
        )
        graph_db.upsert_relationship(
            source_id=sa_entity_id,
            relationship_type="CAN_ASSUME",
            target_id=azure_id,
            evidence_source_id=source_id,
            epistemic_claim="CONFIGURED",
            evidence_snippet=f"AKS Workload Identity annotation on '{sa_name}' binds to Azure Managed Identity clientId '{client_id}'.",
            observed_at=obs_ts,
            source_reference=f"k8s_aks_wi:{sa_entity_id}:{client_id}",
            cross_account=True,
            relationship_attributes={"cross_cloud": True, "bridge_type": "AKS_WORKLOAD_IDENTITY", "client_id": client_id},
        )
        return {"platform": "aks-workload-identity", "target_id": azure_id, "target_native_id": client_id}

    return None


def ingest_k8s_resources(
    graph_db: Any,
    payload: Any,
    *,
    cluster_name: str = "default-cluster",
    provider_platform: Optional[str] = None,
    source_id: str = "k8s-audit",
    observed_at: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Ingest Kubernetes RBAC manifests, ServiceAccounts, Pods, Secrets, and Workload Identity
    annotations (EKS IRSA, GKE Workload Identity, AKS Workload Identity) into the CTI graph.
    """
    _ensure_k8s_source(graph_db, source_id)
    obs_ts = _normalize_utc_ts(observed_at)
    objs = _flatten_k8s_objects(payload)

    stats = {
        "cluster_name": cluster_name,
        "processed_objects": 0,
        "workload_identity_bridges": [],
        "privileged_roles": [],
        "escape_capable_pods": [],
        "entity_ids": [],
    }
    role_rules_cache: Dict[str, Dict[str, Any]] = {}

    # Pass 1: Ingest Roles, ClusterRoles, ServiceAccounts, Pods, Secrets
    for obj in objs:
        kind = str(obj.get("kind") or "").strip()
        meta = obj.get("metadata") or {}
        name = str(meta.get("name") or obj.get("name") or "").strip()
        if not kind or not name:
            continue
        ns = meta.get("namespace") or obj.get("namespace")
        annotations = meta.get("annotations") or {}
        cluster_id, ns_id = _upsert_cluster_and_ns(graph_db, cluster_name, ns, provider_platform, source_id, obs_ts)
        scope_target = ns_id or cluster_id
        stats["processed_objects"] += 1

        if kind in ("Role", "ClusterRole"):
            r_kind = "role" if kind == "Role" and ns else "clusterrole"
            r_nid = _k8s_native_id(cluster_name, r_kind, name, ns if r_kind == "role" else None)
            analysis = _analyze_rbac_rules(obj.get("rules") or [])
            role_id, _ = graph_db.upsert_entity(
                canonical_name=name,
                entity_type="cloud-policy",
                source_id=source_id,
                provider="kubernetes",
                account_scope_id=cluster_name,
                native_id=r_nid,
                raw_native_id=r_nid,
                entity_subtype="rbac-role-definition",
                observed_at=obs_ts,
                attributes={"kind": kind, "namespace": ns, "rbac_analysis": analysis, "rules": obj.get("rules") or []},
            )
            role_rules_cache[r_nid] = analysis
            stats["entity_ids"].append(role_id)
            if analysis["is_privileged"]:
                stats["privileged_roles"].append({"name": name, "kind": kind, "namespace": ns, "findings": analysis["findings"]})
                graph_db.upsert_relationship(
                    source_id=role_id,
                    relationship_type="GRANTS_PERMISSION_ON",
                    target_id=scope_target,
                    evidence_source_id=source_id,
                    epistemic_claim="CONFIGURED",
                    evidence_snippet=f"K8s {kind} '{name}' grants privileged permissions ({', '.join(f['reason'] for f in analysis['findings'])}) on scope '{ns or cluster_name}'.",
                    observed_at=obs_ts,
                    source_reference=f"k8s_rbac_grant:{r_nid}",
                    relationship_attributes=analysis,
                )

        elif kind == "ServiceAccount":
            sa_ns = ns or "default"
            sa_nid = _k8s_native_id(cluster_name, "serviceaccount", name, sa_ns)
            sa_id, _ = graph_db.upsert_entity(
                canonical_name=f"system:serviceaccount:{sa_ns}:{name}",
                entity_type="cloud-principal",
                source_id=source_id,
                provider="kubernetes",
                account_scope_id=cluster_name,
                native_id=sa_nid,
                raw_native_id=sa_nid,
                entity_subtype="service-account",
                observed_at=obs_ts,
                attributes={"namespace": sa_ns, "annotations": annotations},
            )
            stats["entity_ids"].append(sa_id)
            graph_db.upsert_relationship(
                source_id=sa_id,
                relationship_type="BELONGS_TO_SCOPE",
                target_id=scope_target,
                evidence_source_id=source_id,
                epistemic_claim="CONFIGURED",
                evidence_snippet=f"K8s ServiceAccount '{sa_ns}/{name}' belongs to '{cluster_name}'.",
                observed_at=obs_ts,
                source_reference=f"k8s_sa_scope:{sa_nid}",
            )
            bridge = _link_workload_identity(
                graph_db,
                sa_entity_id=sa_id,
                sa_name=f"{sa_ns}/{name}",
                annotations=annotations,
                source_id=source_id,
                obs_ts=obs_ts,
            )
            if bridge:
                stats["workload_identity_bridges"].append({"service_account": f"{sa_ns}/{name}", **bridge})

        elif kind == "Pod":
            pod_ns = ns or "default"
            pod_nid = _k8s_native_id(cluster_name, "pod", name, pod_ns)
            spec = obj.get("spec") or {}
            esc = _extract_pod_escape_flags(spec)
            pod_id, _ = graph_db.upsert_entity(
                canonical_name=f"{pod_ns}/{name}",
                entity_type="cloud-resource",
                source_id=source_id,
                provider="kubernetes",
                account_scope_id=cluster_name,
                native_id=pod_nid,
                raw_native_id=pod_nid,
                entity_subtype="k8s-pod",
                observed_at=obs_ts,
                attributes={"namespace": pod_ns, "escape_analysis": esc, "node_name": spec.get("nodeName")},
            )
            stats["entity_ids"].append(pod_id)
            if esc["is_escape_capable"]:
                stats["escape_capable_pods"].append({"pod": f"{pod_ns}/{name}", **esc})
            graph_db.upsert_relationship(
                source_id=pod_id,
                relationship_type="BELONGS_TO_SCOPE",
                target_id=scope_target,
                evidence_source_id=source_id,
                epistemic_claim="CONFIGURED",
                evidence_snippet=f"K8s Pod '{pod_ns}/{name}' runs in namespace '{pod_ns}' of cluster '{cluster_name}'.",
                observed_at=obs_ts,
                source_reference=f"k8s_pod_scope:{pod_nid}",
                relationship_attributes=esc,
            )
            sa_name = spec.get("serviceAccountName") or spec.get("serviceAccount") or "default"
            sa_nid = _k8s_native_id(cluster_name, "serviceaccount", sa_name, pod_ns)
            sa_id, _ = graph_db.upsert_entity(
                canonical_name=f"system:serviceaccount:{pod_ns}:{sa_name}",
                entity_type="cloud-principal",
                source_id=source_id,
                provider="kubernetes",
                account_scope_id=cluster_name,
                native_id=sa_nid,
                raw_native_id=sa_nid,
                entity_subtype="service-account",
                observed_at=obs_ts,
            )
            graph_db.upsert_relationship(
                source_id=pod_id,
                relationship_type="BELONGS_TO_SCOPE",
                target_id=sa_id,
                evidence_source_id=source_id,
                epistemic_claim="CONFIGURED",
                evidence_snippet=f"K8s Pod '{pod_ns}/{name}' mounts token for ServiceAccount '{pod_ns}/{sa_name}'.",
                observed_at=obs_ts,
                source_reference=f"k8s_pod_sa:{pod_nid}:{sa_nid}",
                relationship_attributes={"automount_service_account_token": spec.get("automountServiceAccountToken", True)},
            )

        elif kind == "Secret":
            sec_ns = ns or "default"
            sec_nid = _k8s_native_id(cluster_name, "secret", name, sec_ns)
            sec_id, _ = graph_db.upsert_entity(
                canonical_name=f"{sec_ns}/{name}",
                entity_type="cloud-resource",
                source_id=source_id,
                provider="kubernetes",
                account_scope_id=cluster_name,
                native_id=sec_nid,
                raw_native_id=sec_nid,
                entity_subtype="secret-vault",
                observed_at=obs_ts,
                attributes={"namespace": sec_ns, "secret_type": obj.get("type")},
            )
            stats["entity_ids"].append(sec_id)

    # Pass 2: Ingest RoleBindings & ClusterRoleBindings
    for obj in objs:
        kind = str(obj.get("kind") or "").strip()
        if kind not in ("RoleBinding", "ClusterRoleBinding"):
            continue
        meta = obj.get("metadata") or {}
        name = str(meta.get("name") or obj.get("name") or "").strip()
        if not name:
            continue
        ns = meta.get("namespace") if kind == "RoleBinding" else None
        cluster_id, ns_id = _upsert_cluster_and_ns(graph_db, cluster_name, ns, provider_platform, source_id, obs_ts)
        scope_target = ns_id or cluster_id

        role_ref = obj.get("roleRef") or {}
        ref_kind = str(role_ref.get("kind") or "ClusterRole")
        ref_name = str(role_ref.get("name") or "").strip()
        if not ref_name:
            continue
        r_nid = _k8s_native_id(
            cluster_name,
            "role" if ref_kind == "Role" and ns else "clusterrole",
            ref_name,
            ns if ref_kind == "Role" else None,
        )
        role_id, _ = graph_db.upsert_entity(
            canonical_name=ref_name,
            entity_type="cloud-policy",
            source_id=source_id,
            provider="kubernetes",
            account_scope_id=cluster_name,
            native_id=r_nid,
            raw_native_id=r_nid,
            entity_subtype="rbac-role-definition",
            observed_at=obs_ts,
        )
        # Ensure built-in cluster-admin always gets high-privilege grant edge to cluster scope
        if ref_name == "cluster-admin" or role_rules_cache.get(r_nid, {}).get("is_privileged"):
            graph_db.upsert_relationship(
                source_id=role_id,
                relationship_type="GRANTS_PERMISSION_ON",
                target_id=scope_target,
                evidence_source_id=source_id,
                epistemic_claim="CONFIGURED",
                evidence_snippet=f"K8s {ref_kind} '{ref_name}' grants administrative/privileged RBAC access on '{ns or cluster_name}'.",
                observed_at=obs_ts,
                source_reference=f"k8s_rbac_grant:{r_nid}:{scope_target}",
                relationship_attributes={"role_name": ref_name, "is_cluster_admin": ref_name == "cluster-admin"},
            )

        for subj in obj.get("subjects") or []:
            if not isinstance(subj, dict):
                continue
            skind = str(subj.get("kind") or "")
            sname = str(subj.get("name") or "").strip()
            if not sname:
                continue
            sns = subj.get("namespace") or ns or "default"
            if skind == "ServiceAccount":
                s_nid = _k8s_native_id(cluster_name, "serviceaccount", sname, sns)
                s_cname = f"system:serviceaccount:{sns}:{sname}"
                s_sub = "service-account"
            elif skind == "Group":
                s_nid = _k8s_native_id(cluster_name, "group", sname)
                s_cname = sname
                s_sub = "group"
            else:
                s_nid = _k8s_native_id(cluster_name, "user", sname)
                s_cname = sname
                s_sub = "user"

            subj_id, _ = graph_db.upsert_entity(
                canonical_name=s_cname,
                entity_type="cloud-principal",
                source_id=source_id,
                provider="kubernetes",
                account_scope_id=cluster_name,
                native_id=s_nid,
                raw_native_id=s_nid,
                entity_subtype=s_sub,
                observed_at=obs_ts,
            )
            stats["entity_ids"].append(subj_id)
            graph_db.upsert_relationship(
                source_id=subj_id,
                relationship_type="ASSIGNED_ROLE",
                target_id=role_id,
                evidence_source_id=source_id,
                epistemic_claim="CONFIGURED",
                evidence_snippet=f"K8s {kind} '{name}' binds subject '{s_cname}' to {ref_kind} '{ref_name}'.",
                observed_at=obs_ts,
                source_reference=f"k8s_rb:{name}:{s_nid}:{r_nid}",
                relationship_attributes={"binding_kind": kind, "binding_name": name, "role_name": ref_name},
            )

    return stats


def parse_k8s_audit_event(
    raw_record: Union[str, Dict[str, Any]],
    *,
    cluster_name: str = "default-cluster",
) -> Dict[str, Any]:
    """Normalize a Kubernetes API Server `audit.k8s.io/v1` Event into a canonical dict."""
    if isinstance(raw_record, str):
        payload = json.loads(raw_record)
    elif isinstance(raw_record, dict):
        payload = dict(raw_record)
    else:
        raise ValueError("raw_record must be a JSON string or dict")

    if not payload.get("verb") and not payload.get("objectRef") and not payload.get("user"):
        raise ValueError("Unrecognized Kubernetes audit event: missing verb/objectRef/user")

    user_info = payload.get("user") or {}
    impersonated = payload.get("impersonatedUser") or {}
    obj_ref = payload.get("objectRef") or {}
    resp = payload.get("responseStatus") or {}
    code = resp.get("code")
    is_success = code is None or (100 <= int(code) < 400)

    username = str(user_info.get("username") or "").strip()
    verb = str(payload.get("verb") or "").lower()
    resource = str(obj_ref.get("resource") or "").lower()
    subresource = str(obj_ref.get("subresource") or "").lower()
    namespace = obj_ref.get("namespace")
    obj_name = str(obj_ref.get("name") or resource or "cluster")
    target_res = f"{resource}/{subresource}" if subresource else resource

    raw_ts = payload.get("stageTimestamp") or payload.get("requestReceivedTimestamp")
    ev_ts = _normalize_utc_ts(raw_ts)
    payload_hash = hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode("utf-8")).hexdigest()
    audit_id = str(payload.get("auditID") or payload_hash[:24])
    source_ips = [str(ip).strip() for ip in (payload.get("sourceIPs") or []) if str(ip).strip()]

    return {
        "audit_id": audit_id,
        "dedup_key": f"k8s_audit:{cluster_name}:{audit_id}:{payload.get('stage', 'ResponseComplete')}",
        "cluster_name": cluster_name,
        "username": username,
        "impersonated_username": str(impersonated.get("username") or "").strip() or None,
        "verb": verb,
        "resource": resource,
        "subresource": subresource,
        "target_resource_path": target_res,
        "namespace": namespace,
        "object_name": obj_name,
        "source_ips": source_ips,
        "status_code": int(code) if code is not None else 200,
        "is_success": bool(is_success),
        "observed_at": ev_ts,
        "collected_at": now_utc_iso(),
        "payload_hash": payload_hash,
    }


def _resolve_k8s_actor(graph_db: Any, cluster_name: str, username: str, source_id: str, obs_ts: str) -> str:
    m = _SA_USERNAME_RE.match(username)
    if m:
        ns, name = m.group(1), m.group(2)
        nid = _k8s_native_id(cluster_name, "serviceaccount", name, ns)
        sub = "service-account"
    else:
        nid = _k8s_native_id(cluster_name, "user", username or "anonymous")
        sub = "user"
    eid, _ = graph_db.upsert_entity(
        canonical_name=username or "anonymous",
        entity_type="cloud-principal",
        source_id=source_id,
        provider="kubernetes",
        account_scope_id=cluster_name,
        native_id=nid,
        raw_native_id=nid,
        entity_subtype=sub,
        observed_at=obs_ts,
    )
    return eid


def ingest_k8s_audit_event(
    graph_db: Any,
    raw_record: Union[str, Dict[str, Any]],
    *,
    cluster_name: str = "default-cluster",
    source_id: str = "k8s-audit",
) -> Dict[str, Any]:
    """Ingest a single Kubernetes `audit.k8s.io/v1` Event with sourceIPs correlation."""
    _ensure_k8s_source(graph_db, source_id)
    parsed = parse_k8s_audit_event(raw_record, cluster_name=cluster_name)
    dedup_key = parsed["dedup_key"]
    conn = graph_db.conn

    if (
        conn.execute("SELECT id FROM relationship_evidence WHERE source_reference = ?", (dedup_key,)).fetchone()
        or conn.execute("SELECT id FROM observation_history WHERE source_reference = ?", (dedup_key,)).fetchone()
    ):
        return {
            "status": "DUPLICATE_EVENT",
            "audit_id": parsed["audit_id"],
            "dedup_key": dedup_key,
            "relationship_created": False,
        }

    actor_id = _resolve_k8s_actor(graph_db, cluster_name, parsed["username"], source_id, parsed["observed_at"])
    linked_ip_ids: List[str] = []
    for ip in parsed["source_ips"]:
        ip_id = graph_db.link_runtime_source_ip(
            principal_id=actor_id,
            source_ip=ip,
            source_id=source_id,
            principal_label=parsed["username"],
            observed_at=parsed["observed_at"],
            collected_at=parsed["collected_at"],
            source_reference=dedup_key,
            event_summary=(
                f"K8s audit '{parsed['verb']} {parsed['target_resource_path']}' by '{parsed['username']}' "
                f"from IP {ip} (HTTP {parsed['status_code']})."
            ),
        )
        if ip_id:
            linked_ip_ids.append(ip_id)

    # Resolve target entity
    if parsed["impersonated_username"]:
        target_id = _resolve_k8s_actor(graph_db, cluster_name, parsed["impersonated_username"], source_id, parsed["observed_at"])
        rel_type = "ASSUMED_IDENTITY"
    else:
        res = parsed["resource"]
        sub = "secret-vault" if res == "secrets" else ("k8s-pod" if res == "pods" else "control-plane-service")
        tgt_nid = _k8s_native_id(cluster_name, res or "resource", parsed["object_name"], parsed["namespace"])
        target_id, _ = graph_db.upsert_entity(
            canonical_name=f"{parsed['namespace']}/{parsed['object_name']}" if parsed["namespace"] else parsed["object_name"],
            entity_type="cloud-resource",
            source_id=source_id,
            provider="kubernetes",
            account_scope_id=cluster_name,
            native_id=tgt_nid,
            raw_native_id=tgt_nid,
            entity_subtype=sub,
            observed_at=parsed["observed_at"],
        )
        if parsed["target_resource_path"] in ("pods/exec", "pods/attach", "pods/portforward") or (
            res in ("secrets", "configmaps") and parsed["verb"] in ("get", "list", "watch")
        ):
            rel_type = "ACCESSED_RESOURCE"
        else:
            rel_type = "INVOKED_CONTROL_PLANE"

    if not parsed["is_success"]:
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
                actor_id,
                source_id,
                "Kubernetes Audit Logs",
                f"{parsed['verb']} {parsed['target_resource_path']}",
                f"{parsed['verb']} {parsed['target_resource_path']}",
                "k8s-audit-failure",
                json.dumps(parsed),
                "B",
                "2",
                "REPORTED",
                0,
                parsed["observed_at"],
                parsed["observed_at"],
                parsed["observed_at"],
                parsed["collected_at"],
                dedup_key,
                f"K8s API audit denied (HTTP {parsed['status_code']}): {parsed['verb']} {parsed['target_resource_path']}",
            ),
        )
        conn.commit()
        return {
            "status": "FAILED_OPERATION",
            "audit_id": parsed["audit_id"],
            "dedup_key": dedup_key,
            "actor_entity_id": actor_id,
            "linked_ip_ids": linked_ip_ids,
            "relationship_created": False,
        }

    rel_id, _ = graph_db.upsert_relationship(
        source_id=actor_id,
        relationship_type=rel_type,
        target_id=target_id,
        evidence_source_id=source_id,
        epistemic_claim="OBSERVED",
        evidence_snippet=(
            f"K8s API Audit '{parsed['verb']} {parsed['target_resource_path']}' on '{parsed['object_name']}' "
            f"by '{parsed['username']}' (HTTP {parsed['status_code']})."
        ),
        evidence_grade=4,
        observed_at=parsed["observed_at"],
        collected_at=parsed["collected_at"],
        source_reference=dedup_key,
        relationship_attributes=parsed,
    )
    return {
        "status": f"{rel_type}_CREATED",
        "audit_id": parsed["audit_id"],
        "dedup_key": dedup_key,
        "relationship_id": rel_id,
        "relationship_type": rel_type,
        "actor_entity_id": actor_id,
        "target_entity_id": target_id,
        "linked_ip_ids": linked_ip_ids,
        "relationship_created": True,
    }


def ingest_k8s_audit_batch(
    graph_db: Any,
    payload: Any,
    *,
    cluster_name: str = "default-cluster",
    source_id: str = "k8s-audit",
) -> Dict[str, Any]:
    """Ingest a Kubernetes Audit EventList, JSON list, or NDJSON batch."""
    if isinstance(payload, str):
        stripped = payload.strip()
        try:
            loaded = json.loads(stripped)
            return ingest_k8s_audit_batch(graph_db, loaded, cluster_name=cluster_name, source_id=source_id)
        except json.JSONDecodeError:
            events = [json.loads(line) for line in stripped.splitlines() if line.strip()]
    elif isinstance(payload, dict):
        events = payload.get("items") or payload.get("events") or [payload]
    elif isinstance(payload, list):
        events = payload
    else:
        events = []

    counts = {"total": 0, "created": 0, "duplicates": 0, "failed_operations": 0, "linked_source_ips": 0}
    results: List[Dict[str, Any]] = []
    for ev in events:
        if not isinstance(ev, dict):
            continue
        counts["total"] += 1
        res = ingest_k8s_audit_event(graph_db, ev, cluster_name=cluster_name, source_id=source_id)
        results.append(res)
        if res.get("status") == "DUPLICATE_EVENT":
            counts["duplicates"] += 1
        elif res.get("status") == "FAILED_OPERATION":
            counts["failed_operations"] += 1
        elif res.get("relationship_created"):
            counts["created"] += 1
        counts["linked_source_ips"] += len(res.get("linked_ip_ids") or [])
    return {**counts, "results": results}


def find_k8s_attack_paths(
    graph_db: Any,
    start_entity_id: str,
    *,
    max_depth: int = 5,
    max_paths: int = 50,
    as_of: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Discover Kubernetes RBAC escalation, `pods/exec`/Secret access, privileged container escape,
    and Cross-Cloud Workload Identity federation paths (EKS IRSA / GKE WI / AKS WI).
    """
    depth_cap = max(1, min(int(max_depth), 5))
    as_of_dt = parse_as_of_timestamp(as_of) if as_of is not None else None
    cutoff_iso = as_of_dt.strftime("%Y-%m-%dT%H:%M:%SZ") if as_of_dt else None
    conn = graph_db.conn

    start_row = conn.execute("SELECT * FROM entities WHERE id = ?", (start_entity_id,)).fetchone()
    if not start_row:
        return {"status": "ENTITY_NOT_FOUND", "start_entity_id": start_entity_id, "path_count": 0, "paths": []}

    start_ent = dict(start_row)
    start_attrs = _parse_json_safe(start_ent.get("attributes_json"))
    start_ent["attributes"] = start_attrs
    start_ent.setdefault("provider", start_attrs.get("provider") or "kubernetes")
    placeholders = ",".join("?" for _ in K8S_TRAVERSABLE_REL_TYPES)

    def _next_hops(eid: str) -> List[Tuple[Dict[str, Any], Dict[str, Any]]]:
        sql = f"""
            SELECT r.id, r.source_id, r.relationship_type, r.target_id, r.epistemic_status,
                   r.first_observed_at AS observed_at, r.last_observed_at, r.analytical_notes,
                   e.id AS tgt_id, e.canonical_name AS tgt_name, e.entity_type AS tgt_type,
                   e.sub_type AS tgt_sub_type, e.attributes_json AS tgt_attrs
            FROM relationships r
            JOIN entities e ON r.target_id = e.id
            WHERE r.source_id = ?
              AND r.relationship_type IN ({placeholders})
        """
        params: List[Any] = [eid, *sorted(K8S_TRAVERSABLE_REL_TYPES)]
        if cutoff_iso:
            sql += " AND (r.first_observed_at IS NULL OR r.first_observed_at <= ?)"
            params.append(cutoff_iso)
        sql += " ORDER BY r.first_observed_at ASC, r.id ASC LIMIT 100"
        rows = conn.execute(sql, tuple(params)).fetchall()
        if not rows:
            return []
        rids = [r["id"] for r in rows]
        ev_ph = ",".join("?" for _ in rids)
        ev_map = {
            ev["relationship_id"]: ev["evidence_snippet"]
            for ev in conn.execute(
                f"SELECT relationship_id, evidence_snippet FROM relationship_evidence WHERE relationship_id IN ({ev_ph})",
                tuple(rids),
            ).fetchall()
        }
        out = []
        for r in rows:
            rel_d = dict(r)
            rel_d["attributes"] = _parse_json_safe(rel_d.get("analytical_notes"))
            rel_d["evidence_snippet"] = ev_map.get(r["id"])
            rel_d["validity_intervals"] = []
            t_attrs = _parse_json_safe(r["tgt_attrs"])
            tgt_d = {
                "id": r["tgt_id"],
                "canonical_name": r["tgt_name"],
                "entity_type": r["tgt_type"],
                "sub_type": r["tgt_sub_type"] or t_attrs.get("entity_subtype"),
                "provider": t_attrs.get("provider") or "kubernetes",
                "account_scope_id": t_attrs.get("account_scope_id"),
                "native_id": t_attrs.get("native_id"),
                "attributes": t_attrs,
            }
            out.append((rel_d, tgt_d))
        return out

    discovered: List[Dict[str, Any]] = []
    seen_ids: Set[str] = set()

    def _dfs(ents: List[Dict[str, Any]], rels: List[Dict[str, Any]], visited: Set[str]) -> None:
        if len(discovered) >= max_paths:
            return
        if rels:
            providers = {e.get("provider") for e in ents if e.get("provider")}
            is_cross_cloud = len(providers & {"aws", "gcp", "azure"}) > 0 and "kubernetes" in providers
            rtypes = {r["relationship_type"] for r in rels}
            end_e = ents[-1]
            has_rbac_grant = "GRANTS_PERMISSION_ON" in rtypes
            has_obs = any(rt in ("ASSUMED_IDENTITY", "INVOKED_CONTROL_PLANE", "ACCESSED_RESOURCE") for rt in rtypes)
            is_escape_pod = bool(((ents[0].get("attributes") or {}).get("escape_analysis") or {}).get("is_escape_capable"))

            # Keep meaningful security paths: multi-hop, cross-cloud bridge, runtime access, privileged role/secret
            is_notable = (
                is_cross_cloud
                or has_obs
                or has_rbac_grant
                or end_e.get("sub_type") == "secret-vault"
                or (len(rels) >= 2 and rtypes & {"ASSIGNED_ROLE", "CAN_ASSUME"})
            )
            if is_notable:
                pid = "k8s_path_" + hashlib.sha256(
                    ("|".join(e["id"] for e in ents) + "::" + "|".join(r["id"] for r in rels)).encode("utf-8")
                ).hexdigest()[:16]
                if pid not in seen_ids:
                    seen_ids.add(pid)
                    temp_eval = evaluate_path_temporal_eligibility(rels, as_of=as_of_dt)
                    if is_cross_cloud:
                        scenario = "K8S_WORKLOAD_IDENTITY_CLOUD_PIVOT"
                    elif has_obs and ("ACCESSED_RESOURCE" in rtypes or end_e.get("sub_type") == "secret-vault"):
                        scenario = "K8S_POD_EXEC_OR_SECRET_ACCESS"
                    elif has_rbac_grant or any((r.get("attributes") or {}).get("is_cluster_admin") for r in rels):
                        scenario = "K8S_RBAC_PRIVILEGE_ESCALATION"
                    elif is_escape_pod:
                        scenario = "K8S_PRIVILEGED_POD_ESCAPE"
                    else:
                        scenario = "K8S_SERVICE_ACCOUNT_CHAIN"

                    if temp_eval.status == TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE:
                        overall = "TEMPORALLY_INVALID"
                    elif has_obs and len(rels) == sum(
                        1 for r in rels if r["relationship_type"] in ("ASSUMED_IDENTITY", "INVOKED_CONTROL_PLANE", "ACCESSED_RESOURCE")
                    ):
                        overall = "FULLY_OBSERVED"
                    elif has_obs:
                        overall = "HYBRID_CONFIGURED_AND_OBSERVED"
                    else:
                        overall = "CONFIGURED_ONLY"

                    mitre = []
                    if is_cross_cloud:
                        mitre.append({"technique_id": "T1078.004", "name": "Valid Accounts: Cloud Accounts"})
                    if is_escape_pod:
                        mitre.append({"technique_id": "T1611", "name": "Escape to Host"})
                    if end_e.get("sub_type") == "secret-vault":
                        mitre.append({"technique_id": "T1552.007", "name": "Container API / K8s Secrets"})
                    if any((r.get("attributes") or {}).get("target_resource_path") == "pods/exec" for r in rels):
                        mitre.append({"technique_id": "T1609", "name": "Container Administration Command"})

                    discovered.append({
                        "path_id": pid,
                        "scenario_type": scenario,
                        "overall_evidence_classification": overall,
                        "temporal_eligibility": temp_eval.status,
                        "is_cross_cloud": is_cross_cloud,
                        "target_cloud_providers": sorted(providers - {"kubernetes"}),
                        "hop_count": len(rels),
                        "starting_entity": {
                            "id": ents[0]["id"],
                            "canonical_name": ents[0].get("canonical_name"),
                            "entity_type": ents[0].get("entity_type"),
                            "entity_subtype": ents[0].get("sub_type"),
                            "provider": ents[0].get("provider"),
                        },
                        "target_entity": {
                            "id": end_e["id"],
                            "canonical_name": end_e.get("canonical_name"),
                            "entity_type": end_e.get("entity_type"),
                            "entity_subtype": end_e.get("sub_type"),
                            "provider": end_e.get("provider"),
                        },
                        "segments": [
                            {
                                "step": idx + 1,
                                "relationship_id": r["id"],
                                "relationship_type": r["relationship_type"],
                                "source_name": ents[idx].get("canonical_name"),
                                "target_name": ents[idx + 1].get("canonical_name"),
                                "observed_at": r.get("observed_at"),
                                "evidence_snippet": r.get("evidence_snippet"),
                            }
                            for idx, r in enumerate(rels)
                        ],
                        "mitre_techniques": mitre,
                        "explanation": (
                            f"{scenario}: '{ents[0].get('canonical_name')}' -> '{end_e.get('canonical_name')}' "
                            f"({len(rels)} hop(s), {overall})."
                        ),
                    })

        if len(rels) >= depth_cap:
            return
        for rel, tgt in _next_hops(ents[-1]["id"]):
            if tgt["id"] in visited:
                continue
            _dfs([*ents, tgt], [*rels, rel], visited | {tgt["id"]})
            if len(discovered) >= max_paths:
                break

    _dfs([start_ent], [], {start_ent["id"]})

    rank = {"FULLY_OBSERVED": 0, "HYBRID_CONFIGURED_AND_OBSERVED": 1, "CONFIGURED_ONLY": 2, "TEMPORALLY_INVALID": 3}
    discovered.sort(key=lambda p: (not p["is_cross_cloud"], rank.get(p["overall_evidence_classification"], 9), -p["hop_count"], p["path_id"]))

    return {
        "status": "COMPLETED",
        "provider": "kubernetes",
        "start_entity_id": start_entity_id,
        "start_entity_name": start_ent.get("canonical_name"),
        "as_of": cutoff_iso,
        "path_count": len(discovered),
        "paths": discovered,
    }
