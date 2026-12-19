"""CTIGraphDB cloud, Entra, GCP, and Kubernetes posture/telemetry/attack-path adapters."""

from __future__ import annotations

import datetime as dt
from typing import Any, Dict, List, Optional, Union

from cti.normalizer import (
    canonicalize_observable,
    check_warninglist,
)




class _CloudOpsMixin:
    def sync_role_trust_policy(
        self,
        role_arn: str,
        trust_policy_doc: Union[str, Dict[str, Any]],
        *,
        role_canonical_name: Optional[str] = None,
        source_id: str = "cloud-posture",
        observed_at: Optional[str] = None,
        published_at: Optional[str] = None,
        collected_at: Optional[str] = None,
        evidence_snippet: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Phase 4B.3.3C / Phase 4B.3.3E.1: Synchronize an AWS IAM role trust policy document into
        canonical CAN_ASSUME relationships in the CTI graph database.
        """
        from cti.trust_analyzer import sync_role_trust_policy as _sync_policy
        return _sync_policy(
            graph_db=self,
            role_arn=role_arn,
            trust_policy_doc=trust_policy_doc,
            role_canonical_name=role_canonical_name,
            source_id=source_id,
            observed_at=observed_at,
            published_at=published_at,
            collected_at=collected_at,
            evidence_snippet=evidence_snippet,
        )

    def get_role_trust_analysis(
        self,
        role_id_or_arn: str,
        *,
        reference_time: Optional[dt.datetime] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Phase 4B.3.3C: Inspect the inbound and outbound trust relationships
        (CAN_ASSUME) for an entity in the graph database, evaluating risk
        and temporal validity at reference_time.
        """
        from cti.temporal import evaluate_relationship_validity_at_reference_time

        ref_dt = reference_time or dt.datetime.now(dt.timezone.utc)
        ent = self.find_entity(role_id_or_arn)
        if not ent:
            row = self.conn.execute("SELECT * FROM entities WHERE native_id = ?", (role_id_or_arn,)).fetchone()
            ent = dict(row) if row else None
        if not ent:
            return None

        eid = ent["id"]
        rels = self.get_entity_relationships(eid)

        inbound_trusts: List[Dict[str, Any]] = []
        outbound_trusts: List[Dict[str, Any]] = []
        all_risks: List[Dict[str, Any]] = []
        unresolved: List[Dict[str, Any]] = []

        for r in rels:
            if r["relationship_type"] != "CAN_ASSUME":
                continue

            invs = r.get("validity_intervals", [])
            val_eval = evaluate_relationship_validity_at_reference_time(invs, ref_dt)

            attrs = r.get("attributes") or {}
            risks = attrs.get("risks") or []
            all_risks.extend(risks)
            unres = attrs.get("unresolved_conditions") or []
            unresolved.extend(unres)

            trust_entry = {
                "relationship_id": r["id"],
                "source_id": r["source_id"],
                "source_name": r["source_name"],
                "source_type": r.get("source_sub_type") or r.get("source_type"),
                "target_id": r["target_id"],
                "target_name": r["target_name"],
                "target_type": r.get("target_sub_type") or r.get("target_type"),
                "trust_classification": attrs.get("trust_classification") or "UNKNOWN",
                "condition_summary": attrs.get("condition_summary") or "",
                "conditions": attrs.get("conditions") or [],
                "is_cross_account": bool(attrs.get("is_cross_account")),
                "temporal_status": val_eval["status"],
                "valid_intervals": val_eval["valid_intervals"],
                "evidence": [dict(ev) for ev in r.get("evidence", [])],
                "risks": risks,
                "unresolved_conditions": unres,
            }

            if r["target_id"] == eid:
                inbound_trusts.append(trust_entry)
            if r["source_id"] == eid:
                outbound_trusts.append(trust_entry)

        posture = "RESTRICTED"
        if any(r.get("severity") == "CRITICAL" for r in all_risks):
            posture = "HIGH_RISK_PERMISSIVE"
        elif any(r.get("severity") == "HIGH" for r in all_risks):
            posture = "ELEVATED_RISK"
        elif any(t["trust_classification"] == "UNRESOLVED_TRUST" for t in inbound_trusts):
            posture = "UNRESOLVED"

        return {
            "entity_id": eid,
            "canonical_name": ent["canonical_name"],
            "native_id": ent.get("native_id"),
            "account_scope_id": ent.get("account_scope_id"),
            "entity_subtype": ent.get("sub_type"),
            "posture": posture,
            "inbound_trusts": inbound_trusts,
            "outbound_trusts": outbound_trusts,
            "total_inbound": len(inbound_trusts),
            "total_outbound": len(outbound_trusts),
            "all_risks": all_risks,
            "unresolved_elements": unresolved,
        }

    def ingest_cloudtrail_record(
        self,
        raw_record: Union[str, Dict[str, Any]],
        *,
        source_id: str = "aws-cloudtrail",
        collected_at: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Phase 4B.3.3D: Ingest a CloudTrail record into CTIGraphDB (schema v9),
        creating observed ASSUMED_IDENTITY or API invocation relationships.
        """
        from cti.cloudtrail import ingest_cloudtrail_record as _ingest_ct
        return _ingest_ct(
            graph_db=self,
            raw_record=raw_record,
            source_id=source_id,
            collected_at=collected_at,
        )

    def correlate_cloudtrail_session(
        self,
        session_arn_or_id: str,
        *,
        reference_time: Optional[dt.datetime] = None,
    ) -> Dict[str, Any]:
        """
        Phase 4B.3.3D: Correlate an assumed-role session with its originating
        STS AssumeRole event, subsequent API actions, and static trust configuration.
        """
        from cti.cloudtrail import correlate_cloudtrail_session as _corr_ct
        return _corr_ct(
            graph_db=self,
            session_arn_or_id=session_arn_or_id,
            reference_time=reference_time,
        )

    def get_runtime_telemetry(
        self,
        entity_id_or_arn: str,
        *,
        reference_time: Optional[dt.datetime] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Phase 4B.3.3D: Retrieve all observed CloudTrail and STS runtime telemetry
        for an entity (IAM role, session, or resource) evaluated at reference_time.
        """
        from cti.temporal import evaluate_relationship_validity_at_reference_time

        ref_dt = reference_time or dt.datetime.now(dt.timezone.utc)
        ent = self.find_entity(entity_id_or_arn)
        if not ent:
            row = self.conn.execute("SELECT * FROM entities WHERE native_id = ?", (entity_id_or_arn,)).fetchone()
            ent = dict(row) if row else None
        if not ent:
            return None

        eid = ent["id"]
        sub = ent.get("sub_type") or ent.get("entity_subtype") or ""

        rels = self.get_entity_relationships(eid)

        sessions_spawned: List[Dict[str, Any]] = []
        assumption_events: List[Dict[str, Any]] = []
        control_plane_actions: List[Dict[str, Any]] = []
        data_plane_actions: List[Dict[str, Any]] = []

        for r in rels:
            invs = r.get("validity_intervals", [])
            val_eval = evaluate_relationship_validity_at_reference_time(invs, ref_dt)
            attrs = r.get("attributes") or {}

            # Role assumption (ASSUMED_IDENTITY)
            if r["relationship_type"] == "ASSUMED_IDENTITY":
                entry = {
                    "relationship_id": r["id"],
                    "role_id": r["source_id"],
                    "role_name": r["source_name"],
                    "session_id": r["target_id"],
                    "session_name": r["target_name"],
                    "event_id": attrs.get("event_id"),
                    "caller_arn": attrs.get("caller_arn"),
                    "caller_account": attrs.get("caller_account_id"),
                    "session_name_param": attrs.get("session_name"),
                    "mfa_authenticated": attrs.get("mfa_authenticated"),
                    "is_role_chaining": attrs.get("is_role_chaining"),
                    "temporal_status": val_eval["status"],
                    "observed_at": r.get("first_observed_at") or r.get("created_at"),
                    "evidence": [dict(ev) for ev in r.get("evidence", [])],
                }
                if r["source_id"] == eid:
                    sessions_spawned.append(entry)
                if r["target_id"] == eid:
                    assumption_events.append(entry)

            elif r["relationship_type"] == "INVOKED_CONTROL_PLANE":
                control_plane_actions.append({
                    "relationship_id": r["id"],
                    "actor_id": r["source_id"],
                    "actor_name": r["source_name"],
                    "target_id": r["target_id"],
                    "target_name": r["target_name"],
                    "event_id": attrs.get("event_id"),
                    "event_name": attrs.get("event_name"),
                    "temporal_status": val_eval["status"],
                    "observed_at": r.get("first_observed_at") or r.get("created_at"),
                })

            elif r["relationship_type"] == "ACCESSED_RESOURCE":
                data_plane_actions.append({
                    "relationship_id": r["id"],
                    "actor_id": r["source_id"],
                    "actor_name": r["source_name"],
                    "target_id": r["target_id"],
                    "target_name": r["target_name"],
                    "event_id": attrs.get("event_id"),
                    "event_name": attrs.get("event_name"),
                    "temporal_status": val_eval["status"],
                    "observed_at": r.get("first_observed_at") or r.get("created_at"),
                })

        # If this is an IAM role, also retrieve 2-hop actions executed by its active sessions
        child_session_actions: List[Dict[str, Any]] = []
        if sub == "iam-role" and sessions_spawned:
            child_sess_ids = [s["session_id"] for s in sessions_spawned]
            batch_sess_rels = self.get_batch_entities_relationships(child_sess_ids)
            for sid, s_rels in batch_sess_rels.items():
                for sr in s_rels:
                    if sr["source_id"] == sid and sr["relationship_type"] in ("INVOKED_CONTROL_PLANE", "ACCESSED_RESOURCE"):
                        sr_attrs = sr.get("attributes") or {}
                        sr_val = evaluate_relationship_validity_at_reference_time(sr.get("validity_intervals", []), ref_dt)
                        child_session_actions.append({
                            "session_id": sid,
                            "session_name": sr["source_name"],
                            "relationship_id": sr["id"],
                            "action_type": sr["relationship_type"],
                            "target_id": sr["target_id"],
                            "target_name": sr["target_name"],
                            "event_id": sr_attrs.get("event_id"),
                            "event_name": sr_attrs.get("event_name"),
                            "temporal_status": sr_val["status"],
                            "observed_at": sr.get("first_observed_at") or sr.get("created_at"),
                        })

        total_runtime = len(sessions_spawned) + len(assumption_events) + len(control_plane_actions) + len(data_plane_actions) + len(child_session_actions)

        return {
            "entity_id": eid,
            "canonical_name": ent["canonical_name"],
            "native_id": ent.get("native_id"),
            "entity_subtype": sub,
            "account_scope_id": ent.get("account_scope_id"),
            "sessions_spawned": sessions_spawned,
            "assumption_events": assumption_events,
            "control_plane_actions": control_plane_actions,
            "data_plane_actions": data_plane_actions,
            "child_session_actions": child_session_actions,
            "total_runtime_events": total_runtime,
            "has_runtime_activity": (total_runtime > 0),
            "non_malicious_baseline": True,  # Activity alone is not malicious
        }

    def find_identity_attack_paths(
        self,
        entity_id_or_arn: str,
        *,
        max_depth: int = 4,
        reference_time: Optional[dt.datetime] = None,
        max_paths: int = 50,
    ) -> Dict[str, Any]:
        """
        Phase 4B.3.3E: Discover and evaluate explainable AWS identity attack paths
        connecting principals, IAM roles, sessions, and target cloud resources.
        """
        ent = self.find_entity(entity_id_or_arn)
        if ent and ent.get("provider") == "azure":
            return self.find_entra_identity_attack_paths(
                entity_id_or_arn,
                max_depth=max_depth,
                max_paths=max_paths,
                reference_time=reference_time,
            )
        from cti.attack_path import find_identity_attack_paths as _find_paths
        return _find_paths(
            graph_db=self,
            entity_id_or_arn=entity_id_or_arn,
            max_depth=max_depth,
            reference_time=reference_time,
            max_paths=max_paths,
        )

    def find_entra_identity_attack_paths(
        self,
        entity_id_or_native_id: str,
        *,
        max_depth: int = 5,
        max_paths: int = 50,
        reference_time: Optional[dt.datetime] = None,
    ) -> Dict[str, Any]:
        """
        Phase 4B.3.4E: Discover and evaluate explainable Microsoft Entra identity attack paths
        connecting users, service principals, app registrations, managed identities, and targets.
        """
        from cti.entra_attack_path import find_entra_identity_attack_paths as _find_entra_paths
        return _find_entra_paths(
            graph_db=self,
            entity_id_or_native_id=entity_id_or_native_id,
            max_depth=max_depth,
            max_paths=max_paths,
            reference_time=reference_time,
        )

    def get_entra_oauth_analysis(
        self,
        entity_id_or_native_id: str,
        *,
        reference_time: Optional[dt.datetime] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Phase 4B.3.4C: Retrieve Microsoft Entra OAuth permissions, app role assignments,
        federated credentials, and risk analysis for an entity evaluated at reference_time.
        """
        from cti.entra_oauth import get_entra_oauth_analysis as _get_entra_oauth
        return _get_entra_oauth(
            graph_db=self,
            entity_id_or_native_id=entity_id_or_native_id,
            reference_time=reference_time,
        )

    def sync_gcp_iam_policy(
        self,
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
        Phase 4B.3.5C: Synchronize a GCP IAM policy document into canonical
        GRANTS_PERMISSION_ON, CAN_ASSUME, and BELONGS_TO_SCOPE relationships in the graph.
        """
        from cti.gcp_iam import sync_gcp_iam_policy as _sync_gcp_policy
        return _sync_gcp_policy(
            graph_db=self,
            resource_id=resource_id,
            policy_doc=policy_doc,
            source_id=source_id,
            observed_at=observed_at,
            published_at=published_at,
            collected_at=collected_at,
            evidence_snippet=evidence_snippet,
            hierarchy_parent_id=hierarchy_parent_id,
            reference_time=reference_time,
        )

    def get_gcp_iam_analysis(
        self,
        entity_id_or_native_id: str,
        *,
        reference_time: Optional[dt.datetime] = None,
    ) -> Dict[str, Any]:
        """
        Phase 4B.3.5C: Retrieve GCP IAM intelligence, impersonations, and role grants for an entity.
        """
        from cti.gcp_iam import get_gcp_iam_analysis as _get_gcp_iam
        return _get_gcp_iam(
            graph_db=self,
            entity_id=entity_id_or_native_id,
            reference_time=reference_time,
        )

    def get_entra_runtime_telemetry(
        self,
        entity_id_or_native_id: str,
        *,
        reference_time: Optional[dt.datetime] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Phase 4B.3.4D: Retrieve Microsoft Entra runtime audit, sign-in, and security-relevant
        telemetry for an entity evaluated at reference_time.
        """
        from cti.entra_telemetry import get_entra_runtime_telemetry as _get_entra_telem
        return _get_entra_telem(
            graph_db=self,
            entity_id_or_native_id=entity_id_or_native_id,
            reference_time=reference_time,
        )

    def link_runtime_source_ip(
        self,
        *,
        principal_id: str,
        source_ip: Optional[str],
        source_id: str,
        principal_label: str = "",
        observed_at: Optional[str] = None,
        collected_at: Optional[str] = None,
        source_reference: str = "",
        event_summary: str = "",
    ) -> Optional[str]:
        """
        Normalize a cloud runtime source IPv4 address into a canonical `indicator` entity
        and create an evidence-backed `COMMUNICATES_WITH` edge from `principal_id` to
        enable automatic cross-telemetry threat-feed (e.g. ARTEX / Cyberstrike / Feodo) overlap detection.
        Skips empty, invalid, loopback, link-local (IMDS), multicast, or MISP Warninglist CIDRs.
        """
        if self.read_only or not principal_id or not source_ip:
            return None
        ip_raw = str(source_ip).strip()
        if not ip_raw:
            return None
        from cti.normalizer import IPV4_RE
        import ipaddress

        canon_ip, _ = canonicalize_observable(ip_raw, "ipv4-addr")
        if not IPV4_RE.fullmatch(canon_ip):
            return None
        ip_obj = ipaddress.ip_address(canon_ip)
        if ip_obj.is_link_local or ip_obj.is_loopback or ip_obj.is_multicast or check_warninglist(canon_ip, "ipv4-addr"):
            return None

        ip_id, _ = self.upsert_entity(
            entity_type="indicator",
            canonical_name=canon_ip,
            sub_type="ipv4-addr",
            source_id=source_id,
            observed_at=observed_at,
            collected_at=collected_at,
            evidence_reference=source_reference,
            description=f"External IPv4 observed in cloud runtime telemetry ({source_id})",
        )
        snippet = event_summary or (
            f"Runtime source IP '{canon_ip}' observed acting on cloud identity '{principal_label or principal_id}' ({source_id})."
        )
        self.upsert_relationship(
            source_id=principal_id,
            relationship_type="COMMUNICATES_WITH",
            target_id=ip_id,
            evidence_source_id=source_id,
            epistemic_claim="REPORTED",
            evidence_snippet=snippet,
            evidence_grade=4,
            observed_at=observed_at,
            collected_at=collected_at,
            source_reference=f"{source_reference}:ip:{canon_ip}" if source_reference else "",
        )
        return ip_id

    def ingest_gcp_audit_log(
        self,
        raw_record: Any,
        *,
        source_id: str = "gcp-audit",
        observed_at: Optional[str] = None,
        collected_at: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Ingest a Google Cloud Audit Log entry into the canonical property graph."""
        from cti.gcp_audit import ingest_gcp_audit_log as _ingest_gcp_audit

        return _ingest_gcp_audit(
            self,
            raw_record,
            source_id=source_id,
            observed_at=observed_at,
            collected_at=collected_at,
        )

    def find_gcp_identity_attack_paths(
        self,
        start_entity_id: str,
        *,
        max_depth: int = 4,
        as_of: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """Discover temporally bounded GCP identity impersonation and escalation paths."""
        from cti.gcp_attack_path import find_gcp_identity_attack_paths as _find_gcp_paths

        return _find_gcp_paths(self, start_entity_id, max_depth=max_depth, as_of=as_of)

    def ingest_k8s_resources(
        self,
        payload: Any,
        *,
        cluster_name: str = "default-cluster",
        provider_platform: Optional[str] = None,
        source_id: str = "k8s-audit",
        observed_at: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Ingest Kubernetes RBAC manifests, ServiceAccounts, Pods & Workload Identity bindings."""
        from cti.kubernetes import ingest_k8s_resources as _ingest_k8s

        return _ingest_k8s(
            self,
            payload,
            cluster_name=cluster_name,
            provider_platform=provider_platform,
            source_id=source_id,
            observed_at=observed_at,
        )

    def find_k8s_attack_paths(
        self,
        start_entity_id: str,
        *,
        max_depth: int = 5,
        as_of: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """Discover Kubernetes RBAC and Cloud Workload Identity escape paths."""
        from cti.kubernetes import find_k8s_attack_paths as _find_k8s_paths

        return _find_k8s_paths(self, start_entity_id, max_depth=max_depth, as_of=as_of)
