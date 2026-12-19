"""
CloudSentinel Phase 4B.3.5E — GCP Identity Attack-Path Correlation Engine
=========================================================================
Deterministic, evidence-backed attack-path correlation across Google Cloud IAM
configurations (`cti/gcp_iam.py`), Cloud Audit telemetry (`cti/gcp_audit.py`),
and Kubernetes Workload Identity bindings (`cti/kubernetes.py`).

Enforces strict CloudSentinel invariants:
- Bounded DFS traversal (depth <= 5, path budget <= 50, strict cycle guard)
- Temporal interval intersection & `as_of` point-in-time evaluation
- Explicit distinction between configured prerequisites, runtime impersonation,
  control-plane mutations, and data-plane access (zero automated compromise verdicts)
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from cti.temporal import (
    TemporalEligibilityStatus,
    evaluate_path_temporal_eligibility,
    parse_as_of_timestamp,
)


GCP_TRAVERSABLE_REL_TYPES = frozenset({
    "CAN_ASSUME",
    "ATTACHED_TO",
    "GRANTS_PERMISSION_ON",
    "BELONGS_TO_SCOPE",
    "ASSUMED_IDENTITY",
    "INVOKED_CONTROL_PLANE",
    "ACCESSED_RESOURCE",
})


class GCPAttackScenarioType:
    SCENARIO_A_SA_IMPERSONATION_CHAIN = "SCENARIO_A_SA_IMPERSONATION_CHAIN"
    SCENARIO_B_SA_KEY_CREATION_PIVOT = "SCENARIO_B_SA_KEY_CREATION_PIVOT"
    SCENARIO_C_IAM_POLICY_ESCALATION = "SCENARIO_C_IAM_POLICY_ESCALATION"
    SCENARIO_D_CROSS_PROJECT_ACCESS = "SCENARIO_D_CROSS_PROJECT_ACCESS"
    SCENARIO_E_WORKLOAD_TO_DATA_ACCESS = "SCENARIO_E_WORKLOAD_TO_DATA_ACCESS"
    SCENARIO_F_GKE_WORKLOAD_IDENTITY_PIVOT = "SCENARIO_F_GKE_WORKLOAD_IDENTITY_PIVOT"


class GCPOverallPathClassification:
    CONFIGURED_ONLY = "CONFIGURED_ONLY"
    HYBRID_CONFIGURED_AND_OBSERVED = "HYBRID_CONFIGURED_AND_OBSERVED"
    FULLY_OBSERVED = "FULLY_OBSERVED"
    OBSERVED_ACTIVITY = "OBSERVED_ACTIVITY"
    TEMPORALLY_INVALID = "TEMPORALLY_INVALID"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


def _compute_path_id(entity_ids: Sequence[str], rel_ids: Sequence[str]) -> str:
    raw = "|".join(entity_ids) + "::" + "|".join(rel_ids)
    return "gcp_path_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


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


def _classify_segment_evidence(rel: Dict[str, Any]) -> str:
    rtype = (rel.get("relationship_type") or "").upper()
    claim = (rel.get("epistemic_claim") or "").upper()
    if rtype in ("ASSUMED_IDENTITY", "INVOKED_CONTROL_PLANE", "ACCESSED_RESOURCE"):
        return "OBSERVED"
    if claim == "OBSERVED":
        return "OBSERVED"
    if claim in ("CONFIGURED", "INFERRED", "REPORTED"):
        return "CONFIGURED"
    return "CONFIGURED"


def _classify_scenario(entities: Sequence[Dict[str, Any]], rels: Sequence[Dict[str, Any]]) -> str:
    providers = {e.get("provider") for e in entities if e.get("provider")}
    if "kubernetes" in providers and "gcp" in providers:
        return GCPAttackScenarioType.SCENARIO_F_GKE_WORKLOAD_IDENTITY_PIVOT

    methods = [((r.get("attributes") or {}).get("method_name") or "").lower() for r in rels]
    rtypes = [(r.get("relationship_type") or "").upper() for r in rels]

    if any("createserviceaccountkey" in m for m in methods):
        return GCPAttackScenarioType.SCENARIO_B_SA_KEY_CREATION_PIVOT
    if any("setiampolicy" in m for m in methods):
        return GCPAttackScenarioType.SCENARIO_C_IAM_POLICY_ESCALATION
    if "ACCESSED_RESOURCE" in rtypes:
        return GCPAttackScenarioType.SCENARIO_E_WORKLOAD_TO_DATA_ACCESS

    scopes = {
        e.get("account_scope_id")
        for e in entities
        if e.get("account_scope_id") and e.get("account_scope_id") not in ("UNSCOPED", "GLOBAL")
    }
    if len(scopes) > 1:
        return GCPAttackScenarioType.SCENARIO_D_CROSS_PROJECT_ACCESS

    if "ASSUMED_IDENTITY" in rtypes or "CAN_ASSUME" in rtypes:
        return GCPAttackScenarioType.SCENARIO_A_SA_IMPERSONATION_CHAIN
    return GCPAttackScenarioType.SCENARIO_C_IAM_POLICY_ESCALATION


def _score_confidence(
    overall_cls: str,
    temporal_status: str,
    is_cross_project: bool,
) -> float:
    if temporal_status == TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE:
        return 0.15
    base = {
        GCPOverallPathClassification.FULLY_OBSERVED: 0.90,
        GCPOverallPathClassification.OBSERVED_ACTIVITY: 0.85,
        GCPOverallPathClassification.HYBRID_CONFIGURED_AND_OBSERVED: 0.72,
        GCPOverallPathClassification.CONFIGURED_ONLY: 0.50,
    }.get(overall_cls, 0.35)
    if is_cross_project:
        base = min(0.98, base + 0.04)
    return round(base, 2)


def _fetch_entity(conn: Any, entity_id: str) -> Optional[Dict[str, Any]]:
    row = conn.execute("SELECT * FROM entities WHERE id = ?", (entity_id,)).fetchone()
    if not row:
        return None
    d = dict(row)
    attrs = _parse_json_safe(d.get("attributes_json"))
    d["attributes"] = attrs
    d.setdefault("provider", attrs.get("provider") or "gcp")
    d.setdefault("account_scope_id", attrs.get("account_scope_id") or "UNSCOPED")
    d.setdefault("entity_subtype", d.get("sub_type") or attrs.get("entity_subtype"))
    return d


def _fetch_outgoing_edges(
    conn: Any,
    source_id: str,
    cutoff_iso: Optional[str],
) -> List[Tuple[Dict[str, Any], Dict[str, Any]]]:
    placeholders = ",".join("?" for _ in GCP_TRAVERSABLE_REL_TYPES)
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
    params: List[Any] = [source_id, *sorted(GCP_TRAVERSABLE_REL_TYPES)]
    if cutoff_iso:
        sql += " AND (r.first_observed_at IS NULL OR r.first_observed_at <= ?)"
        params.append(cutoff_iso)
    sql += " ORDER BY r.first_observed_at ASC, r.id ASC LIMIT 100"

    rows = conn.execute(sql, tuple(params)).fetchall()
    if not rows:
        return []

    rel_ids = [r["id"] for r in rows]
    ev_placeholders = ",".join("?" for _ in rel_ids)
    ev_by_rel: Dict[str, Dict[str, Any]] = {}
    for ev in conn.execute(
        f"SELECT relationship_id, epistemic_claim, evidence_snippet FROM relationship_evidence WHERE relationship_id IN ({ev_placeholders})",
        tuple(rel_ids),
    ).fetchall():
        ev_by_rel[ev["relationship_id"]] = dict(ev)

    iv_by_rel: Dict[str, List[Dict[str, Any]]] = {}
    try:
        iv_rows = conn.execute(
            f"SELECT * FROM relationship_validity_intervals WHERE relationship_id IN ({ev_placeholders})",
            tuple(rel_ids),
        ).fetchall()
        for iv in iv_rows:
            iv_by_rel.setdefault(iv["relationship_id"], []).append(dict(iv))
    except sqlite3.OperationalError:
        pass

    results: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
    for r in rows:
        t_attrs = _parse_json_safe(r["tgt_attrs"])
        t_prov = t_attrs.get("provider")
        if t_prov and t_prov not in ("gcp", "kubernetes", "generic-cloud"):
            continue
        rel_dict = dict(r)
        ev_info = ev_by_rel.get(r["id"], {})
        rel_dict["epistemic_claim"] = ev_info.get("epistemic_claim") or rel_dict.get("epistemic_status")
        rel_dict["evidence_snippet"] = ev_info.get("evidence_snippet")
        rel_dict["attributes"] = _parse_json_safe(rel_dict.get("analytical_notes"))
        rel_dict["validity_intervals"] = iv_by_rel.get(r["id"], [])
        tgt_dict = {
            "id": r["tgt_id"],
            "canonical_name": r["tgt_name"],
            "entity_type": r["tgt_type"],
            "sub_type": r["tgt_sub_type"],
            "entity_subtype": r["tgt_sub_type"] or t_attrs.get("entity_subtype"),
            "provider": t_prov or "gcp",
            "account_scope_id": t_attrs.get("account_scope_id") or "UNSCOPED",
            "native_id": t_attrs.get("native_id"),
            "attributes": t_attrs,
        }
        results.append((rel_dict, tgt_dict))
    return results


def _build_path_record(
    entities: Sequence[Dict[str, Any]],
    rels: Sequence[Dict[str, Any]],
    as_of_dt: Optional[Any],
) -> Dict[str, Any]:
    path_id = _compute_path_id([e["id"] for e in entities], [r["id"] for r in rels])
    temp_eval = evaluate_path_temporal_eligibility(rels, as_of=as_of_dt)

    seg_classes = [_classify_segment_evidence(r) for r in rels]
    has_cfg = "CONFIGURED" in seg_classes
    has_obs = "OBSERVED" in seg_classes

    if temp_eval.status == TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE:
        overall_cls = GCPOverallPathClassification.TEMPORALLY_INVALID
    elif has_obs and has_cfg:
        overall_cls = GCPOverallPathClassification.HYBRID_CONFIGURED_AND_OBSERVED
    elif has_obs and not has_cfg:
        overall_cls = GCPOverallPathClassification.FULLY_OBSERVED
    elif has_cfg:
        overall_cls = GCPOverallPathClassification.CONFIGURED_ONLY
    else:
        overall_cls = GCPOverallPathClassification.INSUFFICIENT_EVIDENCE

    scenario_type = _classify_scenario(entities, rels)
    scopes = [
        e.get("account_scope_id")
        for e in entities
        if e.get("account_scope_id") and e.get("account_scope_id") not in ("UNSCOPED", "GLOBAL")
    ]
    is_cross_project = len(set(scopes)) > 1
    providers = sorted({e.get("provider") for e in entities if e.get("provider")})
    is_cross_cloud = len(providers) > 1

    segments: List[Dict[str, Any]] = []
    for idx, rel in enumerate(rels):
        src_e = entities[idx]
        dst_e = entities[idx + 1]
        segments.append({
            "step": idx + 1,
            "relationship_id": rel["id"],
            "relationship_type": rel["relationship_type"],
            "source_id": src_e["id"],
            "source_name": src_e.get("canonical_name"),
            "target_id": dst_e["id"],
            "target_name": dst_e.get("canonical_name"),
            "evidence_classification": seg_classes[idx],
            "observed_at": rel.get("observed_at"),
            "method_name": (rel.get("attributes") or {}).get("method_name"),
            "caller_ip": (rel.get("attributes") or {}).get("caller_ip"),
            "evidence_snippet": rel.get("evidence_snippet"),
        })

    mitre = []
    rtypes = {r["relationship_type"] for r in rels}
    if "ASSUMED_IDENTITY" in rtypes or "CAN_ASSUME" in rtypes:
        mitre.append({"technique_id": "T1550.001", "name": "Use Alternate Authentication Material / SA Token"})
    if any("createserviceaccountkey" in ((r.get("attributes") or {}).get("method_name") or "").lower() for r in rels):
        mitre.append({"technique_id": "T1098.001", "name": "Additional Cloud Credentials (SA Key)"})
    if "ACCESSED_RESOURCE" in rtypes:
        mitre.append({"technique_id": "T1530", "name": "Data from Cloud Storage / Secret Manager"})
    if is_cross_cloud:
        mitre.append({"technique_id": "T1078.004", "name": "Valid Accounts: Cloud Accounts (GKE Workload Identity)"})

    start_e = entities[0]
    end_e = entities[-1]
    return {
        "path_id": path_id,
        "scenario_type": scenario_type,
        "overall_evidence_classification": overall_cls,
        "temporal_eligibility": temp_eval.status,
        "is_temporally_valid": temp_eval.is_eligible,
        "confidence_score": _score_confidence(overall_cls, temp_eval.status, is_cross_project),
        "hop_count": len(rels),
        "is_cross_project": is_cross_project,
        "is_cross_cloud": is_cross_cloud,
        "starting_principal": {
            "id": start_e["id"],
            "canonical_name": start_e.get("canonical_name"),
            "entity_type": start_e.get("entity_type"),
            "entity_subtype": start_e.get("sub_type") or start_e.get("entity_subtype"),
            "account_scope_id": start_e.get("account_scope_id"),
            "provider": start_e.get("provider"),
        },
        "target_resource": {
            "id": end_e["id"],
            "canonical_name": end_e.get("canonical_name"),
            "entity_type": end_e.get("entity_type"),
            "entity_subtype": end_e.get("sub_type") or end_e.get("entity_subtype"),
            "account_scope_id": end_e.get("account_scope_id"),
            "provider": end_e.get("provider"),
        },
        "segments": segments,
        "mitre_techniques": mitre,
        "explanation": (
            f"{scenario_type} from '{start_e.get('canonical_name')}' to '{end_e.get('canonical_name')}' "
            f"across {len(rels)} hop(s) [{overall_cls}; temporal={temp_eval.status}]."
        ),
    }


def find_gcp_identity_attack_paths(
    graph_db: Any,
    start_entity_id: str,
    *,
    max_depth: int = 4,
    max_paths: int = 50,
    as_of: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Correlate configured GCP IAM bindings (`CAN_ASSUME`, `GRANTS_PERMISSION_ON`),
    Cloud Audit telemetry (`ASSUMED_IDENTITY`, `INVOKED_CONTROL_PLANE`, `ACCESSED_RESOURCE`),
    and GKE Workload Identity bridges into explainable, bounded multi-hop paths.
    """
    depth_cap = max(1, min(int(max_depth), 5))
    as_of_dt = parse_as_of_timestamp(as_of) if as_of is not None else None
    cutoff_iso = as_of_dt.strftime("%Y-%m-%dT%H:%M:%SZ") if as_of_dt else None

    conn = graph_db.conn
    start_ent = _fetch_entity(conn, start_entity_id)
    if not start_ent:
        return {
            "status": "ENTITY_NOT_FOUND",
            "start_entity_id": start_entity_id,
            "as_of": cutoff_iso,
            "path_count": 0,
            "paths": [],
        }

    discovered: List[Dict[str, Any]] = []
    seen_path_ids: Set[str] = set()

    def _dfs(
        curr_entities: List[Dict[str, Any]],
        curr_rels: List[Dict[str, Any]],
        visited_ids: Set[str],
    ) -> None:
        if len(discovered) >= max_paths:
            return
        if curr_rels:
            rec = _build_path_record(curr_entities, curr_rels, as_of_dt)
            # Record meaningful multi-hop paths or direct runtime/escalation targets
            is_notable = (
                len(curr_rels) >= 2
                or curr_rels[-1]["relationship_type"] in ("ASSUMED_IDENTITY", "INVOKED_CONTROL_PLANE", "ACCESSED_RESOURCE", "CAN_ASSUME")
            )
            if is_notable and rec["path_id"] not in seen_path_ids:
                seen_path_ids.add(rec["path_id"])
                discovered.append(rec)

        if len(curr_rels) >= depth_cap:
            return

        last_id = curr_entities[-1]["id"]
        for rel, tgt in _fetch_outgoing_edges(conn, last_id, cutoff_iso):
            if tgt["id"] in visited_ids:
                continue
            _dfs(
                [*curr_entities, tgt],
                [*curr_rels, rel],
                visited_ids | {tgt["id"]},
            )
            if len(discovered) >= max_paths:
                break

    _dfs([start_ent], [], {start_ent["id"]})

    # Prioritize fully observed & higher-hop escalation chains
    rank_order = {
        GCPOverallPathClassification.FULLY_OBSERVED: 0,
        GCPOverallPathClassification.HYBRID_CONFIGURED_AND_OBSERVED: 1,
        GCPOverallPathClassification.CONFIGURED_ONLY: 2,
        GCPOverallPathClassification.INSUFFICIENT_EVIDENCE: 3,
        GCPOverallPathClassification.TEMPORALLY_INVALID: 4,
    }
    discovered.sort(
        key=lambda p: (
            rank_order.get(p["overall_evidence_classification"], 9),
            -p["confidence_score"],
            -p["hop_count"],
            p["path_id"],
        )
    )

    return {
        "status": "COMPLETED",
        "provider": "gcp",
        "start_entity_id": start_entity_id,
        "start_entity_name": start_ent.get("canonical_name"),
        "as_of": cutoff_iso,
        "max_depth": depth_cap,
        "path_count": len(discovered),
        "paths": discovered,
    }
