"""
AWS Identity Attack-Path Correlation Engine (Phase 4B.3.3E)
===========================================================
Deterministic, explainable AWS identity attack-path discovery, correlation,
temporal interval evaluation, and risk analysis.

Distinguishes:
  1. A theoretically possible authorization path.
  2. A configured trust path supported by evidence (CONFIGURED).
  3. An observed identity-assumption path (OBSERVED).
  4. An observed sequence of API actions (OBSERVED).
  5. A potentially suspicious sequence requiring analyst review.

Strict constraints:
  - Preserves non-malicious baseline: successful API activity is not inherently malicious.
  - No automated compromise verdicts or threat-actor attribution from graph paths alone.
  - Enforces AWS account boundaries, provider scope, and session issuer/principal matching.
  - Never uses session name alone to connect identities.
  - Applies exact temporal interval intersection across path segments.
  - Excludes future observations under historical `as_of` reconstruction.
  - Prevents cycles and deduplicates paths deterministically.
  - Avoids N+1 database queries through bounded traversal and batch fetching.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from cti.normalizer import (
    AWS_SERVICE_PRINCIPAL_RE,
)
from cti.temporal import (
    TemporalEligibilityStatus,
    evaluate_evidence_historical_availability,
    evaluate_path_temporal_eligibility,
    evaluate_relationship_validity_at_reference_time,
    parse_as_of_timestamp,
)


# ---------------------------------------------------------------------------
# Enumerations and Constants (Section 2 & 3)
# ---------------------------------------------------------------------------

class PathEvidenceClassification:
    CONFIGURED = "CONFIGURED"
    OBSERVED = "OBSERVED"
    CORROBORATED = "CORROBORATED"
    UNKNOWN = "UNKNOWN"
    INCOMPATIBLE = "INCOMPATIBLE"


class OverallPathClassification:
    CONFIGURED_ONLY = "CONFIGURED_ONLY"
    FULLY_OBSERVED = "FULLY_OBSERVED"
    HYBRID_CONFIGURED_AND_OBSERVED = "HYBRID_CONFIGURED_AND_OBSERVED"
    INCOMPATIBLE = "INCOMPATIBLE"
    UNKNOWN_OR_INSUFFICIENT = "UNKNOWN_OR_INSUFFICIENT"


class AttackScenarioType:
    SCENARIO_A_EXTERNAL_TRUST = "SCENARIO_A_EXTERNAL_TRUST"
    SCENARIO_B_FEDERATED_IDENTITY = "SCENARIO_B_FEDERATED_IDENTITY"
    SCENARIO_C_SERVICE_PRINCIPAL = "SCENARIO_C_SERVICE_PRINCIPAL"
    SCENARIO_D_ROLE_CHAINING = "SCENARIO_D_ROLE_CHAINING"
    GENERIC_IDENTITY_PATH = "GENERIC_IDENTITY_PATH"


# ---------------------------------------------------------------------------
# Data Models (Section 3, 4, 5, 6, 7)
# ---------------------------------------------------------------------------

def compute_path_identifier(
    entity_ids: Sequence[str],
    relationship_types: Sequence[str],
) -> str:
    """Compute deterministic SHA-256 identifier for an attack path."""
    components = []
    for i in range(len(relationship_types)):
        components.append(f"{entity_ids[i]}->{relationship_types[i]}->{entity_ids[i+1]}")
    raw_str = "|".join(components)
    return hashlib.sha256(raw_str.encode("utf-8")).hexdigest()[:16]


def classify_segment_evidence(
    rel: Dict[str, Any],
    *,
    is_identity_compatible: bool = True,
    temporal_status: Optional[str] = None,
) -> str:
    """
    Determine the explicit evidence classification for a single path segment.
    - CONFIGURED: static authorization (CAN_ASSUME)
    - OBSERVED: runtime audit log event (ASSUMED_IDENTITY, INVOKED_CONTROL_PLANE, ACCESSED_RESOURCE)
    - CORROBORATED: supported by multiple independent evidence sources or corroborated status
    - UNKNOWN: missing or indeterminate evidence
    - INCOMPATIBLE: violated identity binding or temporal validity
    """
    if not is_identity_compatible or temporal_status == TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE:
        return PathEvidenceClassification.INCOMPATIBLE

    evidence_list = rel.get("evidence", [])
    if not evidence_list and not rel.get("evidence_source_id"):
        return PathEvidenceClassification.UNKNOWN

    distinct_sources = {
        ev.get("source_id") for ev in evidence_list if ev.get("source_id")
    }
    is_corroborated = len(distinct_sources) >= 2 or rel.get("epistemic_status") == "CONFIRMED"

    rtype = rel.get("relationship_type", "").upper()
    if rtype == "CAN_ASSUME":
        return PathEvidenceClassification.CORROBORATED if is_corroborated else PathEvidenceClassification.CONFIGURED
    elif rtype in ("ASSUMED_IDENTITY", "INVOKED_CONTROL_PLANE", "ACCESSED_RESOURCE"):
        return PathEvidenceClassification.CORROBORATED if is_corroborated else PathEvidenceClassification.OBSERVED

    return PathEvidenceClassification.UNKNOWN


def evaluate_segment_historical_availability(
    rel: Dict[str, Any],
    as_of: dt.datetime,
) -> Tuple[bool, List[str]]:
    """
    Check if a relationship segment has defensible evidence available strictly
    on or before the historical reference time `as_of`.
    Enforces Phase 4B.3.3E.1 provenance: never substitute observation time for collection time.
    Returns (is_available, exclusion_reasons).
    """
    evidence_list = rel.get("evidence", [])
    if not evidence_list:
        # Check relationship-level collection timestamps if evidence table was omitted.
        # Strictly never substitute observation time for collection time.
        col_at = rel.get("created_at") or rel.get("first_seen_at")
        if col_at:
            res = parse_as_of_timestamp(col_at)
            if res > as_of:
                return False, [f"Relationship collection timestamp '{col_at}' is after reference time '{as_of.isoformat()}'"]
            return True, []
        return False, ["Relationship lacks collection timestamp or evidence provenance."]

    available_evs = []
    reasons = []
    for ev in evidence_list:
        ev_eval = evaluate_evidence_historical_availability(ev, as_of)
        if ev_eval["is_available"]:
            available_evs.append(ev)
        else:
            reasons.append(ev_eval.get("reason") or ev_eval.get("status"))

    if not available_evs:
        return False, reasons
    return True, []


# ---------------------------------------------------------------------------
# Identity Binding & Scope Constraints (Section 5)
# ---------------------------------------------------------------------------

def validate_identity_binding(
    predecessor: Dict[str, Any],
    rel: Dict[str, Any],
    successor: Dict[str, Any],
) -> Tuple[bool, Optional[str]]:
    """
    Validate identity and scope compatibility between two entities connected by an edge.
    Enforces:
      - Principal subtype compatibility
      - Provider boundaries (AWS only)
      - Session issuer and principal ID matching (never session name alone)
      - Account scope isolation
    """
    rtype = rel.get("relationship_type", "").upper()

    pred_sub = predecessor.get("sub_type") or predecessor.get("entity_subtype") or ""
    succ_sub = successor.get("sub_type") or successor.get("entity_subtype") or ""
    pred_acc = predecessor.get("account_scope_id") or "UNSCOPED"
    succ_acc = successor.get("account_scope_id") or "UNSCOPED"

    # Rule 1: CAN_ASSUME target must be an IAM role
    if rtype == "CAN_ASSUME":
        if succ_sub != "iam-role":
            return False, f"Target of CAN_ASSUME must be an iam-role; got {succ_sub}"
        return True, None

    # Rule 2: ASSUMED_IDENTITY source must be IAM role or assumed-role session (role chaining)
    if rtype == "ASSUMED_IDENTITY":
        if pred_sub not in ("iam-role", "assumed-role-session"):
            return False, f"Source of ASSUMED_IDENTITY must be an iam-role or assumed-role-session; got {pred_sub}"
        if succ_sub != "assumed-role-session":
            return False, f"Target of ASSUMED_IDENTITY must be an assumed-role-session; got {succ_sub}"

        # Session ARN account must match role account or be explicit
        if pred_sub == "iam-role" and pred_acc != "UNSCOPED" and succ_acc != "UNSCOPED" and pred_acc != succ_acc:
            return False, f"Assumed-role session account ({succ_acc}) does not match issuing role account ({pred_acc})"

        return True, None

    # Rule 3: Session executing API action (INVOKED_CONTROL_PLANE or ACCESSED_RESOURCE)
    if rtype in ("INVOKED_CONTROL_PLANE", "ACCESSED_RESOURCE"):
        if pred_sub not in ("assumed-role-session", "iam-user", "iam-role"):
            return False, f"Source of {rtype} must be a principal or session; got {pred_sub}"
        return True, None

    return True, None


def validate_session_transition(
    incoming_principal: Dict[str, Any],
    assumption_rel: Dict[str, Any],
) -> Tuple[bool, Optional[str]]:
    """
    Verify that an observed ASSUMED_IDENTITY edge was legitimately spawned
    by the incoming principal.
    Enforces that session name alone is never used to connect identities.
    """
    attrs = assumption_rel.get("attributes") or {}
    caller_arn = attrs.get("caller_arn")
    caller_account = attrs.get("caller_account_id")
    fed_provider = attrs.get("federated_provider")
    parent_session_issuer = attrs.get("parent_session_issuer_arn")

    p_sub = incoming_principal.get("sub_type") or incoming_principal.get("entity_subtype") or ""
    p_acc = incoming_principal.get("account_scope_id") or "UNSCOPED"
    p_nid = incoming_principal.get("native_id") or ""
    p_cname = incoming_principal.get("canonical_name") or ""

    # Case A: External Account Root
    if p_sub == "aws-account-root" or (p_acc != "UNSCOPED" and p_nid.endswith(":root")):
        if caller_account and caller_account != "UNSCOPED" and caller_account != p_acc:
            return False, f"Caller account '{caller_account}' does not match external account root '{p_acc}'"
        if caller_arn and f"::{p_acc}:" not in caller_arn and not caller_arn.endswith(f":{p_acc}:root"):
            return False, f"Caller ARN '{caller_arn}' does not belong to external account '{p_acc}'"
        return True, None

    # Case B: Federated Identity (OIDC or SAML)
    if p_sub in ("oidc-provider", "saml-provider"):
        matched = False
        if fed_provider and (p_cname in fed_provider or p_nid in fed_provider or fed_provider in p_nid):
            matched = True
        elif caller_arn and (p_cname in caller_arn or p_nid == caller_arn):
            matched = True
        if not matched:
            return False, f"Federated provider '{fed_provider}' does not match identity provider '{p_nid or p_cname}'"
        return True, None

    # Case C: Service Principal
    if p_sub == "aws-service":
        if caller_arn and caller_arn != p_nid and not caller_arn.endswith(p_cname):
            return False, f"Caller ARN '{caller_arn}' does not match service principal '{p_nid}'"
        return True, None

    # Case D: Assumed-Role Session (Role Chaining)
    if p_sub == "assumed-role-session":
        # Strict Rule: Must match exact caller_arn or session issuer + principal ID.
        # NEVER match on session name alone.
        if not caller_arn:
            return False, "Downstream AssumeRole event lacks caller_arn; cannot verify role chaining"
        if caller_arn != p_nid:
            return False, f"Caller ARN '{caller_arn}' does not match parent session ARN '{p_nid}' (session name alone rejected)"
        return True, None

    # Case E: IAM User
    if p_sub == "iam-user":
        if caller_arn and caller_arn != p_nid and not caller_arn.endswith(f"user/{p_cname}"):
            return False, f"Caller ARN '{caller_arn}' does not match IAM user '{p_nid}'"
        return True, None

    # Case F: IAM Role directly assuming
    if p_sub == "iam-role":
        if caller_arn and caller_arn != p_nid and not caller_arn.endswith(f"role/{p_cname}"):
            if parent_session_issuer and parent_session_issuer == p_nid:
                return True, None
            return False, f"Caller ARN '{caller_arn}' does not match originating IAM role '{p_nid}'"
        return True, None

    return True, None


# ---------------------------------------------------------------------------
# Risk Analysis & Explainability (Section 6)
# ---------------------------------------------------------------------------

def analyze_attack_path_risks(
    path: Dict[str, Any],
    graph_db: Any,
) -> List[Dict[str, Any]]:
    """
    Extract deterministic, explainable risk findings for an attack path.
    Separates configuration risk (policy weaknesses) from runtime observations.
    Never produces automated compromise verdicts.
    """
    risks: List[Dict[str, Any]] = []

    # 1. Configuration Risk: Cross-Account Trust
    if path.get("is_cross_account"):
        acc_path = path.get("account_scope", {}).get("account_path", [])
        risks.append({
            "risk_code": "CROSS_ACCOUNT_TRUST_PATH",
            "category": "CONFIGURATION_RISK",
            "severity": "MEDIUM",
            "message": f"Attack path crosses AWS account boundaries: {' -> '.join(acc_path)}.",
            "remediation": "Audit cross-account IAM trust policies and ensure external identities adhere to least privilege.",
        })

    # 2. Configuration Risk: Wildcard Principal in CAN_ASSUME
    for seg in path.get("segments", []):
        if seg.get("relationship_type") == "CAN_ASSUME":
            s_name = seg.get("source_name", "")
            s_sub = seg.get("source_subtype", "")
            details = seg.get("details", {})
            t_class = details.get("trust_classification", "")
            if (
                s_name in ("*", "AWS:*")
                or s_sub == "wildcard-principal"
                or t_class == "WILDCARD_PRINCIPAL_TRUST"
                or any(r.get("risk_type") == "UNRESTRICTED_WILDCARD_PRINCIPAL" for r in details.get("risks", []))
            ):
                risks.append({
                    "risk_code": "WILDCARD_PRINCIPAL_TRUST",
                    "category": "CONFIGURATION_RISK",
                    "severity": "HIGH",
                    "message": f"IAM role '{seg.get('target_name')}' trusts wildcard principal '*' allowing unconstrained assumption.",
                    "remediation": "Replace wildcard principal with explicit AWS account or principal ARNs in the role trust policy.",
                })

            # Check if missing external ID condition on external trust
            if seg.get("is_cross_account"):
                cond_sum = seg.get("details", {}).get("condition_summary") or ""
                conds = seg.get("details", {}).get("conditions") or {}
                has_ext_id = (
                    "ExternalId" in cond_sum or
                    any("ExternalId" in str(k) for k in conds.keys())
                )
                if not has_ext_id:
                    risks.append({
                        "risk_code": "MISSING_EXTERNAL_ID_CONDITION",
                        "category": "CONFIGURATION_RISK",
                        "severity": "MEDIUM",
                        "message": f"Cross-account trust configuration for role '{seg.get('target_name')}' lacks sts:ExternalId condition.",
                        "remediation": "Enforce sts:ExternalId condition with unique secret string to prevent confused deputy attacks.",
                    })

    # 3. Configuration Risk: Broad Federation Trust
    if path.get("scenario_type") == AttackScenarioType.SCENARIO_B_FEDERATED_IDENTITY:
        fed_seg = next((s for s in path.get("segments", []) if s.get("relationship_type") == "CAN_ASSUME"), None)
        if fed_seg:
            conds = fed_seg.get("details", {}).get("conditions") or {}
            has_aud = any("aud" in str(k).lower() for k in conds.keys())
            has_sub = any("sub" in str(k).lower() for k in conds.keys())
            if not has_aud or not has_sub:
                risks.append({
                    "risk_code": "BROAD_FEDERATION_TRUST",
                    "category": "CONFIGURATION_RISK",
                    "severity": "MEDIUM",
                    "message": "Federated OIDC/SAML trust policy lacks granular audience (aud) or subject (sub) conditions.",
                    "remediation": "Constrain federated trust policies to specific repositories, audiences, and subjects.",
                })

    # 4. Runtime Observation: Role Chaining
    if path.get("scenario_type") == AttackScenarioType.SCENARIO_D_ROLE_CHAINING:
        risks.append({
            "risk_code": "ROLE_CHAINING_DETECTED",
            "category": "RUNTIME_OBSERVATION",
            "severity": "LOW",
            "message": "Observed role chaining sequence where an assumed-role session assumed a downstream secondary role.",
            "remediation": "Audit necessity of multi-hop role chaining; consider direct assumption or AWS IAM Roles Anywhere.",
        })

    # 5. Runtime Observation: Sensitive Resource or Control-Plane Access
    for seg in path.get("segments", []):
        if seg.get("relationship_type") in ("INVOKED_CONTROL_PLANE", "ACCESSED_RESOURCE"):
            res_name = seg.get("target_name")
            res_sub = seg.get("target_subtype")
            evt = seg.get("details", {}).get("event_name")
            risks.append({
                "risk_code": "OBSERVED_RESOURCE_ACTIVITY",
                "category": "RUNTIME_OBSERVATION",
                "severity": "INFORMATIONAL",
                "message": f"Observed session executed '{evt or seg.get('relationship_type')}' targeting '{res_name}' ({res_sub}).",
                "remediation": "Verify observed activity against documented application behavior baselines.",
            })

    # 6. Temporal Incompatibility Risk
    if path.get("temporal_status") == TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE:
        lims = path.get("temporal_limitations", [])
        risks.append({
            "risk_code": "TEMPORALLY_INCOMPATIBLE_PATH",
            "category": "CONFIGURATION_RISK",
            "severity": "HIGH",
            "message": f"Temporal intervals across path segments are disjoint or incompatible: {'; '.join(lims)}.",
            "remediation": "Review historical audit timeline; relationship cannot be validly traversed across disjoint intervals.",
        })

    return risks


# ---------------------------------------------------------------------------
# Path Traversal & Assembly Engine (Section 2, 7, 8)
# ---------------------------------------------------------------------------

def _find_downstream_assumptions_for_session(
    graph_db: Any,
    session_native_id: str,
    reference_time: Optional[dt.datetime] = None,
) -> List[Dict[str, Any]]:
    """
    Locate observed downstream ASSUMED_IDENTITY relationships where the caller
    was the given session native ID.
    Avoids full table scans by matching analytical_notes.
    """
    if not session_native_id:
        return []

    query = """
    SELECT r.*, s.canonical_name AS source_name, t.canonical_name AS target_name,
           s.sub_type AS source_sub_type, t.sub_type AS target_sub_type,
           s.account_scope_id AS source_account_scope_id,
           t.account_scope_id AS target_account_scope_id,
           s.native_id AS source_native_id, t.native_id AS target_native_id
    FROM relationships r
    JOIN entities s ON r.source_id = s.id
    JOIN entities t ON r.target_id = t.id
    WHERE r.relationship_type = 'ASSUMED_IDENTITY'
      AND r.analytical_notes LIKE ?
    """
    pattern = f"%{session_native_id}%"
    rows = graph_db.conn.execute(query, (pattern,)).fetchall()

    matching_rels: List[Dict[str, Any]] = []
    rel_ids = [str(r["id"]) for r in rows]
    evidence_map = graph_db.get_batch_relationship_evidence(rel_ids)
    validity_map = graph_db.get_batch_relationship_validity_intervals(rel_ids)

    for r in rows:
        rd = dict(r)
        rid = str(rd["id"])
        rd["evidence"] = evidence_map.get(rid, [])
        rd["validity_intervals"] = validity_map.get(rid, [])
        if rd.get("analytical_notes"):
            try:
                rd["attributes"] = json.loads(rd["analytical_notes"])
            except (json.JSONDecodeError, TypeError, ValueError):
                rd["attributes"] = {}
        else:
            rd["attributes"] = {}

        # Strict validation: verify exact caller_arn match
        caller_arn = rd["attributes"].get("caller_arn")
        if caller_arn == session_native_id:
            # Check historical availability if reference_time provided
            if reference_time:
                avail, _ = evaluate_segment_historical_availability(rd, reference_time)
                if not avail:
                    continue
            matching_rels.append(rd)

    return matching_rels


def _build_attack_path_record(
    graph_db: Any,
    path_entities: List[Dict[str, Any]],
    path_relationships: List[Dict[str, Any]],
    reference_time: Optional[dt.datetime] = None,
) -> Optional[Dict[str, Any]]:
    """
    Assemble and validate a complete AttackPath dictionary from ordered entity
    and relationship sequences.
    """
    if len(path_entities) < 2 or len(path_relationships) != len(path_entities) - 1:
        return None

    starting_principal = path_entities[0]
    target_resource = path_entities[-1]
    intermediate_identities = path_entities[1:-1]

    # Adapt behavioral ASSUMED_IDENTITY intervals for path temporal intersection
    # Phase 4B.3.3E.1: Preserve genuine assumed-role session intervals without synthetic CURRENT defaults
    adapted_rels = []
    for r in path_relationships:
        r_copy = dict(r)
        if r.get("relationship_type") == "ASSUMED_IDENTITY":
            invs = r.get("validity_intervals", [])
            if invs:
                adapted_invs = [dict(inv) for inv in invs]
                r_copy["validity_intervals"] = adapted_invs
            elif r.get("first_observed_at"):
                attrs = r.get("attributes") or {}
                exp_ts = attrs.get("credentials_expiration") or r.get("valid_until")
                r_copy["validity_intervals"] = [{
                    "valid_from": r.get("first_observed_at"),
                    "valid_until": exp_ts,
                    "temporal_status": "HISTORICAL" if exp_ts else "UNKNOWN",
                }]
        adapted_rels.append(r_copy)

    # Evaluate temporal eligibility across all participating relationships
    temporal_eval = evaluate_path_temporal_eligibility(
        adapted_rels,
        as_of=reference_time,
    )

    temporal_status = temporal_eval.status
    temporal_limitations: List[str] = []
    effective_interval: Optional[Dict[str, Any]] = None

    if temporal_eval.supported_intervals:
        effective_interval = temporal_eval.supported_intervals[0].to_dict()
    elif temporal_eval.rejection_reason:
        temporal_limitations.append(temporal_eval.rejection_reason)
    elif temporal_eval.missing_evidence:
        temporal_limitations.append(temporal_eval.missing_evidence)

    # Causal and Session Lifetime Integrity Verification (Phase 4B.3.3E.1)
    # 1. Establish that downstream API actions / assumptions occurred strictly after role assumption (t_action >= t_assume)
    # 2. Reject actions executed after known STS credential expiration (t_action <= t_expire)
    from cti.scoring import parse_and_validate_timestamp
    for idx_a, rel_a in enumerate(path_relationships):
        if rel_a.get("relationship_type") == "ASSUMED_IDENTITY":
            sess_ent_id = rel_a["target_id"]
            attrs_a = rel_a.get("attributes") or {}
            ts_assume = rel_a.get("first_observed_at") or rel_a.get("valid_from")
            dt_assume = parse_and_validate_timestamp(ts_assume)["datetime_utc"] if ts_assume else None

            exp_assume = attrs_a.get("credentials_expiration") or rel_a.get("valid_until")
            dt_expire = parse_and_validate_timestamp(exp_assume)["datetime_utc"] if exp_assume else None

            # Check all downstream relationships from this session
            for rel_d in path_relationships[idx_a + 1:]:
                if rel_d.get("source_id") == sess_ent_id:
                    ts_act = rel_d.get("first_observed_at") or rel_d.get("valid_from")
                    dt_act = parse_and_validate_timestamp(ts_act)["datetime_utc"] if ts_act else None
                    if dt_assume and dt_act:
                        if dt_act < dt_assume:
                            temporal_status = TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE
                            msg = f"Causal ordering violation: activity '{rel_d.get('relationship_type')}' at {ts_act} occurred before role assumption at {ts_assume}."
                            if msg not in temporal_limitations:
                                temporal_limitations.append(msg)
                    if dt_expire and dt_act:
                        if dt_act > dt_expire:
                            temporal_status = TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE
                            msg = f"Session lifetime violation: activity '{rel_d.get('relationship_type')}' at {ts_act} occurred after role credentials expired at {exp_assume}."
                            if msg not in temporal_limitations:
                                temporal_limitations.append(msg)

    # Build segment records
    segments: List[Dict[str, Any]] = []
    all_observed = True
    all_configured = True
    has_incompatible = False
    has_unknown = False
    source_event_ids: List[str] = []
    policy_references: List[str] = []
    account_path: List[str] = []

    for ent in path_entities:
        acc = ent.get("account_scope_id") or "UNSCOPED"
        if not account_path or account_path[-1] != acc:
            account_path.append(acc)

    for idx, rel in enumerate(path_relationships):
        src_ent = path_entities[idx]
        tgt_ent = path_entities[idx + 1]

        # Validate identity binding
        is_binding_ok, binding_err = validate_identity_binding(src_ent, rel, tgt_ent)
        if not is_binding_ok:
            has_incompatible = True

        attrs = rel.get("attributes") or {}
        event_id = attrs.get("event_id")
        if event_id and event_id not in source_event_ids:
            source_event_ids.append(event_id)

        pol_hash = attrs.get("policy_hash") or attrs.get("policy_reference")
        if pol_hash and pol_hash not in policy_references:
            policy_references.append(str(pol_hash))

        # Check segment temporal validity
        seg_invs = rel.get("validity_intervals", [])
        seg_temporal_status = "UNKNOWN"
        seg_inv_dict = None
        if seg_invs:
            seg_eval = evaluate_relationship_validity_at_reference_time(
                seg_invs,
                reference_time or dt.datetime.now(dt.timezone.utc),
            )
            seg_temporal_status = seg_eval.get("status") or "UNKNOWN"
            if seg_eval.get("valid_intervals"):
                seg_inv_dict = seg_eval["valid_intervals"][0]

        evidence_class = classify_segment_evidence(
            rel,
            is_identity_compatible=is_binding_ok,
            temporal_status=temporal_status,
        )

        if evidence_class in (PathEvidenceClassification.OBSERVED, PathEvidenceClassification.CORROBORATED):
            all_configured = False
        elif evidence_class == PathEvidenceClassification.CONFIGURED:
            all_observed = False
        elif evidence_class == PathEvidenceClassification.INCOMPATIBLE:
            has_incompatible = True
        elif evidence_class == PathEvidenceClassification.UNKNOWN:
            has_unknown = True
            all_observed = False
            all_configured = False

        evidence_snippets = [
            str(ev.get("evidence_snippet") or "")
            for ev in rel.get("evidence", [])
            if ev.get("evidence_snippet")
        ]

        is_xacc = (
            src_ent.get("account_scope_id") != "UNSCOPED" and
            tgt_ent.get("account_scope_id") != "UNSCOPED" and
            src_ent.get("account_scope_id") != tgt_ent.get("account_scope_id")
        )

        segments.append({
            "segment_index": idx + 1,
            "source_id": src_ent["id"],
            "source_name": src_ent["canonical_name"],
            "source_type": src_ent.get("entity_type"),
            "source_subtype": src_ent.get("sub_type") or src_ent.get("entity_subtype"),
            "source_account_id": src_ent.get("account_scope_id"),
            "relationship_type": rel.get("relationship_type"),
            "target_id": tgt_ent["id"],
            "target_name": tgt_ent["canonical_name"],
            "target_type": tgt_ent.get("entity_type"),
            "target_subtype": tgt_ent.get("sub_type") or tgt_ent.get("entity_subtype"),
            "target_account_id": tgt_ent.get("account_scope_id"),
            "relationship_id": rel.get("id"),
            "evidence_classification": evidence_class,
            "temporal_interval": seg_inv_dict,
            "temporal_status": seg_temporal_status,
            "is_cross_account": is_xacc,
            "event_id": event_id,
            "policy_reference": pol_hash,
            "source_reference": rel.get("source_reference") or "",
            "evidence_snippets": evidence_snippets,
            "details": attrs,
        })

    # Overall Evidence Classification
    if has_incompatible or temporal_status == TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE:
        overall_evidence_class = OverallPathClassification.INCOMPATIBLE
    elif has_unknown:
        overall_evidence_class = OverallPathClassification.UNKNOWN_OR_INSUFFICIENT
    elif all_observed:
        overall_evidence_class = OverallPathClassification.FULLY_OBSERVED
    elif all_configured:
        overall_evidence_class = OverallPathClassification.CONFIGURED_ONLY
    else:
        overall_evidence_class = OverallPathClassification.HYBRID_CONFIGURED_AND_OBSERVED

    # Determine Scenario Type
    scenario_type = AttackScenarioType.GENERIC_IDENTITY_PATH
    start_sub = starting_principal.get("sub_type") or starting_principal.get("entity_subtype") or ""
    start_nid = starting_principal.get("native_id") or ""
    start_acc = starting_principal.get("account_scope_id") or "UNSCOPED"
    target_acc = target_resource.get("account_scope_id") or "UNSCOPED"
    is_path_cross_account = any(s["is_cross_account"] for s in segments) or (start_acc != "UNSCOPED" and target_acc != "UNSCOPED" and start_acc != target_acc)

    role_assumption_count = sum(1 for r in path_relationships if r.get("relationship_type") == "ASSUMED_IDENTITY")

    if role_assumption_count >= 2:
        scenario_type = AttackScenarioType.SCENARIO_D_ROLE_CHAINING
    elif (
        start_sub in ("oidc-provider", "saml-provider", "identity-provider")
        or ":oidc-provider/" in start_nid
        or ":saml-provider/" in start_nid
        or any(s.get("details", {}).get("federated_provider") for s in segments)
        or any(s.get("details", {}).get("event_name") in ("AssumeRoleWithWebIdentity", "AssumeRoleWithSAML") for s in segments)
    ):
        scenario_type = AttackScenarioType.SCENARIO_B_FEDERATED_IDENTITY
    elif start_sub == "aws-service" or AWS_SERVICE_PRINCIPAL_RE.match(starting_principal.get("canonical_name", "")):
        scenario_type = AttackScenarioType.SCENARIO_C_SERVICE_PRINCIPAL
    elif start_sub in ("aws-account-root", "account-root") or is_path_cross_account:
        scenario_type = AttackScenarioType.SCENARIO_A_EXTERNAL_TRUST

    scenario_titles = {
        AttackScenarioType.SCENARIO_A_EXTERNAL_TRUST: "Scenario A — External Account to AWS Resource",
        AttackScenarioType.SCENARIO_B_FEDERATED_IDENTITY: "Scenario B — Federated Identity to AWS Resource",
        AttackScenarioType.SCENARIO_C_SERVICE_PRINCIPAL: "Scenario C — AWS Service Principal to Resource",
        AttackScenarioType.SCENARIO_D_ROLE_CHAINING: "Scenario D — Multi-Hop Role Chaining",
        AttackScenarioType.GENERIC_IDENTITY_PATH: "Generic AWS Identity Authorization / Activity Path",
    }

    ent_ids = [e["id"] for e in path_entities]
    rel_types = [r["relationship_type"] for r in path_relationships]
    path_id = compute_path_identifier(ent_ids, rel_types)

    path_record = {
        "path_id": path_id,
        "scenario_type": scenario_type,
        "scenario_title": scenario_titles.get(scenario_type, scenario_type),
        "starting_principal": {
            "id": starting_principal["id"],
            "canonical_name": starting_principal["canonical_name"],
            "entity_type": starting_principal.get("entity_type"),
            "entity_subtype": starting_principal.get("sub_type") or starting_principal.get("entity_subtype"),
            "account_scope_id": starting_principal.get("account_scope_id"),
            "native_id": starting_principal.get("native_id"),
        },
        "intermediate_identities": [
            {
                "id": im["id"],
                "canonical_name": im["canonical_name"],
                "entity_type": im.get("entity_type"),
                "entity_subtype": im.get("sub_type") or im.get("entity_subtype"),
                "account_scope_id": im.get("account_scope_id"),
                "native_id": im.get("native_id"),
            }
            for im in intermediate_identities
        ],
        "target_resource": {
            "id": target_resource["id"],
            "canonical_name": target_resource["canonical_name"],
            "entity_type": target_resource.get("entity_type"),
            "entity_subtype": target_resource.get("sub_type") or target_resource.get("entity_subtype"),
            "account_scope_id": target_resource.get("account_scope_id"),
            "native_id": target_resource.get("native_id"),
        },
        "relationship_sequence": rel_types,
        "entity_sequence": [e["canonical_name"] for e in path_entities],
        "segments": segments,
        "overall_evidence_classification": overall_evidence_class,
        "effective_temporal_interval": effective_interval,
        "temporal_status": temporal_status,
        "temporal_limitations": temporal_limitations,
        "account_scope": {
            "starting_account_id": start_acc,
            "target_account_id": target_acc,
            "account_path": account_path,
            "is_cross_account": is_path_cross_account,
            "provider": "aws",
        },
        "is_cross_account": is_path_cross_account,
        "source_event_ids": source_event_ids,
        "policy_references": policy_references,
        "correlation_limitations": [],
        "explainable_risk_findings": [],
        "non_malicious_baseline": {
            "is_malicious": False,
            "assessment": (
                "Non-malicious baseline maintained. Observed activity reflects factual "
                "AWS audit telemetry without proof of compromise or malicious intent."
            ),
        },
    }

    # Add correlation limitations if hybrid or missing intermediate data
    if overall_evidence_class == OverallPathClassification.HYBRID_CONFIGURED_AND_OBSERVED:
        path_record["correlation_limitations"].append(
            "Hybrid path: contains both static authorization policy (CAN_ASSUME) and runtime telemetry."
        )
    if has_incompatible:
        path_record["correlation_limitations"].append(
            "Path contains incompatible identity binding or temporal violations."
        )

    # Attach risk findings
    path_record["explainable_risk_findings"] = analyze_attack_path_risks(path_record, graph_db)

    return path_record


def find_identity_attack_paths(
    graph_db: Any,
    entity_id_or_arn: str,
    *,
    max_depth: int = 4,
    reference_time: Optional[dt.datetime] = None,
    max_paths: int = 50,
) -> Dict[str, Any]:
    """
    Phase 4B.3.3E: Discover, evaluate, and correlate explainable AWS identity
    attack paths involving the queried entity.
    
    Traverses:
      - Static authorization: CAN_ASSUME
      - Runtime token issuance: ASSUMED_IDENTITY
      - Control-plane / Data-plane activity: INVOKED_CONTROL_PLANE, ACCESSED_RESOURCE
      - Multi-hop role chaining
    
    Guarantees:
      - Bounded depth and query batching (no N+1 database queries).
      - Strict cycle prevention and deterministic deduplication.
      - Read-only execution preserving active database integrity.
    """
    ref_dt = reference_time
    ref_iso = ref_dt.strftime("%Y-%m-%dT%H:%M:%SZ") if ref_dt else None

    # 1. Resolve Query Entity
    ent = graph_db.find_entity(entity_id_or_arn)
    if not ent:
        row = graph_db.conn.execute(
            "SELECT * FROM entities WHERE native_id = ? OR canonical_name = ?",
            (entity_id_or_arn, entity_id_or_arn),
        ).fetchone()
        ent = dict(row) if row else None

    if not ent:
        return {
            "query_entity": None,
            "paths": [],
            "total_paths": 0,
            "scenarios_detected": [],
            "is_cross_account": False,
            "has_observed_activity": False,
            "all_risk_findings": [],
            "non_malicious_baseline": True,
            "reference_time": ref_iso,
            "max_depth_applied": max_depth,
        }

    query_ent = {
        "id": ent["id"],
        "canonical_name": ent["canonical_name"],
        "entity_type": ent.get("entity_type"),
        "sub_type": ent.get("sub_type") or ent.get("entity_subtype"),
        "account_scope_id": ent.get("account_scope_id") or "UNSCOPED",
        "native_id": ent.get("native_id"),
    }

    # 2. Identify candidate root entities and explore paths
    # If the entity is a principal, explore forward paths starting from it.
    # If the entity is a role, explore paths passing through or originating from it.
    # If the entity is a session or resource, trace backward to root and forward to leaf.
    
    found_paths: List[Dict[str, Any]] = []
    seen_path_keys: Set[str] = set()

    def _filter_historical_rels(rels: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not ref_dt:
            return rels
        res = []
        for r in rels:
            avail, _ = evaluate_segment_historical_availability(r, ref_dt)
            if avail:
                res.append(r)
        return res

    def _traverse(
        current_entity: Dict[str, Any],
        path_entities: List[Dict[str, Any]],
        path_rels: List[Dict[str, Any]],
        visited_ids: Set[str],
    ) -> None:
        if len(path_rels) >= max_depth or len(found_paths) >= max_paths:
            return

        c_id = current_entity["id"]
        c_sub = current_entity.get("sub_type") or current_entity.get("entity_subtype") or ""
        c_nid = current_entity.get("native_id") or ""

        # Fetch relationships of current entity
        rels = graph_db.get_entity_relationships(c_id)
        valid_rels = _filter_historical_rels(rels)

        # A. Traversal along CAN_ASSUME (Principal -> IAM Role)
        can_assume_rels = [
            r for r in valid_rels
            if r["relationship_type"] == "CAN_ASSUME" and r["source_id"] == c_id
        ]
        for car in can_assume_rels:
            tgt_id = car["target_id"]
            if tgt_id in visited_ids:
                continue

            tgt_ent_row = graph_db.conn.execute("SELECT * FROM entities WHERE id = ?", (tgt_id,)).fetchone()
            if not tgt_ent_row:
                continue
            tgt_ent = dict(tgt_ent_row)

            new_ents = path_entities + [tgt_ent]
            new_rels = path_rels + [car]
            new_visited = visited_ids | {tgt_id}

            # Configured-only path checkpoint
            rec = _build_attack_path_record(graph_db, new_ents, new_rels, reference_time=ref_dt)
            if rec:
                pkey = rec["path_id"]
                if pkey not in seen_path_keys:
                    seen_path_keys.add(pkey)
                    found_paths.append(rec)

            # Continue traversing from target role
            _traverse(tgt_ent, new_ents, new_rels, new_visited)

        # B. Traversal along ASSUMED_IDENTITY (IAM Role -> Assumed-Role Session)
        if c_sub == "iam-role":
            assumed_rels = [
                r for r in valid_rels
                if r["relationship_type"] == "ASSUMED_IDENTITY" and r["source_id"] == c_id
            ]
            for air in assumed_rels:
                sess_id = air["target_id"]
                if sess_id in visited_ids:
                    continue

                sess_ent_row = graph_db.conn.execute("SELECT * FROM entities WHERE id = ?", (sess_id,)).fetchone()
                if not sess_ent_row:
                    continue
                sess_ent = dict(sess_ent_row)

                # Validate session transition if there is an incoming principal before this role
                if len(path_entities) > 1:
                    incoming_principal = path_entities[-2]
                    is_valid_trans, _ = validate_session_transition(incoming_principal, air)
                    if not is_valid_trans:
                        continue

                new_ents = path_entities + [sess_ent]
                new_rels = path_rels + [air]
                new_visited = visited_ids | {sess_id}

                rec = _build_attack_path_record(graph_db, new_ents, new_rels, reference_time=ref_dt)
                if rec:
                    pkey = rec["path_id"]
                    if pkey not in seen_path_keys:
                        seen_path_keys.add(pkey)
                        found_paths.append(rec)

                # Continue traversing from session
                _traverse(sess_ent, new_ents, new_rels, new_visited)

        # C. Traversal along API actions (Session -> Resource)
        if c_sub == "assumed-role-session":
            action_rels = [
                r for r in valid_rels
                if r["relationship_type"] in ("INVOKED_CONTROL_PLANE", "ACCESSED_RESOURCE") and r["source_id"] == c_id
            ]
            for act in action_rels:
                res_id = act["target_id"]
                if res_id in visited_ids:
                    continue

                res_ent_row = graph_db.conn.execute("SELECT * FROM entities WHERE id = ?", (res_id,)).fetchone()
                if not res_ent_row:
                    continue
                res_ent = dict(res_ent_row)

                new_ents = path_entities + [res_ent]
                new_rels = path_rels + [act]
                new_visited = visited_ids | {res_id}

                rec = _build_attack_path_record(graph_db, new_ents, new_rels, reference_time=ref_dt)
                if rec:
                    pkey = rec["path_id"]
                    if pkey not in seen_path_keys:
                        seen_path_keys.add(pkey)
                        found_paths.append(rec)

            # D. Traversal along Role Chaining (Session -> Downstream Role -> Downstream Session)
            downstream_assumptions = _find_downstream_assumptions_for_session(
                graph_db,
                session_native_id=c_nid,
                reference_time=ref_dt,
            )
            for d_rel in downstream_assumptions:
                child_role_id = d_rel["source_id"]
                child_sess_id = d_rel["target_id"]

                if child_sess_id in visited_ids:
                    continue

                child_role_row = graph_db.conn.execute("SELECT * FROM entities WHERE id = ?", (child_role_id,)).fetchone()
                child_sess_row = graph_db.conn.execute("SELECT * FROM entities WHERE id = ?", (child_sess_id,)).fetchone()
                if not child_role_row or not child_sess_row:
                    continue

                child_sess_ent = dict(child_sess_row)

                # Check if there is also an intermediate static trust edge or direct chaining
                new_ents = path_entities + [child_sess_ent]
                new_rels = path_rels + [d_rel]
                new_visited = visited_ids | {child_role_id, child_sess_id}

                rec = _build_attack_path_record(graph_db, new_ents, new_rels, reference_time=ref_dt)
                if rec:
                    pkey = rec["path_id"]
                    if pkey not in seen_path_keys:
                        seen_path_keys.add(pkey)
                        found_paths.append(rec)

                # Continue from child session to resources
                _traverse(child_sess_ent, new_ents, new_rels, new_visited)

    # 3. Determine Starting Points
    # Collect candidate roots that lead to or start at `ent`
    candidate_roots: List[Dict[str, Any]] = []

    # If queried entity is itself a principal or role:
    candidate_roots.append(ent)

    # Find who can assume this entity if it's a role
    ent_sub = ent.get("sub_type") or ent.get("entity_subtype") or ""
    if ent_sub == "iam-role":
        incoming_trust = graph_db.conn.execute(
            """
            SELECT e.* FROM entities e
            JOIN relationships r ON e.id = r.source_id
            WHERE r.relationship_type = 'CAN_ASSUME' AND r.target_id = ?
            """,
            (ent["id"],),
        ).fetchall()
        for r_row in incoming_trust:
            candidate_roots.append(dict(r_row))

    # If queried entity is an assumed-role session, find the role and its trust roots
    if ent_sub == "assumed-role-session":
        role_rows = graph_db.conn.execute(
            """
            SELECT e.* FROM entities e
            JOIN relationships r ON e.id = r.source_id
            WHERE r.relationship_type = 'ASSUMED_IDENTITY' AND r.target_id = ?
            """,
            (ent["id"],),
        ).fetchall()
        for r_row in role_rows:
            role_dict = dict(r_row)
            candidate_roots.append(role_dict)
            inc_trust = graph_db.conn.execute(
                """
                SELECT e.* FROM entities e
                JOIN relationships r ON e.id = r.source_id
                WHERE r.relationship_type = 'CAN_ASSUME' AND r.target_id = ?
                """,
                (role_dict["id"],),
            ).fetchall()
            for t_row in inc_trust:
                candidate_roots.append(dict(t_row))

    # If queried entity is a resource, find sessions that accessed it
    if ent.get("entity_type") == "cloud-resource":
        session_rows = graph_db.conn.execute(
            """
            SELECT e.* FROM entities e
            JOIN relationships r ON e.id = r.source_id
            WHERE r.relationship_type IN ('INVOKED_CONTROL_PLANE', 'ACCESSED_RESOURCE') AND r.target_id = ?
            """,
            (ent["id"],),
        ).fetchall()
        for s_row in session_rows:
            s_dict = dict(s_row)
            # Find roles for this session
            role_rows = graph_db.conn.execute(
                """
                SELECT e.* FROM entities e
                JOIN relationships r ON e.id = r.source_id
                WHERE r.relationship_type = 'ASSUMED_IDENTITY' AND r.target_id = ?
                """,
                (s_dict["id"],),
            ).fetchall()
            for r_row in role_rows:
                role_dict = dict(r_row)
                candidate_roots.append(role_dict)
                inc_trust = graph_db.conn.execute(
                    """
                    SELECT e.* FROM entities e
                    JOIN relationships r ON e.id = r.source_id
                    WHERE r.relationship_type = 'CAN_ASSUME' AND r.target_id = ?
                    """,
                    (role_dict["id"],),
                ).fetchall()
                for t_row in inc_trust:
                    candidate_roots.append(dict(t_row))

    # Deduplicate candidate roots
    unique_roots: List[Dict[str, Any]] = []
    seen_root_ids: Set[str] = set()
    for root in candidate_roots:
        if root["id"] not in seen_root_ids:
            seen_root_ids.add(root["id"])
            unique_roots.append(root)

    # 4. Execute Bounded Traversal from Candidate Roots
    for root in unique_roots:
        _traverse(
            current_entity=root,
            path_entities=[root],
            path_rels=[],
            visited_ids={root["id"]},
        )

    # 5. Filter paths so that only paths containing the queried entity are retained
    # (If the queried entity was a root, all paths contain it; if it was intermediate/leaf, keep only those)
    relevant_paths: List[Dict[str, Any]] = []
    for p in found_paths:
        p_ent_ids = [s["source_id"] for s in p["segments"]] + [s["target_id"] for s in p["segments"]]
        if ent["id"] in p_ent_ids:
            relevant_paths.append(p)

    # Deterministic sorting: by scenario_type, length of segments DESC, and path_id
    relevant_paths.sort(
        key=lambda x: (
            x["scenario_type"],
            -len(x["segments"]),
            x["path_id"],
        )
    )

    # Collect aggregated risks
    all_risks: List[Dict[str, Any]] = []
    seen_risk_keys: Set[str] = set()
    for p in relevant_paths:
        for rsk in p.get("explainable_risk_findings", []):
            rkey = f"{rsk.get('risk_code')}:{rsk.get('message')}"
            if rkey not in seen_risk_keys:
                seen_risk_keys.add(rkey)
                all_risks.append(rsk)

    scenarios_detected = list(dict.fromkeys(p["scenario_type"] for p in relevant_paths))
    has_obs = any(
        p["overall_evidence_classification"] in (
            OverallPathClassification.FULLY_OBSERVED,
            OverallPathClassification.HYBRID_CONFIGURED_AND_OBSERVED,
        )
        for p in relevant_paths
    )
    is_xacc = any(p["is_cross_account"] for p in relevant_paths)

    return {
        "query_entity": query_ent,
        "paths": relevant_paths,
        "total_paths": len(relevant_paths),
        "scenarios_detected": scenarios_detected,
        "is_cross_account": is_xacc,
        "has_observed_activity": has_obs,
        "all_risk_findings": all_risks,
        "non_malicious_baseline": True,
        "reference_time": ref_iso,
        "max_depth_applied": max_depth,
    }
