"""
15-Section CTI Investigation & Assessment Engine
================================================
Generates a structured, evidence-backed 15-section intelligence assessment
for any Threat Actor, Malware family, Tool, Indicator (IP, Domain, URL, Hash),
Campaign, or Vulnerability (CVE).
Strictly separates verified facts (CONFIRMED / REPORTED) from analytical
assessments (ASSESSED / INFERRED / UNVERIFIED).
"""

from __future__ import annotations

import datetime as dt
import json
from typing import Any, Dict, List, Optional, Union

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.tree import Tree

from cti.collectors import MultiSourceCollector
from cti.correlator import IntelligenceCorrelator
from cti.database import CTIGraphDB
from cti.llm_analyst import generate_llm_synthesis_detailed
from cti.models import (
    EPISTEMIC_RANK,
    get_confidence_band,
    is_commodity_malware_or_tool,
)
from cti.normalizer import validate_cve_id
from cti.scoring import (
    compute_freshness_score,
    compute_relationship_confidence,
    compute_relationship_freshness,
    compute_relationship_relevance,
)
from cti.temporal import (
    TemporalEligibilityStatus,
    evaluate_evidence_historical_availability,
    evaluate_path_temporal_eligibility,
    evaluate_relationship_validity_at_reference_time,
    parse_as_of_timestamp,
)


class CTIInvestigator:
    """Builds and renders the 15-section CTI investigation dossier."""

    def __init__(
        self,
        db: CTIGraphDB,
        collector: Optional[MultiSourceCollector] = None,
        correlator: Optional[IntelligenceCorrelator] = None,
    ) -> None:
        self.db = db
        self.collector = collector
        self.correlator = correlator or IntelligenceCorrelator(db)

    def investigate(
        self,
        query: str,
        *,
        as_of: Optional[Union[str, dt.datetime]] = None,
        live_enrich: bool = False,
        use_llm: bool = False,
        llm_model: Optional[str] = None,
        llm_provider: str = "auto",
        max_depth: int = 4,
    ) -> Optional[Dict[str, Any]]:
        """
        Locate or create the target entity, optionally perform on-demand API
        enrichment, run multi-hop graph correlation, and assemble the 15-section
        intelligence assessment dictionary.

        Phase 4B.2.5: Supports historical intelligence reconstruction via `as_of`.
        When `as_of` is provided:
          - Reconstructs knowledge available strictly on or before `as_of`.
          - Filters out evidence published or collected after `as_of`.
          - Evaluates relationship validity intervals at reference time `as_of`.
          - Recomputes relationship confidence based strictly on available evidence.
          - Dynamically computes freshness relative to `as_of`.
          - Exposes explicit historical metadata in Section 11 and dossier root.
        """
        ref_time = dt.datetime.now(dt.timezone.utc)
        historical_mode = False
        as_of_iso: Optional[str] = None
        if as_of is not None:
            ref_time = parse_as_of_timestamp(as_of)
            historical_mode = True
            as_of_iso = ref_time.strftime("%Y-%m-%dT%H:%M:%SZ")

        entity = self.db.find_entity(query)
        if not entity:
            return None

        enrichment_notes: List[str] = []
        if live_enrich:
            if historical_mode:
                enrichment_notes.append(
                    f"Live on-demand enrichment skipped in historical as_of mode (reference time: {as_of_iso})."
                )
            elif self.collector:
                enrichment_notes = self.collector.enrich_entity_on_demand(entity)
                self.correlator.run_all_correlations()
                entity = self.db.find_entity(entity["id"]) or entity

        eid = str(entity["id"])
        etype = str(entity["entity_type"])
        cname = str(entity["canonical_name"])
        attrs = json.loads(entity.get("attributes_json") or "{}")
        score_breakdown = json.loads(entity.get("score_breakdown_json") or "{}")
        aliases = self.db.get_entity_aliases(eid)
        raw_observations = self.db.get_entity_observations(eid)
        rels = self.db.get_entity_relationships(eid)
        conflicts_and_gaps: List[str] = []

        observations: List[Dict[str, Any]] = []
        excluded_future_evidence: List[Dict[str, Any]] = []
        indeterminate_historical_evidence: List[Dict[str, Any]] = []

        if historical_mode:
            for obs in raw_observations:
                obs_dict = dict(obs)
                obs_avail = evaluate_evidence_historical_availability(obs_dict, ref_time)
                if obs_avail["is_available"]:
                    observations.append(obs_dict)
                elif obs_avail["status"] == "INDETERMINATE_AVAILABILITY":
                    indeterminate_historical_evidence.append({
                        "id": obs_dict.get("id"),
                        "entity_id": eid,
                        "source_id": obs_dict.get("source_id"),
                        "status": obs_avail["status"],
                        "reason": obs_avail["reason"],
                        "published_at": obs_dict.get("published_at"),
                        "collected_at": obs_dict.get("collected_at"),
                        "observed_at": obs_dict.get("last_observed_at") or obs_dict.get("first_observed_at"),
                    })
                else:
                    excluded_future_evidence.append({
                        "id": obs_dict.get("id"),
                        "entity_id": eid,
                        "source_id": obs_dict.get("source_id"),
                        "status": obs_avail["status"],
                        "reason": obs_avail["reason"],
                        "published_at": obs_dict.get("published_at"),
                        "collected_at": obs_dict.get("collected_at"),
                        "observed_at": obs_dict.get("last_observed_at") or obs_dict.get("first_observed_at"),
                    })

            # In historical mode, recompute indicator/entity freshness relative to ref_time
            if score_breakdown:
                hist_ent_fresh = compute_freshness_score(
                    entity_type=etype,
                    sub_type=entity.get("sub_type") or "",
                    last_seen_at=entity.get("last_seen_at"),
                    reference_time=ref_time,
                )
                score_breakdown["freshness"] = hist_ent_fresh
                score_breakdown["freshness_score"] = hist_ent_fresh.get("freshness_score", 1.0)
        else:
            observations = [dict(obs) for obs in raw_observations]

        # CVE Analytical Validation breakdown (Phase 2B.3 Workstream A & D)
        cve_validation_profile: Optional[Dict[str, Any]] = None
        if etype == "vulnerability":
            cve_eval = validate_cve_id(
                cname,
                in_cisa_kev=attrs.get("in_cisa_kev"),
                nvd_enriched=attrs.get("nvd_enriched"),
                cvss_v3_score=attrs.get("cvss_v3_score"),
                severity=attrs.get("severity"),
                exploitation_status=attrs.get("exploitation_status"),
                source_reliability=entity.get("source_reliability"),
            )
            cve_validation_profile = {
                "cve_syntax_status": cve_eval["syntax_status"],
                "cve_existence_status": cve_eval["existence_status"],
                "cve_validation_state": cve_eval["validation_state"],
                "existence_verified_by": cve_eval["existence_verified_by"],
                "in_cisa_kev": cve_eval["in_cisa_kev"],
                "nvd_enriched": cve_eval["nvd_enriched"],
                "exploitation_status": cve_eval["exploitation_status"],
                "severity": cve_eval["severity"],
                "source_reliability": entity.get("source_reliability", "UNKNOWN"),
            }
            if not cve_eval["is_valid_format"]:
                conflicts_and_gaps.append(
                    f"Malformed CVE Identifier Alert: '{cname}' does not meet standard CVE syntax ({cve_eval['rejection_reason']}); flagged for analyst review."
                )
            elif cve_eval["existence_status"] == "UNKNOWN_EXISTENCE":
                conflicts_and_gaps.append(
                    f"Unverified CVE Existence: '{cname}' is structurally valid but has no authoritative confirmation in local NVD / CISA KEV registries (referenced in threat research only)."
                )

        # Categorize 1-hop and 2-hop related entities (active vs. unresolved/needs_review)
        actors: List[Dict[str, Any]] = []
        malware_tools: List[Dict[str, Any]] = []
        campaigns: List[Dict[str, Any]] = []
        indicators: List[Dict[str, Any]] = []
        infrastructure: List[Dict[str, Any]] = []
        vulnerabilities: List[Dict[str, Any]] = []
        techniques: List[Dict[str, Any]] = []
        reports: List[Dict[str, Any]] = []
        targets: List[Dict[str, Any]] = []
        cloud_principals: List[Dict[str, Any]] = []
        cloud_resources: List[Dict[str, Any]] = []
        cloud_policies: List[Dict[str, Any]] = []
        unresolved_relationships: List[Dict[str, Any]] = []
        evidence_ledger: List[Dict[str, Any]] = []
        unresolved_temporal_paths: List[Dict[str, Any]] = []
        unresolved_historical_correlation_paths: List[Dict[str, Any]] = []
        relationships_valid_at_as_of: List[Dict[str, Any]] = []
        relationships_invalid_at_as_of: List[Dict[str, Any]] = []
        relationships_unknown_validity_at_as_of: List[Dict[str, Any]] = []

        if self.correlator:
            correlator_paths = self.correlator.get_unresolved_temporal_paths()
            unresolved_temporal_paths.extend(correlator_paths)
            if historical_mode:
                unresolved_historical_correlation_paths.extend(correlator_paths)

        for r in rels:
            is_outgoing = r["source_id"] == eid
            other_id = r["target_id"] if is_outgoing else r["source_id"]
            other_name = r["target_name"] if is_outgoing else r["source_name"]
            other_type = r["target_type"] if is_outgoing else r["source_type"]
            other_sub = r["target_sub_type"] if is_outgoing else r["source_sub_type"]
            other_conf = r["target_confidence"] if is_outgoing else r["source_confidence"]
            other_fresh = r["target_freshness"] if is_outgoing else r["source_freshness"]
            other_attrs = json.loads(
                (r["target_attributes_json"] if is_outgoing else r["source_attributes_json"]) or "{}"
            )

            # Historical evidence filtering (Phase 4B.2.5 Section 4 & 7)
            if historical_mode:
                raw_evs = r.get("evidence", [])
                avail_evs: List[Dict[str, Any]] = []
                for ev in raw_evs:
                    ev_dict = dict(ev)
                    ev_eval = evaluate_evidence_historical_availability(ev_dict, ref_time)
                    if ev_eval["is_available"]:
                        avail_evs.append(ev_dict)
                    elif ev_eval["status"] == "INDETERMINATE_AVAILABILITY":
                        indeterminate_historical_evidence.append({
                            **ev_dict,
                            "relationship_id": r["id"],
                            "status": ev_eval["status"],
                            "reason": ev_eval["reason"],
                        })
                    else:
                        excluded_future_evidence.append({
                            **ev_dict,
                            "relationship_id": r["id"],
                            "status": ev_eval["status"],
                            "reason": ev_eval["reason"],
                        })

                if not avail_evs:
                    conflicts_and_gaps.append(
                        f"Historical Knowledge Exclusion: Relationship {r['source_name']} -> {r['target_name']} "
                        f"({r['relationship_type']}) had zero available evidence as of {as_of_iso} and is excluded."
                    )
                    continue

                r_evs = avail_evs
                hist_epistemic_status = max(
                    (ev.get("epistemic_claim", "UNVERIFIED") for ev in r_evs),
                    key=lambda c: EPISTEMIC_RANK.get(c, 1),
                )
                admiralty_ratings = [ev.get("admiralty_reliability") or "UNKNOWN" for ev in r_evs]
                credibility_ratings = [ev.get("information_credibility") or "UNKNOWN" for ev in r_evs]
                src_ids = {ev.get("source_id") for ev in r_evs if ev.get("source_id")}
                independent_sources = len(src_ids)
                grades = [float(ev.get("evidence_grade") or 3.0) for ev in r_evs]
                avg_grade = sum(grades) / max(1, len(grades))
                rel_conflict = any(bool(ev.get("is_contradiction")) for ev in r_evs)

                hist_conf = compute_relationship_confidence(
                    relationship_type=r["relationship_type"],
                    epistemic_status=hist_epistemic_status,
                    admiralty_ratings=admiralty_ratings,
                    credibility_ratings=credibility_ratings,
                    independent_source_count=independent_sources,
                    avg_evidence_grade=avg_grade,
                    has_conflict=rel_conflict,
                    via_Shared_or_commodity_tool=bool(r.get("via_commodity_tool")),
                    target_name=other_name,
                )
                rel_conf_score = hist_conf["confidence_score"]
                rel_conf_band = hist_conf["confidence_band"]
                rel_epistemic = hist_epistemic_status

                # Compute other entity freshness relative to ref_time
                if other_attrs:
                    other_seen = other_attrs.get("last_seen_at") or r.get("last_observed_at")
                    f_res = compute_freshness_score(
                        entity_type=other_type,
                        sub_type=other_sub or "",
                        last_seen_at=other_seen,
                        reference_time=ref_time,
                    )
                    other_fresh = f_res.get("freshness_score", 1.0)
            else:
                r_evs = r.get("evidence", [])
                rel_conf_score = r.get("confidence_score") or 50.0
                rel_conf_band = r.get("confidence_band") or get_confidence_band(rel_conf_score)
                rel_epistemic = r.get("epistemic_status") or "REPORTED"
                rel_conflict = bool(r.get("has_conflict"))

            # Evaluate relationship validity intervals at reference time (Phase 4B.2.5 Section 5)
            invs = r.get("validity_intervals", [])
            val_eval = evaluate_relationship_validity_at_reference_time(invs, ref_time)
            rel_summary_obj = {
                "relationship_id": r["id"],
                "source_id": r["source_id"],
                "source_name": r["source_name"],
                "relationship_type": r["relationship_type"],
                "target_id": r["target_id"],
                "target_name": r["target_name"],
                "temporal_status": val_eval["status"],
                "valid_intervals": val_eval["valid_intervals"],
                "reason": val_eval["reason"],
            }
            if val_eval["status"] == "VALID_AT_AS_OF":
                relationships_valid_at_as_of.append(rel_summary_obj)
            elif val_eval["status"] == "INVALID_AT_AS_OF":
                relationships_invalid_at_as_of.append(rel_summary_obj)
            else:
                relationships_unknown_validity_at_as_of.append(rel_summary_obj)

            is_unresolved = (
                str(rel_epistemic).upper() == "UNVERIFIED"
                or bool(r.get("needs_review"))
                or bool(r.get("via_commodity_tool"))
            )

            # In historical mode, if the relationship was invalid or expired at as_of, exclude from active assessment
            if historical_mode and val_eval["status"] == "INVALID_AT_AS_OF":
                is_unresolved = True
                conflicts_and_gaps.append(
                    f"Temporally Inactive Relationship at reference time: {r['source_name']} -> {r['target_name']} "
                    f"({r['relationship_type']}): {val_eval['reason']}."
                )

            # Relationship integrity inspection (Phase 2B.3 Workstream C)
            rel_integrity = self.db.inspect_relationship_integrity(r)
            if not rel_integrity["is_valid"]:
                is_unresolved = True
                conflicts_and_gaps.append(
                    f"Invalid Graph Relationship on {r['source_name']} -> {r['target_name']} ({r['relationship_type']}): {rel_integrity['rejection_reason']}."
                )

            # If other entity is a vulnerability, inspect its CVE format
            cve_existence = None
            if other_type == "vulnerability":
                other_cve = validate_cve_id(
                    other_name,
                    in_cisa_kev=other_attrs.get("in_cisa_kev"),
                    nvd_enriched=other_attrs.get("nvd_enriched"),
                    cvss_v3_score=other_attrs.get("cvss_v3_score"),
                    severity=other_attrs.get("severity"),
                    exploitation_status=other_attrs.get("exploitation_status"),
                )
                cve_existence = other_cve["existence_status"]
                if not other_cve["is_valid_format"]:
                    is_unresolved = True
                    conflicts_and_gaps.append(
                        f"Malformed CVE identifier '{other_name}' linked via {r['relationship_type']}; excluded from verified vulnerabilities."
                    )

            # Compute dynamic relationship freshness and relevance relative to reference time
            r_fresh_input = dict(r)
            r_fresh_input["evidence"] = r_evs
            r_fresh_input["confidence_score"] = rel_conf_score
            r_fresh_input["epistemic_status"] = rel_epistemic

            rel_freshness = compute_relationship_freshness(
                r_fresh_input,
                counterparty_entity={"entity_type": other_type, "attributes": other_attrs},
                reference_time=ref_time,
            )
            rel_relevance = compute_relationship_relevance(
                confidence_score=float(rel_conf_score),
                freshness_info=rel_freshness,
            )

            entry = {
                "relationship_id": r["id"],
                "entity_id": other_id,
                "canonical_name": other_name,
                "entity_type": other_type,
                "sub_type": other_sub,
                "relationship_type": r["relationship_type"],
                "direction": "outgoing" if is_outgoing else "incoming",
                "source_status": r.get("source_status") or rel_epistemic,
                "epistemic_status": rel_epistemic,
                "needs_review": bool(r.get("needs_review")) or is_unresolved,
                "analytical_notes": r.get("analytical_notes") or "",
                "relationship_confidence": rel_conf_score,
                "confidence_band": rel_conf_band,
                "entity_confidence": other_conf,
                "entity_freshness": other_fresh,
                "relationship_freshness": rel_freshness,
                "relationship_relevance": rel_relevance,
                "relationship_freshness_score": rel_freshness.get("measured_freshness_score"),
                "relationship_freshness_status": rel_freshness.get("status"),
                "temporal_validity": val_eval,
                "temporal_validity_status": val_eval["status"],
                "has_conflict": rel_conflict,
                "attributes": other_attrs,
                "evidence": r_evs,
                **({"cve_existence_status": cve_existence} if cve_existence else {}),
            }

            for ev in r_evs:
                evidence_ledger.append(
                    {
                        "relationship": f"{r['source_name']} --[{r['relationship_type']}]--> {r['target_name']}",
                        "epistemic_claim": ev.get("epistemic_claim"),
                        "epistemic_status": rel_epistemic,
                        "needs_review": bool(r.get("needs_review")),
                        "source_name": ev.get("source_name") or ev.get("source_id"),
                        "admiralty_rating": ev.get("admiralty_reliability") or "UNKNOWN",
                        "information_credibility": ev.get("information_credibility") or "UNKNOWN",
                        "evidence_grade": ev.get("evidence_grade"),
                        "snippet": ev.get("evidence_snippet"),
                        "observed_at": ev.get("observed_at"),
                        "published_at": ev.get("published_at"),
                        "collected_at": ev.get("collected_at"),
                        "is_contradiction": bool(ev.get("is_contradiction")),
                    }
                )

            if rel_conflict:
                conflicts_and_gaps.append(
                    f"Conflicting intelligence on link {r['source_name']} -> {r['target_name']} ({r['relationship_type']})."
                )

            if is_unresolved:
                unresolved_relationships.append(entry)
                continue

            if other_type == "threat-actor":
                actors.append(entry)
            elif other_type in ("malware", "tool"):
                entry["is_commodity"] = is_commodity_malware_or_tool(other_name)
                malware_tools.append(entry)
            elif other_type == "campaign":
                campaigns.append(entry)
            elif other_type == "indicator":
                indicators.append(entry)
            elif other_type == "infrastructure":
                infrastructure.append(entry)
            elif other_type == "vulnerability":
                vulnerabilities.append(entry)
            elif other_type == "attack-pattern":
                techniques.append(entry)
            elif other_type == "report":
                reports.append(entry)
            elif other_type == "identity":
                targets.append(entry)
            elif other_type == "cloud-principal":
                cloud_principals.append(entry)
            elif other_type == "cloud-resource":
                cloud_resources.append(entry)
            elif other_type == "cloud-policy":
                cloud_policies.append(entry)

        if unresolved_relationships:
            conflicts_and_gaps.append(
                f"Unresolved / Review-Flagged Relationships ({len(unresolved_relationships)}): "
                "Excluded from active ATT&CK mappings, verified facts, defensive actions, and hunting hypotheses pending analyst verification."
            )

        # Perform 2-hop lookahead if investigating a Malware family, CVE, or Indicator
        # (e.g., CVE -> Campaign -> Threat Actor, or Malware -> Indicator -> Infrastructure)
        if etype in ("malware", "tool") and not infrastructure:
            candidate_ind_ids = [ind["entity_id"] for ind in indicators[:10]]
            batch_ind_rels = (
                self.db.get_batch_entities_relationships(candidate_ind_ids)
                if candidate_ind_ids
                else {}
            )
            for ind in indicators[:10]:
                ind_rels = batch_ind_rels.get(ind["entity_id"], [])
                # Locate hop-1 relationship connecting malware and indicator
                rel_mw_ind = next(
                    (
                        r
                        for r in rels
                        if (r["source_id"] == ind["entity_id"] and r["target_id"] == eid)
                        or (r["target_id"] == ind["entity_id"] and r["source_id"] == eid)
                    ),
                    None,
                )
                for ir in ind_rels:
                    if ir["relationship_type"] == "HOSTED_ON":
                        ir_evs = ir.get("evidence", [])
                        if historical_mode:
                            avail_ir_evs = []
                            for ev in ir_evs:
                                ev_eval = evaluate_evidence_historical_availability(ev, ref_time)
                                if ev_eval["is_available"]:
                                    avail_ir_evs.append(ev)
                                elif ev_eval["status"] == "INDETERMINATE_AVAILABILITY":
                                    indeterminate_historical_evidence.append({
                                        **dict(ev),
                                        "relationship_id": ir["id"],
                                        "status": ev_eval["status"],
                                        "reason": ev_eval["reason"],
                                    })
                                else:
                                    excluded_future_evidence.append({
                                        **dict(ev),
                                        "relationship_id": ir["id"],
                                        "status": ev_eval["status"],
                                        "reason": ev_eval["reason"],
                                    })
                            if not avail_ir_evs:
                                continue
                            ir_evs = avail_ir_evs

                        ir_input = dict(ir)
                        ir_input["evidence"] = ir_evs
                        ir_freshness = compute_relationship_freshness(
                            ir_input,
                            reference_time=ref_time,
                        )
                        ir_relevance = compute_relationship_relevance(
                            confidence_score=float(ir.get("confidence_score") or 50.0),
                            freshness_info=ir_freshness,
                        )

                        # Phase 4B.2.3: Evaluate temporal compatibility of 2-hop path:
                        # Malware -> Indicator -> Infrastructure
                        hop1_rel = rel_mw_ind or {"id": f"rel_hop1_{ind['entity_id']}", "validity_intervals": []}
                        t_eval = evaluate_path_temporal_eligibility([hop1_rel, ir], as_of=ref_time)

                        if t_eval.status == TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE:
                            path_record = {
                                "rule": "investigator_2hop_malware_infra",
                                "participating_entities": [
                                    {"id": eid, "canonical_name": cname, "entity_type": etype},
                                    {"id": ind["entity_id"], "canonical_name": ind["canonical_name"], "entity_type": "indicator"},
                                    {"id": ir["target_id"], "canonical_name": ir["target_name"], "entity_type": "infrastructure"},
                                ],
                                "participating_relationships": [
                                    {"id": hop1_rel.get("id"), "relationship_type": hop1_rel.get("relationship_type", "INDICATES")},
                                    {"id": ir["id"], "relationship_type": "HOSTED_ON"},
                                ],
                                "validity_intervals": [hop1_rel.get("validity_intervals", []), ir.get("validity_intervals", [])],
                                "temporal_statuses": [
                                    [i.get("temporal_status") for i in hop1_rel.get("validity_intervals", [])] or ["UNKNOWN"],
                                    [i.get("temporal_status") for i in ir.get("validity_intervals", [])] or ["UNKNOWN"],
                                ],
                                "eligibility_status": t_eval.status,
                                "reason": t_eval.rejection_reason,
                                "missing_evidence": t_eval.missing_evidence,
                            }
                            unresolved_temporal_paths.append(path_record)
                            if historical_mode:
                                unresolved_historical_correlation_paths.append(path_record)
                            conflicts_and_gaps.append(
                                f"Temporally Incompatible Path Rejected: Malware '{cname}' -> Indicator '{ind['canonical_name']}' -> Infrastructure '{ir['target_name']}' "
                                f"({t_eval.rejection_reason}). Excluded from verified infrastructure."
                            )
                            continue

                        if t_eval.status == TemporalEligibilityStatus.TEMPORAL_STATUS_UNKNOWN:
                            path_record = {
                                "rule": "investigator_2hop_malware_infra",
                                "participating_entities": [
                                    {"id": eid, "canonical_name": cname, "entity_type": etype},
                                    {"id": ind["entity_id"], "canonical_name": ind["canonical_name"], "entity_type": "indicator"},
                                    {"id": ir["target_id"], "canonical_name": ir["target_name"], "entity_type": "infrastructure"},
                                ],
                                "participating_relationships": [
                                    {"id": hop1_rel.get("id"), "relationship_type": hop1_rel.get("relationship_type", "INDICATES")},
                                    {"id": ir["id"], "relationship_type": "HOSTED_ON"},
                                ],
                                "validity_intervals": [hop1_rel.get("validity_intervals", []), ir.get("validity_intervals", [])],
                                "temporal_statuses": [
                                    [i.get("temporal_status") for i in hop1_rel.get("validity_intervals", [])] or ["UNKNOWN"],
                                    [i.get("temporal_status") for i in ir.get("validity_intervals", [])] or ["UNKNOWN"],
                                ],
                                "eligibility_status": t_eval.status,
                                "reason": t_eval.rejection_reason,
                                "missing_evidence": t_eval.missing_evidence,
                            }
                            unresolved_temporal_paths.append(path_record)
                            if historical_mode:
                                unresolved_historical_correlation_paths.append(path_record)
                            infrastructure.append(
                                {
                                    "entity_id": ir["target_id"],
                                    "canonical_name": ir["target_name"],
                                    "entity_type": "infrastructure",
                                    "sub_type": ir["target_sub_type"],
                                    "relationship_type": "HOSTED_ON (via IOC)",
                                    "epistemic_status": "ASSESSED",
                                    "relationship_confidence": ir["confidence_score"],
                                    "entity_confidence": ir["target_confidence"],
                                    "entity_freshness": 1.0,
                                    "relationship_freshness": ir_freshness,
                                    "relationship_relevance": ir_relevance,
                                    "relationship_freshness_score": ir_freshness.get("measured_freshness_score"),
                                    "relationship_freshness_status": ir_freshness.get("status"),
                                    "temporal_eligibility": t_eval.status,
                                    "temporal_status": "UNKNOWN",
                                    "has_conflict": False,
                                    "attributes": {"via_indicator": ind["canonical_name"]},
                                    "evidence": ir_evs,
                                }
                            )
                            continue

                        # TEMPORALLY_SUPPORTED: Overlapping validity confirmed
                        primary_inv = t_eval.supported_intervals[0]
                        infrastructure.append(
                            {
                                "entity_id": ir["target_id"],
                                "canonical_name": ir["target_name"],
                                "entity_type": "infrastructure",
                                "sub_type": ir["target_sub_type"],
                                "relationship_type": "HOSTED_ON (via IOC)",
                                "epistemic_status": "ASSESSED",
                                "relationship_confidence": ir["confidence_score"],
                                "entity_confidence": ir["target_confidence"],
                                "entity_freshness": 1.0,
                                "relationship_freshness": ir_freshness,
                                "relationship_relevance": ir_relevance,
                                "relationship_freshness_score": ir_freshness.get("measured_freshness_score"),
                                "relationship_freshness_status": ir_freshness.get("status"),
                                "temporal_eligibility": t_eval.status,
                                "temporal_status": primary_inv.temporal_status,
                                "valid_from": primary_inv.raw_from,
                                "valid_until": primary_inv.raw_until,
                                "has_conflict": False,
                                "attributes": {"via_indicator": ind["canonical_name"]},
                                "evidence": ir_evs,
                            }
                        )

        # Identify Intelligence Gaps & Commodity Ambiguities
        if entity.get("warninglist_match"):
            conflicts_and_gaps.append(
                f"MISP Warninglist Triggered: '{cname}' matches '{entity['warninglist_match']}'. Treat as benign/shared infrastructure unless path-specific."
            )
        if is_commodity_malware_or_tool(cname):
            conflicts_and_gaps.append(
                f"Commodity / Shared Tool Alert: '{cname}' is used by multiple threat actors and red teams. Presence of '{cname}' alone is insufficient for Threat Actor attribution."
            )
        for mw in malware_tools:
            if mw.get("is_commodity"):
                conflicts_and_gaps.append(
                    f"Shared Tooling Note: Linked software '{mw['canonical_name']}' is a multi-actor commodity tool/malware."
                )
        if not indicators and etype in ("threat-actor", "campaign", "vulnerability"):
            conflicts_and_gaps.append(
                "Collection Gap: No active network/file indicators (IOCs) are currently linked to this entity in the local database. Consider querying ThreatFox/OTX or ingesting full vendor IOC appendices."
            )
        if not actors and etype in ("indicator", "vulnerability"):
            conflicts_and_gaps.append(
                "Attribution Gap: No confirmed or assessed Threat Actor attribution exists in the local evidence graph for this entity."
            )

        # Historical notes in Section 13 (Phase 4B.2.5 Section 8)
        if historical_mode:
            conflicts_and_gaps.append(
                f"Historical Investigation Mode: Intelligence state reconstructed as of {as_of_iso}. Evidence published or collected after this reference date was excluded from historical knowledge availability."
            )
            if excluded_future_evidence:
                conflicts_and_gaps.append(
                    f"Historical Knowledge Filter: {len(excluded_future_evidence)} evidence record(s) excluded because they were published or collected after {as_of_iso}."
                )
            if indeterminate_historical_evidence:
                conflicts_and_gaps.append(
                    f"Historical Availability Provenance Indeterminate: {len(indeterminate_historical_evidence)} evidence record(s) lack valid publication/collection timestamps and were quarantined from defensible historical knowledge."
                )
            if relationships_invalid_at_as_of:
                conflicts_and_gaps.append(
                    f"Temporally Inactive Relationships: {len(relationships_invalid_at_as_of)} relationship(s) were invalid or expired as of {as_of_iso}."
                )

        # Build Section 1: Executive Summary (Separating Verified Facts vs. Analytical Assessments)
        if etype == "vulnerability" and cve_validation_profile:
            if cve_validation_profile["cve_syntax_status"] == "INVALID_FORMAT":
                verified_facts: List[str] = [
                    f"Entity '{cname}' is a MALFORMED CVE candidate flagged for analyst review ({len(observations)} source observation(s))."
                ]
            elif cve_validation_profile["cve_existence_status"] == "UNKNOWN_EXISTENCE":
                verified_facts: List[str] = [
                    f"Entity '{cname}' is a structurally valid CVE candidate from threat research with UNVERIFIED existence in authoritative registries ({len(observations)} source observation(s))."
                ]
            else:
                verified_facts = [
                    f"Canonical Entity '{cname}' ({etype}) is verified in authoritative registries ({', '.join(cve_validation_profile['existence_verified_by']) or 'CISA KEV'}) with {len(observations)} source observation(s)."
                ]
        else:
            verified_facts = [
                f"Canonical Entity '{cname}' ({etype}) is tracked with {len(observations)} independent source observation(s) and composite confidence {entity['confidence_score']}/100."
            ]
        if historical_mode:
            verified_facts.insert(0, f"Historical Intelligence Reconstruction: State evaluated as of {as_of_iso} (Strict Knowledge Availability).")

        analytical_assessments: List[str] = []

        for item in actors + malware_tools + campaigns + vulnerabilities + infrastructure:
            status = item["epistemic_status"]
            is_unverified_cve = item.get("entity_type") == "vulnerability" and item.get("cve_existence_status") == "UNKNOWN_EXISTENCE"
            summary_line = (
                f"[{status}] {item['relationship_type']} -> {item['canonical_name']} "
                f"({item['entity_type']}, Confidence: {item['relationship_confidence']}/100)"
            )
            if status in ("CONFIRMED", "REPORTED") and not is_unverified_cve:
                verified_facts.append(summary_line)
            else:
                if is_unverified_cve:
                    summary_line = (
                        f"[UNKNOWN_EXISTENCE] {item['relationship_type']} -> {item['canonical_name']} "
                        f"(Unverified CVE reference from threat research, Confidence: {item['relationship_confidence']}/100)"
                    )
                analytical_assessments.append(summary_line)

        for ur in unresolved_relationships:
            analytical_assessments.append(
                f"[UNRESOLVED / NEEDS_REVIEW] {ur['relationship_type']} -> {ur['canonical_name']} "
                f"(Source Claim: {ur['source_status']}, Conclusion: {ur['epistemic_status']}, "
                f"Confidence: {ur['relationship_confidence']}/100)"
            )

        if not analytical_assessments:
            analytical_assessments.append(
                "All currently linked relationships are grounded in direct CONFIRMED or REPORTED source records; no speculative multi-hop inferences were required."
            )

        trust_analysis = None
        if etype in ("cloud-principal", "cloud-resource", "cloud-policy") or any(r.get("relationship_type") == "CAN_ASSUME" for r in rels):
            trust_analysis = self.db.get_role_trust_analysis(eid, reference_time=ref_time)
            if trust_analysis and (trust_analysis["total_inbound"] > 0 or trust_analysis["total_outbound"] > 0 or trust_analysis["all_risks"]):
                for risk in trust_analysis["all_risks"]:
                    conflicts_and_gaps.append(
                        f"[IAM_TRUST_RISK: {risk.get('severity', 'HIGH')}] {risk.get('risk_type')} on {cname}: {risk.get('description')}"
                    )
                for unres in trust_analysis["unresolved_elements"]:
                    conflicts_and_gaps.append(
                        f"[UNRESOLVED_IAM_CONDITION] {unres.get('reason')} on {cname}."
                    )
                for in_t in trust_analysis["inbound_trusts"]:
                    verified_facts.append(
                        f"[TRUST_POLICY] Role '{cname}' trusts {in_t['source_name']} "
                        f"({in_t['trust_classification']}, Conditions: {in_t['condition_summary'] or 'None'})."
                    )

        runtime_telemetry = None
        if etype in ("cloud-principal", "cloud-resource", "cloud-policy") or any(
            r.get("relationship_type") in ("ASSUMED_IDENTITY", "INVOKED_CONTROL_PLANE", "ACCESSED_RESOURCE")
            for r in rels
        ):
            runtime_telemetry = self.db.get_runtime_telemetry(eid, reference_time=ref_time)
            if runtime_telemetry and runtime_telemetry["has_runtime_activity"]:
                for sess in runtime_telemetry.get("sessions_spawned", []):
                    verified_facts.append(
                        f"[RUNTIME_TELEMETRY: STS] Active session '{sess['session_name']}' observed assumed by '{sess['caller_arn'] or sess['role_name']}' at {sess['observed_at']}."
                    )
                for cpa in runtime_telemetry.get("control_plane_actions", []) + runtime_telemetry.get("child_session_actions", []):
                    actor = cpa.get("session_name") or cpa.get("actor_name")
                    verified_facts.append(
                        f"[RUNTIME_TELEMETRY: CONTROL_PLANE] Session '{actor}' invoked '{cpa.get('event_name')}' targeting '{cpa.get('target_name')}' at {cpa.get('observed_at')}."
                    )

        defensive_recommendations = self._build_defensive_recommendations(
            entity, attrs, vulnerabilities, techniques, indicators
        )
        if trust_analysis and trust_analysis.get("all_risks"):
            for risk in trust_analysis["all_risks"]:
                remed = risk.get("remediation")
                if remed and remed not in defensive_recommendations:
                    defensive_recommendations.append(f"IAM Trust Hardening: {remed}")

        # Cloudflare Radar / Tranco Domain Ranking, Unranked AiTM Signals & BGP / RPKI Anomalies
        rank_src = (
            "Tranco (Cloudflare Radar aggregate)"
            if attrs.get("domain_rank_source") == "tranco"
            else "Cloudflare Radar"
        )
        if attrs.get("radar_fp_suppression") == "HIGH_POPULARITY_SHARED_OR_BENIGN":
            rank_desc = attrs.get("radar_domain_rank") or attrs.get("radar_domain_bucket") or "top-100k"
            conflicts_and_gaps.append(
                f"{rank_src} Top-Ranked Domain: '{cname}' is ranked ({rank_desc}) in global domain popularity datasets; treat as likely legitimate/shared CDN or SaaS infrastructure unless path-specific telemetry confirms abuse."
            )
        elif attrs.get("radar_domain_ranked") is False:
            analytical_assessments.append(
                f"[RADAR_DOMAIN_SIGNAL] Domain '{cname}' is unranked in {rank_src} global top lists — consistent with freshly registered AiTM/phishing or dedicated C2 infrastructure."
            )
        hijacks_n = int(attrs.get("radar_asn_bgp_hijack_count") or 0)
        leaks_n = int(attrs.get("radar_asn_bgp_leak_count") or 0)
        if hijacks_n > 0 or leaks_n > 0:
            asn_tag = attrs.get("radar_asn") or attrs.get("bgp_asn") or cname
            conflicts_and_gaps.append(
                f"[BGP_ROUTING_ANOMALY] Associated {asn_tag} recorded {hijacks_n} BGP hijack(s) and {leaks_n} route leak(s) in Cloudflare Radar telemetry."
            )
            defensive_recommendations.append(
                f"Routing Verification: Confirm RPKI ROA validity and BGP origin alignment for {asn_tag} against `as_of` CloudTrail/Entra event timestamps."
            )
        if attrs.get("rpki_is_invalid") or str(attrs.get("rpki_status") or "").lower().startswith("invalid"):
            rpki_stat = attrs.get("rpki_status") or "invalid"
            rpki_asn = attrs.get("rpki_asn") or attrs.get("bgp_asn") or cname
            rpki_pref = attrs.get("rpki_prefix") or "unknown prefix"
            conflicts_and_gaps.append(
                f"[RPKI_INVALID_ROUTE] RIPEstat RPKI validation returned '{rpki_stat}' for {rpki_asn} announcing {rpki_pref} — potential unauthorized origin / BGP hijack (MITRE T1584.008)."
            )
            rpki_rec = (
                f"RPKI / BGP Hijack Triage (T1584.008): Verify RPKI ROA origin authorization for {rpki_asn} ({rpki_pref}) before trusting route provenance."
            )
            if rpki_rec not in defensive_recommendations:
                defensive_recommendations.append(rpki_rec)

        prov = entity.get("provider") or attrs.get("provider")

        # Phase 4B.3.3E: AWS Identity Attack-Path Correlation Engine
        attack_paths = None
        if prov != "azure" and (etype in ("cloud-principal", "cloud-resource", "cloud-policy") or any(
            r.get("relationship_type") in ("CAN_ASSUME", "ASSUMED_IDENTITY", "INVOKED_CONTROL_PLANE", "ACCESSED_RESOURCE")
            for r in rels
        )):
            attack_paths = self.db.find_identity_attack_paths(
                eid,
                max_depth=max_depth,
                reference_time=ref_time if historical_mode else None,
            )
            if attack_paths and attack_paths.get("paths"):
                for p in attack_paths["paths"][:5]:
                    verified_facts.append(
                        f"[ATTACK_PATH: {p['scenario_type']}] {p['overall_evidence_classification']} path from '{p['starting_principal']['canonical_name']}' to '{p['target_resource']['canonical_name']}' ({len(p['segments'])} hops)."
                    )
                for rsk in attack_paths.get("all_risk_findings", [])[:5]:
                    analytical_assessments.append(
                        f"[ATTACK_PATH_RISK: {rsk.get('risk_code')}] {rsk.get('message')}"
                    )
                for rsk in attack_paths.get("all_risk_findings", []):
                    remed = rsk.get("remediation")
                    if remed and remed not in defensive_recommendations:
                        defensive_recommendations.append(f"Attack Path Mitigation: {remed}")

        # Phase 4B.3.4E: Microsoft Entra Identity Attack-Path Correlation Engine
        entra_attack_paths = None
        if prov == "azure" or any(
            r.get("relationship_type") in ("CONSENTED_TO", "ASSIGNED_ROLE", "GRANTS_PERMISSION_ON")
            for r in rels
        ):
            entra_attack_paths = self.db.find_entra_identity_attack_paths(
                eid,
                max_depth=max_depth,
                reference_time=ref_time if historical_mode else None,
            )
            if entra_attack_paths and entra_attack_paths.get("paths"):
                for p in entra_attack_paths["paths"][:5]:
                    verified_facts.append(
                        f"[ENTRA_ATTACK_PATH: {p['scenario_type']}] {p['overall_evidence_classification']} path from '{p['starting_principal']['canonical_name']}' to '{p['target_resource']['canonical_name']}' ({len(p['segments'])} hops)."
                    )
                for rsk in entra_attack_paths.get("all_risk_findings", [])[:5]:
                    analytical_assessments.append(
                        f"[ENTRA_ATTACK_PATH_RISK: {rsk.get('risk_code')}] {rsk.get('message')}"
                    )
                for rsk in entra_attack_paths.get("all_risk_findings", []):
                    msg = rsk.get("message")
                    if msg and f"Attack Path Mitigation: {msg}" not in defensive_recommendations:
                        defensive_recommendations.append(f"Attack Path Mitigation: {msg}")

        # Phase 4B.3.4C: Microsoft Entra OAuth Permission & Consent Intelligence
        entra_oauth = None
        if prov == "azure" or any(
            r.get("relationship_type") in ("CONSENTED_TO", "ASSIGNED_ROLE") for r in rels
        ):
            from cti.entra_oauth import get_entra_oauth_analysis
            entra_oauth = get_entra_oauth_analysis(
                self.db,
                eid,
                reference_time=ref_time if historical_mode else None,
            )
            if entra_oauth and entra_oauth.get("has_grants"):
                dg_count = len(entra_oauth.get("delegated_grants", []))
                ar_count = len(entra_oauth.get("app_role_assignments", []))
                fc_count = len(entra_oauth.get("federated_credentials", []))
                verified_facts.append(
                    f"[ENTRA_OAUTH] Entity '{cname}' has {dg_count} delegated OAuth grant(s), "
                    f"{ar_count} app role assignment(s), and {fc_count} federated credential(s)."
                )
                for rsk in entra_oauth.get("risk_findings", []):
                    conflicts_and_gaps.append(
                        f"[ENTRA_OAUTH_RISK: {rsk.get('severity', 'HIGH')}] {rsk.get('category')} on {cname}: {rsk.get('description')}"
                    )
                    analytical_assessments.append(
                        f"[ENTRA_OAUTH_ASSESSMENT: {rsk.get('severity')}] {rsk.get('description')}"
                    )
                    defensive_recommendations.append(
                        f"Entra OAuth Hardening: Review and revoke excessive permissions for {rsk.get('category')} on {cname}."
                    )

        # Phase 4B.3.4D: Microsoft Entra Runtime Telemetry
        entra_telemetry = None
        if prov == "azure":
            from cti.entra_telemetry import get_entra_runtime_telemetry
            entra_telemetry = get_entra_runtime_telemetry(
                self.db,
                eid,
                reference_time=ref_time if historical_mode else None,
            )
            if entra_telemetry and entra_telemetry.get("has_runtime_telemetry"):
                aud_count = len(entra_telemetry.get("audit_events", []))
                sin_count = (
                    len(entra_telemetry.get("user_signins", []))
                    + len(entra_telemetry.get("sp_signins", []))
                    + len(entra_telemetry.get("managed_identity_signins", []))
                )
                fail_count = len(entra_telemetry.get("authentication_failures", []))
                verified_facts.append(
                    f"[ENTRA_TELEMETRY] Entity '{cname}' observed {aud_count} audit event(s), "
                    f"{sin_count} successful sign-in(s), and {fail_count} authentication failure(s)."
                )
                for sec_ev in entra_telemetry.get("security_relevant_events", []):
                    cls_name = sec_ev.get("classification")
                    rule_msg = sec_ev.get("rule")
                    conf = sec_ev.get("confidence", 70)
                    analytical_assessments.append(
                        f"[ENTRA_EVENT_CLASSIFICATION: {cls_name}] {rule_msg} (Confidence: {conf}/100)"
                    )
                for corr in entra_telemetry.get("correlations", []):
                    conflicts_and_gaps.append(
                        f"[ENTRA_CORRELATION: {corr.get('severity', 'HIGH')}] {corr.get('type')}: {corr.get('message')}"
                    )
                    defensive_recommendations.append(
                        f"Entra Security Hardening: Investigate potential security anomaly for {cname} ({corr.get('type')})."
                    )

        # Phase 4B.3.5C: GCP IAM & Service Account Impersonation Intelligence
        gcp_iam = None
        if prov == "gcp" or any(
            r.get("relationship_type") in ("CAN_ASSUME", "GRANTS_PERMISSION_ON", "BELONGS_TO_SCOPE") and r.get("source_provider") == "gcp"
            for r in rels
        ):
            from cti.gcp_iam import get_gcp_iam_analysis
            gcp_iam = get_gcp_iam_analysis(self.db, eid, reference_time=ref_time if historical_mode else None)
            if gcp_iam and gcp_iam.get("has_gcp_iam"):
                in_count = gcp_iam.get("total_inbound_impersonations", 0)
                out_count = gcp_iam.get("total_outbound_impersonations", 0)
                if in_count > 0:
                    verified_facts.append(
                        f"[GCP_IAM] Entity '{cname}' can be assumed by {in_count} principal(s) via CAN_ASSUME impersonation."
                    )
                if out_count > 0:
                    verified_facts.append(
                        f"[GCP_IAM] Entity '{cname}' can impersonate {out_count} target service account(s) via CAN_ASSUME."
                    )
                for in_imp in gcp_iam.get("inbound_impersonations", []):
                    analytical_assessments.append(
                        f"[GCP_IMPERSONATION] Principal '{in_imp['source_name']}' can assume '{cname}' via CAN_ASSUME."
                    )

        # Phase 4B.3.5D & 4B.3.5E: GCP Audit Runtime Telemetry & Identity Attack Paths
        gcp_runtime = None
        gcp_attack_paths = None
        if prov == "gcp" or (gcp_iam and gcp_iam.get("has_gcp_iam")) or any(
            r.get("source_provider") == "gcp" or r.get("target_provider") == "gcp" for r in rels
        ):
            from cti.gcp_audit import get_gcp_runtime_telemetry
            from cti.gcp_attack_path import find_gcp_identity_attack_paths

            gcp_runtime = get_gcp_runtime_telemetry(
                self.db,
                eid,
                as_of=as_of_iso if historical_mode else None,
            )
            if gcp_runtime.get("runtime_event_count", 0) > 0:
                verified_facts.append(
                    f"[GCP_AUDIT] Observed {gcp_runtime['runtime_event_count']} GCP Cloud Audit event(s) for '{cname}'."
                )
            if gcp_runtime.get("failed_operation_count", 0) > 0:
                analytical_assessments.append(
                    f"[GCP_AUDIT_FAILURE] {gcp_runtime['failed_operation_count']} denied GCP operation(s) recorded for '{cname}'."
                )
            gcp_attack_paths = find_gcp_identity_attack_paths(
                self.db,
                eid,
                as_of=as_of_iso if historical_mode else None,
            )
            if gcp_attack_paths and gcp_attack_paths.get("paths"):
                analytical_assessments.append(
                    f"[GCP_ATTACK_PATH] Discovered {len(gcp_attack_paths['paths'])} GCP identity impersonation/escalation path(s)."
                )

        # Kubernetes RBAC, Workload Identity & Audit Attack Paths
        k8s_attack_paths = None
        if prov == "kubernetes" or any(
            r.get("source_provider") == "kubernetes" or r.get("target_provider") == "kubernetes" for r in rels
        ):
            from cti.kubernetes import find_k8s_attack_paths

            k8s_attack_paths = find_k8s_attack_paths(
                self.db,
                eid,
                as_of=as_of_iso if historical_mode else None,
            )
            if k8s_attack_paths and k8s_attack_paths.get("paths"):
                analytical_assessments.append(
                    f"[K8S_ATTACK_PATH] Discovered {len(k8s_attack_paths['paths'])} Kubernetes RBAC/Workload Identity path(s)."
                )

        hunting_hypotheses = self._build_hunting_hypotheses(
            entity, actors, malware_tools, vulnerabilities, techniques, indicators, infrastructure
        )

        assessment: Dict[str, Any] = {
            "1_executive_summary": {
                "verified_facts": verified_facts[:8],
                "analytical_assessments": analytical_assessments[:8],
                "enrichment_notes": enrichment_notes,
            },
            "2_entity_profile": {
                "id": eid,
                "canonical_name": cname,
                "entity_type": etype,
                "sub_type": entity.get("sub_type") or "",
                "description": entity.get("description") or "",
                "aliases": aliases,
                "first_seen_at": entity.get("first_seen_at"),
                "last_seen_at": entity.get("last_seen_at"),
                "attributes": attrs,
                "targeted_identities": [t["canonical_name"] for t in targets],
                "provider": entity.get("provider") or attrs.get("provider"),
                "tenant_id": entity.get("tenant_id") or attrs.get("tenant_id"),
                "account_scope_id": entity.get("account_scope_id") or attrs.get("account_scope_id"),
                "entity_subtype": entity.get("entity_subtype") or attrs.get("entity_subtype"),
                "native_id": entity.get("native_id") or attrs.get("native_id"),
                "raw_native_id": entity.get("raw_native_id") or attrs.get("raw_native_id"),
                "display_name": entity.get("display_name") or attrs.get("display_name"),
                "region": entity.get("region") or attrs.get("region"),
                **({"cve_validation": cve_validation_profile} if cve_validation_profile else {}),
            },
            "3_associated_threat_actors": actors,
            "4_malware_and_tools": malware_tools,
            "5_related_campaigns": campaigns,
            "6_ioc_collections": indicators,
            "7_infrastructure_relationships": infrastructure,
            "8_exploited_vulnerabilities": vulnerabilities,
            "9_mitre_attack_mapping": techniques,
            "10_technical_threat_research": reports,
            "cloud_principals": cloud_principals,
            "cloud_resources": cloud_resources,
            "cloud_policies": cloud_policies,
            "11_source_references_and_evidence": {
                "entity_observations": observations,
                "relationship_evidence_ledger": evidence_ledger,
                "unresolved_relationships_for_review": unresolved_relationships,
                "unresolved_temporal_correlation_paths": unresolved_temporal_paths,
                "as_of_timestamp": as_of_iso,
                "historical_mode": historical_mode,
                "excluded_future_evidence": excluded_future_evidence,
                "indeterminate_historical_evidence": indeterminate_historical_evidence,
                "relationships_valid_at_as_of": relationships_valid_at_as_of,
                "relationships_invalid_at_as_of": relationships_invalid_at_as_of,
                "relationships_unknown_validity_at_as_of": relationships_unknown_validity_at_as_of,
                "unresolved_historical_correlation_paths": unresolved_historical_correlation_paths,
            },
            "unresolved_relationships_for_review": unresolved_relationships,
            "unresolved_temporal_correlation_paths": unresolved_temporal_paths,
            "as_of_timestamp": as_of_iso,
            "historical_mode": historical_mode,
            "excluded_future_evidence": excluded_future_evidence,
            "indeterminate_historical_evidence": indeterminate_historical_evidence,
            "relationships_valid_at_as_of": relationships_valid_at_as_of,
            "relationships_invalid_at_as_of": relationships_invalid_at_as_of,
            "relationships_unknown_validity_at_as_of": relationships_unknown_validity_at_as_of,
            "unresolved_historical_correlation_paths": unresolved_historical_correlation_paths,
            "historical_freshness_status": score_breakdown.get("freshness", {}).get("status") if historical_mode else None,
            "12_intelligence_confidence": score_breakdown,
            "13_conflicting_or_missing_information": conflicts_and_gaps,
            "14_defensive_recommendations": defensive_recommendations,
            "15_potential_threat_hunting_hypotheses": hunting_hypotheses,
            **({"aws_iam_trust_intelligence": trust_analysis} if trust_analysis else {}),
            **({"aws_runtime_telemetry": runtime_telemetry} if runtime_telemetry and runtime_telemetry["has_runtime_activity"] else {}),
            **({"aws_identity_attack_paths": attack_paths} if attack_paths and attack_paths.get("paths") else {}),
            **({"entra_oauth_intelligence": entra_oauth} if entra_oauth and entra_oauth.get("has_grants") else {}),
            **({"entra_oauth_analysis": entra_oauth} if entra_oauth and entra_oauth.get("has_grants") else {}),
            **({"entra_runtime_telemetry": entra_telemetry} if entra_telemetry and entra_telemetry.get("has_runtime_telemetry") else {}),
            **({"entra_identity_attack_paths": entra_attack_paths} if entra_attack_paths and entra_attack_paths.get("paths") else {}),
            **({"gcp_iam_intelligence": gcp_iam} if gcp_iam and gcp_iam.get("has_gcp_iam") else {}),
            **({"gcp_runtime_telemetry": gcp_runtime} if gcp_runtime and (gcp_runtime.get("runtime_event_count") or gcp_runtime.get("failed_operation_count")) else {}),
            **({"gcp_identity_attack_paths": gcp_attack_paths} if gcp_attack_paths and gcp_attack_paths.get("paths") else {}),
            **({"k8s_attack_paths": k8s_attack_paths} if k8s_attack_paths and k8s_attack_paths.get("paths") else {}),
        }

        if use_llm or llm_model:
            llm_result = generate_llm_synthesis_detailed(
                assessment,
                model=llm_model,
                provider=llm_provider,
            )
            assessment["ai_analyst_metadata"] = {
                "status": llm_result.get("status"),
                "provider": llm_result.get("provider"),
                "model": llm_result.get("model"),
                "local_private": bool(llm_result.get("local_private")),
                "error": llm_result.get("error"),
            }
            if llm_result.get("synthesis"):
                assessment["ai_analytical_synthesis"] = llm_result["synthesis"]

        return assessment

    @staticmethod
    def _build_defensive_recommendations(
        entity: Dict[str, Any],
        attrs: Dict[str, Any],
        vulnerabilities: List[Dict[str, Any]],
        techniques: List[Dict[str, Any]],
        indicators: List[Dict[str, Any]],
    ) -> List[str]:
        recs: List[str] = []
        etype = entity["entity_type"]
        cname = entity["canonical_name"]

        if etype == "vulnerability":
            if attrs.get("cve_existence_status") == "UNKNOWN_EXISTENCE":
                recs.append(
                    f"[Vulnerability Verification Required]: {cname} is cited in threat research but unverified in authoritative NVD / CISA KEV registries. Confirm vendor advisory and firmware applicability before applying workarounds."
                )
            req_action = attrs.get("required_action")
            if req_action:
                recs.append(f"[CISA KEV Mandate for {cname}]: {req_action}")
            epss = attrs.get("epss_score")
            if epss and float(epss) >= 0.10:
                recs.append(
                    f"[High EPSS Priority]: {cname} has a {float(epss)*100:.1f}% 30-day exploitation probability. Prioritize emergency patching on internet-facing and cloud perimeter assets."
                )

        for v in vulnerabilities[:4]:
            if v.get("cve_existence_status") == "UNKNOWN_EXISTENCE":
                recs.append(
                    f"[Verify Linked CVE Reference {v['canonical_name']}]: Structurally valid CVE cited in threat research but unverified in NVD/KEV; validate vendor security advisory."
                )
            v_act = v.get("attributes", {}).get("required_action")
            if v_act:
                recs.append(f"[Patch Linked Vulnerability {v['canonical_name']}]: {v_act}")

        tech_names = " ".join(t["canonical_name"] for t in techniques).upper()
        if "T1552.005" in tech_names:
            recs.append(
                "[Cloud Metadata Hardening (T1552.005)]: Enforce IMDSv2 (`HttpTokens=required`, hop limit = 1) on all AWS EC2/EKS nodes and block pod egress to `169.254.169.254` via Kubernetes NetworkPolicies."
            )
        if "T1619" in tech_names or "T1567.002" in tech_names:
            recs.append(
                "[Cloud Storage Controls (T1619 / T1567.002)]: Enable S3 Block Public Access at the account level, audit `s3:ListBucket` / Azure Blob anonymous access, and alert on unauthorized `rclone` egress."
            )
        if "T1538" in tech_names:
            recs.append(
                "[Management Plane Isolation (T1538)]: Remove public internet exposure from Kubernetes Dashboards, Rancher, Portainer, and ArgoCD; require mutual TLS or zero-trust IAP."
            )
        if "T1078.004" in tech_names or "T1087.004" in tech_names or "T1098.001" in tech_names:
            recs.append(
                "[Cloud Identity & IAM Defense (T1078.004 / T1087.004)]: Enforce phishing-resistant FIDO2/WebAuthn MFA, restrict OAuth application consent in Entra ID, and monitor `iam:CreateAccessKey` / `sts:AssumeRole` anomalies."
            )
        if indicators:
            recs.append(
                f"[IOC Telemetry Blocking]: Deploy fresh indicators (Freshness >= 0.40) to egress firewalls/DNS sinkholes while reviewing aged indicators ({len(indicators)} total linked IOCs) SOLELY for historical log retro-hunting."
            )
        if not recs:
            recs.append(
                "Audit cloud control-plane logs (AWS CloudTrail, Azure Activity Logs, GCP Cloud Audit Logs) and restrict unauthenticated administrative APIs."
            )
        return recs

    @staticmethod
    def _build_hunting_hypotheses(
        entity: Dict[str, Any],
        actors: List[Dict[str, Any]],
        malware_tools: List[Dict[str, Any]],
        vulnerabilities: List[Dict[str, Any]],
        techniques: List[Dict[str, Any]],
        indicators: List[Dict[str, Any]],
        infrastructure: List[Dict[str, Any]],
    ) -> List[Dict[str, str]]:
        hypotheses: List[Dict[str, str]] = []
        cname = entity["canonical_name"]
        tech_names = " ".join(t["canonical_name"] for t in techniques).upper()

        if "T1580" in tech_names or "T1087.004" in tech_names:
            hypotheses.append(
                {
                    "hypothesis": f"Adversaries associated with {cname} may be performing bursts of read-only Cloud IAM / Infrastructure reconnaissance API calls from unfamiliar ASNs or assumed roles.",
                    "data_sources": "AWS CloudTrail, Microsoft Entra ID Sign-in/Audit Logs, GCP Cloud Audit Logs, Kubernetes API Audit Logs",
                    "hunt_query_focus": "Filter for rapid sequences of `sts:GetCallerIdentity`, `iam:ListRoles`, `ec2:DescribeInstances`, `s3:ListAllMyBuckets`, or unauthenticated `/api/v1/namespaces` requests within a 5-minute window.",
                }
            )
        if "T1552.005" in tech_names:
            hypotheses.append(
                {
                    "hypothesis": "Web tier or container workloads may be suffering SSRF exploitation targeting the Cloud Instance Metadata Service (169.254.169.254) followed by external use of temporary IAM credentials.",
                    "data_sources": "VPC Flow Logs, Envoy/Ingress Access Logs, AWS CloudTrail (`userIdentity.type = AssumedRole`)",
                    "hunt_query_focus": "Correlate EC2/EKS role credentials used from external non-cloud IPv4 addresses (impossible travel / ASN mismatch).",
                }
            )
        if malware_tools:
            mw_names = ", ".join(m["canonical_name"] for m in malware_tools[:4])
            hypotheses.append(
                {
                    "hypothesis": f"Endpoints or cloud workloads may exhibit process execution, named pipes, or outbound C2 beacons associated with {mw_names}.",
                    "data_sources": "EDR Process/Network Telemetry, Zeek/Suricata TLS & DNS Logs",
                    "hunt_query_focus": f"Hunt for process creation anomalies, JARM/JA3S fingerprints, or outbound connections to hosting ASNs ({', '.join(i['canonical_name'] for i in infrastructure[:3]) or 'VPS/Cloud ASNs'}).",
                }
            )
        if vulnerabilities:
            cve_names = ", ".join(v["canonical_name"] for v in vulnerabilities[:4])
            hypotheses.append(
                {
                    "hypothesis": f"Perimeter appliances or container runtimes vulnerable to {cve_names} may have been exploited prior to patch application.",
                    "data_sources": "WAF Logs, Appliance Syslog, Container Runtime (`runc`/`containerd`) Audit Logs",
                    "hunt_query_focus": f"Inspect historical access logs and child processes spawned by web/VPN daemons on assets running software affected by {cve_names}.",
                }
            )
        if not hypotheses:
            hypotheses.append(
                {
                    "hypothesis": f"Activity linked to {cname} may manifest in anomalous authentication or egress network traffic across cloud and enterprise perimeters.",
                    "data_sources": "Cloud Control-Plane Audit Logs, DNS Query Logs, Firewall Egress Telemetry",
                    "hunt_query_focus": f"Retro-hunt local telemetry over the last 30 days for any sightings of '{cname}' or its linked observables.",
                }
            )
        return hypotheses

    def render_investigation_rich(
        self,
        assessment: Dict[str, Any],
        console: Console,
        *,
        detections: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Render the complete 15-section CTI investigation report in Rich terminal UI."""
        prof = assessment["2_entity_profile"]
        exec_sum = assessment["1_executive_summary"]
        conf = assessment["12_intelligence_confidence"]

        # Banner
        hist_banner = ""
        if assessment.get("historical_mode"):
            hist_banner = f"[bold black on yellow] HISTORICAL INTELLIGENCE RECONSTRUCTION (AS OF: {assessment.get('as_of_timestamp')}) [/bold black on yellow]\n"

        title_str = (
            f"{hist_banner}"
            f"[bold white on blue] CTI INVESTIGATION DOSSIER [/bold white on blue] "
            f"[bold bright_cyan]{prof['canonical_name']}[/bold bright_cyan] "
            f"([yellow]{prof['entity_type']} / {prof['sub_type'] or 'canonical'}[/yellow])\n"
            f"[dim]STIX ID:[/dim] {prof['id']}   •   "
            f"[bold]Composite Confidence:[/bold] [bright_green]{conf.get('confidence_score', 'N/A')}/100[/bright_green]   •   "
            f"[bold]Freshness:[/bold] [cyan]{conf.get('freshness_score', 1.0)}[/cyan]"
        )
        console.print(Panel(title_str, box=box.DOUBLE_EDGE, border_style="bright_blue"))

        # 1. Executive Summary
        exec_lines = ["[bold bright_green]Verified Facts (CONFIRMED / REPORTED):[/bold bright_green]"]
        for vf in exec_sum["verified_facts"]:
            exec_lines.append(f"  • {vf}")
        exec_lines.append("\n[bold bright_yellow]Analytical Assessments & Hypotheses (ASSESSED / INFERRED / UNVERIFIED):[/bold bright_yellow]")
        for aa in exec_sum["analytical_assessments"]:
            exec_lines.append(f"  • {aa}")
        if exec_sum.get("enrichment_notes"):
            exec_lines.append("\n[bold cyan]Live On-Demand Enrichment Performed:[/bold cyan]")
            for note in exec_sum["enrichment_notes"]:
                exec_lines.append(f"  ✓ {note}")
        console.print(
            Panel(
                "\n".join(exec_lines),
                title="[bold]1. Executive Summary[/bold]",
                border_style="cyan",
            )
        )

        # 2. Entity Profile
        prof_lines = [
            f"[bold]Canonical Name:[/bold] {prof['canonical_name']}",
            f"[bold]Entity Type:[/bold] {prof['entity_type']} ({prof['sub_type']})",
            f"[bold]Known Aliases (MISP Galaxy / MITRE):[/bold] {', '.join(prof['aliases']) if prof['aliases'] else 'None'}",
            f"[bold]First Seen:[/bold] {prof['first_seen_at']}   |   [bold]Last Seen:[/bold] {prof['last_seen_at']}",
            f"[bold]Targeted Sectors / Geographies:[/bold] {', '.join(prof['targeted_identities']) if prof['targeted_identities'] else 'Not specified'}",
            f"[bold]Description:[/bold] {prof['description'] or 'N/A'}",
        ]
        if prof["attributes"]:
            prof_lines.append(
                f"[bold]Structured Attributes:[/bold] {json.dumps(prof['attributes'])}"
            )
        console.print(
            Panel(
                "\n".join(prof_lines),
                title="[bold]2. Entity Profile & Target Victimology[/bold]",
                border_style="bright_white",
            )
        )

        # Helper to render entity link sections (Sections 3, 4, 5, 6, 7, 8, 9, 10)
        def _render_link_table(
            sec_title: str, items: List[Dict[str, Any]], color: str = "cyan"
        ) -> None:
            tbl = Table(
                title=sec_title,
                box=box.SIMPLE_HEAD,
                header_style=f"bold {color}",
                expand=True,
            )
            tbl.add_column("Entity Name", style="bold white", ratio=3, min_width=22)
            tbl.add_column("Relationship", style=color, no_wrap=True, min_width=14)
            tbl.add_column("Epistemic Status", style="bold magenta", no_wrap=True, min_width=12)
            tbl.add_column("Rel Conf", justify="right", style="bold yellow", no_wrap=True, min_width=8)
            tbl.add_column("Rel Freshness", justify="right", style="bold cyan", no_wrap=True, min_width=13)
            tbl.add_column("Endpoint Fresh", justify="right", style="green", no_wrap=True, min_width=13)
            tbl.add_column("Supporting Evidence Summary", ratio=4, min_width=26)

            if not items:
                tbl.add_row("None linked in local graph", "—", "—", "—", "—", "—", "—")
            else:
                for it in items[:12]:
                    ev_list = it.get("evidence") or []
                    top_ev = ev_list[0]["evidence_snippet"] if ev_list else "Direct observation"
                    conflict_badge = " [bold red][CONFLICT][/bold red]" if it.get("has_conflict") else ""
                    comm_badge = " [yellow][Commodity Tool][/yellow]" if it.get("is_commodity") else ""

                    # Distinctly format Relationship Freshness vs. Endpoint Freshness
                    rel_fresh_info = it.get("relationship_freshness") or {}
                    m_score = rel_fresh_info.get("measured_freshness_score")
                    fresh_status = rel_fresh_info.get("status") or "N/A"
                    if m_score is not None:
                        rel_fresh_str = f"{m_score:.2f} ({fresh_status})"
                    elif fresh_status == "NOT_APPLICABLE":
                        rel_fresh_str = "N/A (Struct)"
                    elif fresh_status == "UNKNOWN_RECENCY":
                        rel_fresh_str = "Unknown"
                    else:
                        rel_fresh_str = str(fresh_status)

                    ent_fresh = it.get("entity_freshness")
                    ent_fresh_str = f"{ent_fresh:.2f}" if isinstance(ent_fresh, (int, float)) else "—"

                    tbl.add_row(
                        f"{it['canonical_name']}{comm_badge}{conflict_badge}",
                        it["relationship_type"],
                        it["epistemic_status"],
                        f"{it['relationship_confidence']}/100",
                        rel_fresh_str,
                        ent_fresh_str,
                        top_ev[:120],
                    )
            console.print(tbl)

        _render_link_table("3. Associated Threat Actors", assessment["3_associated_threat_actors"], "bright_red")
        _render_link_table("4. Malware Families and Dual-Use Tools", assessment["4_malware_and_tools"], "bright_magenta")
        _render_link_table("5. Related Campaigns", assessment["5_related_campaigns"], "yellow")
        _render_link_table("6. IOC Collections (IPs, Domains, URLs, Hashes)", assessment["6_ioc_collections"], "bright_yellow")
        _render_link_table("7. Infrastructure & Hosting Relationships (ASNs / C2s)", assessment["7_infrastructure_relationships"], "green")
        _render_link_table("8. Exploited Vulnerabilities (CISA KEV / EPSS / NVD)", assessment["8_exploited_vulnerabilities"], "red")
        _render_link_table("9. MITRE ATT&CK Tactics & Techniques", assessment["9_mitre_attack_mapping"], "cyan")
        _render_link_table("10. Technical Threat Research Reports", assessment["10_technical_threat_research"], "bright_cyan")

        # 11. Source References and Evidence Ledger
        ev_table = Table(
            title="11. Source References & Provenance Evidence Ledger",
            box=box.SIMPLE_HEAD,
            header_style="bold bright_white",
            expand=True,
        )
        ev_table.add_column("Source (Admiralty)", style="cyan", ratio=2, min_width=18)
        ev_table.add_column("Epistemic Claim", style="magenta", no_wrap=True, min_width=11)
        ev_table.add_column("Grade", justify="right", style="yellow", no_wrap=True, min_width=5)
        ev_table.add_column("Evidence Snippet & Provenance", style="white", ratio=5, min_width=32)

        ledger = assessment["11_source_references_and_evidence"]["relationship_evidence_ledger"]
        if ledger:
            for ev in ledger[:12]:
                ev_table.add_row(
                    f"{ev['source_name']} [{ev['admiralty_rating']}]",
                    ev["epistemic_claim"],
                    f"{ev['evidence_grade']}/5",
                    f"[bold]{ev['relationship']}[/bold]: {ev['snippet'][:140]}",
                )
        else:
            for obs in assessment["11_source_references_and_evidence"]["entity_observations"][:8]:
                ev_table.add_row(
                    f"{obs.get('source_name') or obs['source_id']} [{obs.get('admiralty_reliability', 'B')}]",
                    "OBSERVED",
                    "4/5",
                    f"Observed entity '{prof['canonical_name']}' at {obs['last_observed_at']}",
                )
        console.print(ev_table)

        unresolved_items = assessment.get("unresolved_relationships_for_review") or []
        if unresolved_items:
            _render_link_table(
                "11b. Unresolved / Analyst-Review Relationships (Excluded from Active Assessment)",
                unresolved_items,
                "bright_yellow",
            )

        # 11c. Unresolved Multi-Hop Temporal Paths (Phase 4B.2.3)
        temporal_paths = assessment.get("unresolved_temporal_correlation_paths") or []
        if temporal_paths:
            t_table = Table(
                title="11c. Unresolved Multi-Hop Temporal Paths (Excluded Pending Temporal Verification)",
                box=box.SIMPLE_HEAD,
                header_style="bold bright_yellow",
                expand=True,
            )
            t_table.add_column("Correlation Path", style="bold white", ratio=3, min_width=25)
            t_table.add_column("Eligibility Status", style="bold red", no_wrap=True, min_width=22)
            t_table.add_column("Rejection Reason / Evidence Gap", ratio=4, min_width=35)

            for tp in temporal_paths[:8]:
                path_str = " -> ".join(e.get("canonical_name", "Unknown") for e in tp.get("participating_entities", []))
                st_color = "red" if tp.get("eligibility_status") == "TEMPORALLY_INCOMPATIBLE" else "yellow"
                t_table.add_row(
                    path_str,
                    f"[{st_color}]{tp.get('eligibility_status')}[/{st_color}]",
                    f"{tp.get('reason') or ''} {tp.get('missing_evidence') or ''}".strip(),
                )
            console.print(t_table)

        # 11d. Historical Intelligence Reconstruction Metadata (Phase 4B.2.5)
        if assessment.get("historical_mode"):
            h_table = Table(
                title=f"11d. Historical Intelligence Reconstruction (As-Of: {assessment.get('as_of_timestamp')})",
                box=box.SIMPLE_HEAD,
                header_style="bold bright_cyan",
                expand=True,
            )
            h_table.add_column("Reconstruction Dimension", style="bold white", ratio=3, min_width=25)
            h_table.add_column("Count / Status", style="bold yellow", no_wrap=True, min_width=15)
            h_table.add_column("Historical Methodology & Safeguard Notes", ratio=4, min_width=35)

            ex_ev = assessment.get("excluded_future_evidence") or []
            ind_ev = assessment.get("indeterminate_historical_evidence") or []
            val_rels = assessment.get("relationships_valid_at_as_of") or []
            inv_rels = assessment.get("relationships_invalid_at_as_of") or []
            unk_rels = assessment.get("relationships_unknown_validity_at_as_of") or []

            h_table.add_row(
                "Excluded Future Evidence",
                str(len(ex_ev)),
                "Evidence published or collected after reference time excluded from historical view.",
            )
            h_table.add_row(
                "Indeterminate Availability Evidence",
                str(len(ind_ev)),
                "Evidence lacking both published_at and collected_at quarantined from defensible knowledge.",
            )
            h_table.add_row(
                "Relationships Valid at Reference Time",
                str(len(val_rels)),
                "Relationships with active temporal validity interval encompassing as_of.",
            )
            h_table.add_row(
                "Relationships Invalid at Reference Time",
                str(len(inv_rels)),
                "Relationships expired prior to as_of or not yet valid; excluded from verified findings.",
            )
            h_table.add_row(
                "Relationships with Unknown Validity",
                str(len(unk_rels)),
                "Relationships without explicit temporal intervals; retained with UNKNOWN temporal status.",
            )
            console.print(h_table)

        # 12. Intelligence Confidence Breakdown
        src_rel = conf.get("source_reliability", {})
        ev_conf = conf.get("evidence_confidence", {})
        fresh_info = conf.get("freshness", {})
        conf_text = (
            f"• [bold]Composite Confidence Score:[/bold] [bright_green]{conf.get('confidence_score', 'N/A')}/100[/bright_green]\n"
            f"• [bold]1. Source Reliability (Admiralty Scale):[/bold] {src_rel.get('source_reliability', 'N/A')} "
            f"(Best Rating: [bold cyan]{src_rel.get('best_rating', 'B')}[/bold cyan], Independent Sources: {src_rel.get('independent_sources', 1)})\n"
            f"• [bold]2. Evidence Confidence:[/bold] {ev_conf.get('evidence_confidence', 'N/A')} "
            f"(Base: {ev_conf.get('epistemic_base', 'N/A')}, Corroboration Bonus: +{ev_conf.get('corroboration_bonus', 0.0)}, Conflict Penalty: -{ev_conf.get('conflict_penalty', 0.0)})\n"
            f"• [bold]3. Indicator Freshness Decay:[/bold] {fresh_info.get('freshness_score', 1.0)} "
            f"(Status: [bold yellow]{fresh_info.get('status', 'ACTIVE')}[/bold yellow], Age: {fresh_info.get('age_days', 0.0)} days, Half-Life: {fresh_info.get('half_life_days') or '∞'} days)"
        )
        console.print(
            Panel(
                conf_text,
                title="[bold]12. Explainable Intelligence Confidence Assessment[/bold]",
                border_style="green",
            )
        )

        # 13. Conflicting or Missing Information
        gaps = assessment["13_conflicting_or_missing_information"]
        gap_lines = [f"⚠ {g}" for g in gaps] if gaps else ["✓ No conflicting intelligence or warninglist collisions detected."]
        console.print(
            Panel(
                "\n".join(gap_lines),
                title="[bold]13. Conflicting or Missing Information (Intelligence Gaps)[/bold]",
                border_style="yellow",
            )
        )

        # 14. Defensive Recommendations
        rec_lines = [f"• {r}" for r in assessment["14_defensive_recommendations"]]
        console.print(
            Panel(
                "\n".join(rec_lines),
                title="[bold]14. Defensive Recommendations[/bold]",
                border_style="bright_green",
            )
        )

        # 15. Threat-Hunting Hypotheses
        hunt_lines: List[str] = []
        for idx, h in enumerate(assessment["15_potential_threat_hunting_hypotheses"], 1):
            hunt_lines.append(
                f"[bold cyan]Hypothesis #{idx}:[/bold cyan] {h['hypothesis']}\n"
                f"  [dim]Telemetry Sources:[/dim] {h['data_sources']}\n"
                f"  [dim]Analytic Focus:[/dim] {h['hunt_query_focus']}"
            )
        console.print(
            Panel(
                "\n\n".join(hunt_lines),
                title="[bold]15. Potential Threat-Hunting Hypotheses[/bold]",
                border_style="bright_magenta",
            )
        )

        ai_meta = assessment.get("ai_analyst_metadata") or {}
        if assessment.get("ai_analytical_synthesis"):
            provider_label = str(ai_meta.get("provider") or "llm").upper()
            model_label = str(ai_meta.get("model") or "auto")
            privacy_badge = (
                "Local Private Ollama"
                if ai_meta.get("local_private")
                else "External Cloud LLM"
            )
            console.print(
                Panel(
                    assessment["ai_analytical_synthesis"],
                    title=(
                        "[bold]AI Analytical Synthesis "
                        f"({provider_label}: {model_label} | {privacy_badge} | Evidence-Bound)[/bold]"
                    ),
                    border_style="bright_blue",
                )
            )
        elif ai_meta.get("status") == "ERROR" and ai_meta.get("error"):
            console.print(
                Panel(
                    f"[yellow]{ai_meta['error']}[/yellow]",
                    title=(
                        "[bold yellow]AI Analytical Synthesis Unavailable "
                        f"({str(ai_meta.get('provider') or 'llm').upper()}: "
                        f"{ai_meta.get('model') or 'auto'})[/bold yellow]"
                    ),
                    border_style="yellow",
                )
            )

        self._render_cloud_and_detection_panels(assessment, console, detections=detections)

    @staticmethod
    def _render_cloud_and_detection_panels(
        assessment: Dict[str, Any],
        console: Console,
        *,
        detections: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Render visual Rich Trees for Multi-Cloud Attack Paths and Compiled Detections."""
        for key, title, color in (
            ("aws_identity_attack_paths", "AWS Identity Attack-Path Tree", "yellow"),
            ("entra_identity_attack_paths", "Microsoft Entra Attack-Path Tree", "bright_blue"),
            ("gcp_identity_attack_paths", "GCP Identity Attack-Path Tree", "green"),
            ("k8s_attack_paths", "Kubernetes RBAC & Workload Identity Attack-Path Tree", "magenta"),
        ):
            ap = assessment.get(key) or {}
            paths = ap.get("paths") or []
            if paths:
                root = Tree(f"[bold {color}]{title}[/bold {color}] ({len(paths)} path(s))")
                for idx, p in enumerate(paths[:8], 1):
                    cls_tag = p.get("overall_evidence_classification", "UNKNOWN")
                    start_name = (p.get("starting_principal") or p.get("starting_entity") or {}).get("canonical_name", "?")
                    branch = root.add(
                        f"[bold]Path #{idx}[/bold] [{cls_tag}] — {p.get('scenario_type')}: "
                        f"[cyan]{start_name}[/cyan]"
                    )
                    for seg in p.get("segments") or []:
                        tgt = seg.get("target_name") or (seg.get("target") or {}).get("canonical_name", "?")
                        rtype = seg.get("relationship_type", "?")
                        scls = seg.get("classification") or seg.get("evidence_classification") or ""
                        branch.add(f"[bold]{rtype}[/bold] -> [white]{tgt}[/white] [dim]({scls})[/dim]")
                console.print(Panel(root, border_style=color))

        gcp_iam = assessment.get("gcp_iam_intelligence") or {}
        if gcp_iam.get("has_gcp_iam"):
            gtree = Tree("[bold green]GCP IAM & Service Account Impersonation[/bold green]")
            for imp in (gcp_iam.get("inbound_impersonations") or [])[:8]:
                gtree.add(f"[yellow]{imp['source_name']}[/yellow] --[CAN_ASSUME]--> [bold white]Target[/bold white]")
            for imp in (gcp_iam.get("outbound_impersonations") or [])[:8]:
                gtree.add(f"[bold white]Entity[/bold white] --[CAN_ASSUME]--> [cyan]{imp['target_name']}[/cyan]")
            console.print(Panel(gtree, border_style="green"))

        if detections and detections.get("rules"):
            rules = detections["rules"]
            det_blocks: List[str] = []
            for s in rules.get("sigma") or []:
                det_blocks.append(f"[bold cyan]Sigma YAML ({s['name']}):[/bold cyan]\n{s['yaml'].strip()}")
            for fmt_key, fmt_lbl in (
                ("kql", "Microsoft Sentinel KQL"),
                ("athena", "AWS Athena / CloudTrail SQL"),
                ("gcp", "GCP Cloud Logging Filter"),
            ):
                if rules.get(fmt_key):
                    det_blocks.append(f"[bold green]{fmt_lbl}:[/bold green]\n{rules[fmt_key].strip()}")
            if det_blocks:
                console.print(
                    Panel(
                        "\n\n".join(det_blocks),
                        title="[bold]Compiled Detection-as-Code Rules[/bold]",
                        border_style="bright_cyan",
                    )
                )
