"""
Evidence-Driven Multi-Hop Intelligence Correlation Engine
=========================================================
Executes deterministic graph correlation rules across Threat Actors, Malware,
Tools, Indicators, Campaigns, Vulnerabilities, Infrastructure, Reports, and
MITRE ATT&CK techniques while enforcing strict epistemic guardrails:
  - Commodity / Shared-Tool Attribution Guardrail
  - Unstructured Document Co-Occurrence Guardrail
  - Multi-Source Independent Corroboration Promotion
  - Infrastructure & ASN C2 Clustering
  - Contradiction & MISP Warninglist Conflict Detection
"""

from __future__ import annotations

import datetime as dt
import json
import re
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

from cti.cidr_index import build_benign_cidr_index_from_db
from cti.database import CTIGraphDB, is_shared_cloud_or_hosting_provider
from cti.models import (
    is_commodity_malware_or_tool,
    validate_entity_record,
    validate_relationship_record,
)
from cti.normalizer import IPV4_RE, check_warninglist, validate_cve_id
from cti.scoring import parse_and_validate_timestamp
from cti.temporal import (
    TemporalEligibilityStatus,
    TemporalInterval,
    evaluate_path_temporal_eligibility,
    intersect_two_intervals,
    parse_interval_from_record,
)


def split_into_sentences(text: str) -> List[Tuple[str, int, int]]:
    """
    Split text into distinct sentences with character offsets, protecting common abbreviations.
    Phase 4B.1.2: Deterministic sentence segmentation preventing cross-sentence claim bleed.
    """
    if not text:
        return []
    abbr_pat = re.compile(
        r"\b(?:e\.g|i\.e|vs|etc|dr|mr|mrs|inc|ltd|corp|no|v)\.", re.IGNORECASE
    )
    masked = abbr_pat.sub(lambda m: m.group(0)[:-1] + "§", text)
    sentence_spans: List[Tuple[str, int, int]] = []
    curr_start = 0
    split_pat = re.compile(r"(?:[.!?]+(?:\s+|\n+|$)|[\r\n]+)")
    for match in split_pat.finditer(masked):
        end = match.end()
        sent_raw = text[curr_start:end].strip()
        if sent_raw:
            sent_start = text.find(sent_raw, curr_start)
            sent_end = sent_start + len(sent_raw)
            sentence_spans.append((sent_raw, sent_start, sent_end))
        curr_start = end
    if curr_start < len(text):
        rest = text[curr_start:].strip()
        if rest:
            sent_start = text.find(rest, curr_start)
            sentence_spans.append((rest, sent_start, sent_start + len(rest)))
    return sentence_spans if sentence_spans else [(text.strip(), 0, len(text))]


def _classify_cve_sentence(sent: str) -> Dict[str, Any]:
    """Classify a single sentence containing a CVE reference into a contextual category."""
    sent_lower = sent.lower()

    # 1. Negation, non-impact, and unaffected context
    negation_patterns = [
        r"\b(?:not affected|unaffected|does not affect|not vulnerable|did not exploit|does not exploit)\b",
        r"\b(?:no evidence of (?:active )?exploitation|no known exploit|no active exploitation|no observed exploitation)\b",
        r"\b(?:ruled out|investigated and ruled out|false positive|not targeted)\b",
        r"\b(?:found no evidence of exploitation|no indications of exploitation|exploitation explicitly denied)\b",
    ]
    for pat in negation_patterns:
        if re.search(pat, sent_lower):
            return {
                "category": "NOT_AFFECTED",
                "is_exploited": False,
                "reason": f"Context indicates target/campaign is not affected: '{pat}'",
                "snippet": sent,
            }

    # 2. Laboratory demonstration / simulation / authorized pentest
    lab_patterns = [
        r"\b(?:in a (?:controlled )?laboratory|in a lab environment|laboratory (?:system|test|environment|network))\b",
        r"\b(?:simulated exploitation|authorized penetration test|penetration testing exercise|red team exercise in a testbed)\b",
        r"\b(?:tested against a (?:local|lab) instance|demonstrated in a lab(?:oratory)?)\b",
        r"\b(?:against a laboratory system|controlled testbed|controlled environment)\b",
    ]
    for pat in lab_patterns:
        if re.search(pat, sent_lower):
            return {
                "category": "LAB_DEMONSTRATION",
                "is_exploited": False,
                "reason": "Exploitation demonstrated in a controlled laboratory, testbed, or simulated environment.",
                "snippet": sent,
            }

    # 3. Proof-of-concept availability (code release / GitHub PoC without in-the-wild exploitation)
    poc_patterns = [
        r"\b(?:proof-of-concept|proof of concept|poc)\b",
        r"\b(?:exploit code (?:published|released|available)|poc (?:published|released|available))\b",
        r"\b(?:exploit script|github repository|published on github|exploit demonstration)\b",
        r"\b(?:exploit payload was demonstrated|weaponized proof of concept|weaponized poc)\b",
    ]
    has_poc = any(re.search(pat, sent_lower) for pat in poc_patterns)

    # 4. Historical exploitation (past exploitation that is now patched/inactive)
    historical_patterns = [
        r"\b(?:was exploited in (?:the wild in )?\d{4}|historical exploitation|exploited previously|incident in \d{4} exploited)\b",
        r"\b(?:systems have since been patched|prior to patch application was exploited|past exploitation)\b",
        r"\b(?:no exploitation has been observed in current monitoring|previously exploited but (?:now )?patched)\b",
    ]
    for pat in historical_patterns:
        if re.search(pat, sent_lower):
            return {
                "category": "HISTORICAL_EXPLOITATION",
                "is_exploited": False,
                "reason": "Historical exploitation observed in the past; no evidence of active ongoing campaign.",
                "snippet": sent,
            }

    # 5. Conditional or hypothetical exploitation
    conditional_patterns = [
        r"\b(?:if attackers exploit|could allow an attacker|potential for exploitation|can theoretically be exploited)\b",
        r"\b(?:could be exploited|may allow (?:remote )?code execution|if successfully exploited)\b",
    ]
    for pat in conditional_patterns:
        if re.search(pat, sent_lower):
            return {
                "category": "CONDITIONAL_EXPLOITATION",
                "is_exploited": False,
                "reason": "Hypothetical or conditional vulnerability description.",
                "snippet": sent,
            }

    # 6. Active explicit in-the-wild exploitation claims
    exploit_patterns = [
        r"\b(?:active(?:ly)? exploit(?:ed|ing|s)?|in-the-wild exploitation|in the wild|zero-day|0-day)\b",
        r"\b(?:mass exploitation|targeted exploitation|weaponiz(?:ed|ing)|exploit payload|exploit chain)\b",
        r"\b(?:actively abusing|threat actor abused|adversaries exploited|observed exploiting)\b",
    ]
    has_exploit = any(re.search(pat, sent_lower) for pat in exploit_patterns)

    # 7. Patch, mitigation, remediation, workaround, or advisory release
    patch_patterns = [
        r"\b(?:patch(?:ed|es)?|hotfix|security update|firmware update|software update|vendor advisory|security advisory)\b",
        r"\b(?:mitigat(?:ed|ion|ions)|workaround|remediat(?:ed|ion)|fixed|resolved)\b",
        r"\b(?:upgrade to|addressed in version|recommended update|update(?:s)? available|patch(?:es)? available)\b",
    ]
    has_patch = any(re.search(pat, sent_lower) for pat in patch_patterns)

    if has_poc and not (re.search(r"\b(?:in-the-wild|in the wild|active(?:ly)? exploit)\b", sent_lower)):
        return {
            "category": "POC_AVAILABLE",
            "is_exploited": False,
            "reason": "Proof-of-concept or exploit publication without verified in-the-wild exploitation.",
            "snippet": sent,
        }

    if has_patch and not has_exploit:
        return {
            "category": "PATCH_OR_MITIGATION",
            "is_exploited": False,
            "reason": "Context is a patch announcement, mitigation guide, or remediation guidance.",
            "snippet": sent,
        }

    if not has_exploit:
        return {
            "category": "CASUAL_MENTION",
            "is_exploited": False,
            "reason": "Casual CVE reference or vulnerability description without active exploitation claim.",
            "snippet": sent,
        }

    return {
        "category": "EXPLICIT_EXPLOITATION",
        "is_exploited": True,
        "epistemic_claim": "ASSESSED",
        "evidence_grade": 4,
        "reason": "Explicit active in-the-wild exploitation claims identified in campaign/threat text.",
        "snippet": sent,
    }


def evaluate_cve_exploitation_context(
    text: str, cve_id: str
) -> Dict[str, Any]:
    """
    Context-aware evaluation of CVE references in unstructured or semi-structured text.
    Phase 4B.1.2 Guardrails:
      1. Requires exact word-boundary presence of `cve_id`.
      2. Deterministic sentence segmentation prevents cross-sentence claim bleed.
      3. Evaluates ALL occurrences across sentences to capture distant claims without first-match blindness.
      4. Distinguishes active in-the-wild exploitation from PoC availability, lab demos,
         conditional hypotheticals, historical exploitation, patch announcements, and negations.
      5. Detects conflicting reports across sentences without silent resolution.
      6. A text mention alone must NEVER create a CONFIRMED exploitation relationship.
    """
    cve_upper = cve_id.strip().upper()
    if not text:
        return {"has_cve": False, "is_exploited": False, "reason": "EMPTY_TEXT"}

    # Word-boundary check so CVE-2024-3400 doesn't match CVE-2024-34000
    pattern = r"(?<![A-Z0-9_-])" + re.escape(cve_upper) + r"(?![A-Z0-9_-])"
    if not re.search(pattern, text, re.IGNORECASE):
        return {"has_cve": False, "is_exploited": False, "reason": "CVE_NOT_FOUND"}

    sentences = split_into_sentences(text)
    cve_claims: List[Dict[str, Any]] = []
    for sent, _, _ in sentences:
        if re.search(pattern, sent, re.IGNORECASE):
            cve_claims.append(_classify_cve_sentence(sent))

    if not cve_claims:
        cve_claims.append(_classify_cve_sentence(text))

    categories = [c["category"] for c in cve_claims]
    has_exploit = any(c["is_exploited"] for c in cve_claims)
    has_negation = "NOT_AFFECTED" in categories

    if has_exploit and has_negation:
        return {
            "has_cve": True,
            "is_exploited": False,
            "has_conflict": True,
            "context_category": "CONFLICTING_REPORTS",
            "claims": cve_claims,
            "reason": "Conflicting claims identified: active exploitation reported alongside explicit negation of exploitation.",
            "snippet": " | ".join(c["snippet"] for c in cve_claims),
        }

    if has_exploit:
        exploit_claim = next(c for c in cve_claims if c["is_exploited"])
        return {
            "has_cve": True,
            "is_exploited": True,
            "has_conflict": False,
            "context_category": "EXPLICIT_EXPLOITATION",
            "epistemic_claim": "ASSESSED",
            "evidence_grade": 4,
            "claims": cve_claims,
            "reason": exploit_claim["reason"],
            "snippet": exploit_claim["snippet"],
        }

    # Return primary non-exploitation category
    for cat in (
        "NOT_AFFECTED",
        "LAB_DEMONSTRATION",
        "POC_AVAILABLE",
        "HISTORICAL_EXPLOITATION",
        "CONDITIONAL_EXPLOITATION",
        "PATCH_OR_MITIGATION",
    ):
        if cat in categories:
            claim = next(c for c in cve_claims if c["category"] == cat)
            res: Dict[str, Any] = {
                "has_cve": True,
                "is_exploited": False,
                "has_conflict": False,
                "context_category": cat,
                "claims": cve_claims,
                "reason": claim["reason"],
                "snippet": claim["snippet"],
            }
            if cat == "NOT_AFFECTED":
                res["is_negated"] = True
            elif cat == "PATCH_OR_MITIGATION":
                res["is_patch_or_mitigation"] = True
            return res

    return {
        "has_cve": True,
        "is_exploited": False,
        "has_conflict": False,
        "context_category": "CASUAL_MENTION",
        "is_casual_mention": True,
        "claims": cve_claims,
        "reason": cve_claims[0]["reason"],
        "snippet": cve_claims[0]["snippet"],
    }


class IntelligenceCorrelator:
    """Deterministic multi-hop CTI correlation engine with temporal eligibility gating."""

    def __init__(self, db: CTIGraphDB) -> None:
        self.db = db
        self.unresolved_temporal_paths: List[Dict[str, Any]] = []

    def get_unresolved_temporal_paths(self) -> List[Dict[str, Any]]:
        """Return all candidate correlation paths rejected or flagged due to temporal eligibility."""
        return list(self.unresolved_temporal_paths)

    def run_all_correlations(self, reference_time: Optional[dt.datetime] = None) -> Dict[str, int]:
        """
        Execute all graph correlation passes and return summary counts of derived
        and promoted relationships.
        Enforces strict temporal eligibility across all multi-hop paths (Phase 4B.2.3).
        """
        self.unresolved_temporal_paths.clear()
        ref_time = reference_time or dt.datetime.now(dt.timezone.utc)
        if ref_time.tzinfo is None:
            ref_time = ref_time.replace(tzinfo=dt.timezone.utc)

        stats = {
            "warninglist_reconciled": 0,
            "malware_infrastructure_links": 0,
            "actor_indicator_pivots": 0,
            "campaign_vulnerability_links": 0,
            "corroboration_promotions": 0,
            "conflicts_flagged": 0,
        }

        stats["warninglist_reconciled"] = self._reconcile_warninglist_and_cloud_cidrs()
        stats["malware_infrastructure_links"] = self._correlate_malware_and_infrastructure(ref_time)
        stats["actor_indicator_pivots"] = self._correlate_indicators_to_actors_via_malware(ref_time)
        stats["campaign_vulnerability_links"] = self._correlate_campaigns_and_vulnerabilities(ref_time)
        stats["corroboration_promotions"] = self._promote_multi_source_corroborations(ref_time)
        stats["conflicts_flagged"] = self._detect_and_flag_conflicts()

        return stats

    def _correlate_malware_and_infrastructure(self, reference_time: Optional[dt.datetime] = None) -> int:
        """
        Rule 1: When Indicator I --[INDICATES]--> Malware M and
        Indicator I --[HOSTED_ON]--> Infrastructure I_inf (and I is not warninglisted),
        establish Malware M --[COMMUNICATES_WITH (ASSESSED)]--> Infrastructure I_inf
        ONLY when I_inf represents adversary-controlled infrastructure rather than a
        shared cloud or commercial hosting provider ASN (AWS, DigitalOcean, Sakura, etc.).
        Hosting-provider context remains attached to the indicator via HOSTED_ON.
        Phase 4B.2.3: Enforces temporal eligibility. Disjoint or non-overlapping validity
        periods reject the link; unknown temporal validity is retained as an unresolved
        candidate for analyst review.
        """
        ref_time = reference_time or dt.datetime.now(dt.timezone.utc)
        rows = self.db.conn.execute(
            """
            SELECT
                r_ind_mw.id AS r_ind_mw_id,
                r_ind_mw.target_id AS malware_id,
                e_mw.canonical_name AS malware_name,
                r_ind_inf.id AS r_ind_inf_id,
                r_ind_inf.target_id AS infra_id,
                e_inf.canonical_name AS infra_name,
                e_inf.sub_type AS infra_sub_type,
                e_inf.attributes_json AS infra_attrs_json,
                e_ind.id AS ind_id,
                e_ind.canonical_name AS ind_name,
                e_ind.warninglist_match
            FROM relationships r_ind_mw
            JOIN relationships r_ind_inf
                ON r_ind_mw.source_id = r_ind_inf.source_id
            JOIN entities e_ind ON r_ind_mw.source_id = e_ind.id
            JOIN entities e_mw ON r_ind_mw.target_id = e_mw.id
            JOIN entities e_inf ON r_ind_inf.target_id = e_inf.id
            WHERE r_ind_mw.relationship_type = 'INDICATES'
              AND r_ind_mw.epistemic_status != 'UNVERIFIED'
              AND COALESCE(r_ind_mw.needs_review, 0) = 0
              AND r_ind_inf.relationship_type = 'HOSTED_ON'
              AND r_ind_inf.epistemic_status != 'UNVERIFIED'
              AND COALESCE(r_ind_inf.needs_review, 0) = 0
              AND e_ind.is_revoked = 0
              AND e_ind.warninglist_match IS NULL
            """
        ).fetchall()

        # Phase 4B.2.4: Batch prefetch validity intervals for participating relationships
        needed_rel_ids = set()
        for r in rows:
            needed_rel_ids.add(str(r["r_ind_mw_id"]))
            needed_rel_ids.add(str(r["r_ind_inf_id"]))
        batch_validity = (
            self.db.get_batch_relationship_validity_intervals(list(needed_rel_ids))
            if needed_rel_ids
            else {}
        )

        created = 0
        for r in rows:
            infra_name = str(r["infra_name"] or "")
            infra_sub_type = str(r["infra_sub_type"] or "")
            infra_attrs = json.loads(r["infra_attrs_json"] or "{}")

            # Phase 2B.1 Guardrail: Never auto-generate Malware -> COMMUNICATES_WITH -> Infrastructure
            # when the infrastructure entity is a shared cloud/hosting provider ASN.
            if is_shared_cloud_or_hosting_provider(
                canonical_name=infra_name,
                sub_type=infra_sub_type,
                attributes=infra_attrs,
            ):
                continue

            # Phase 4B.2.3: Evaluate temporal compatibility of the path:
            # Indicator -> Malware (r_ind_mw) AND Indicator -> Infrastructure (r_ind_inf)
            invs_mw = batch_validity.get(str(r["r_ind_mw_id"]), [])
            invs_inf = batch_validity.get(str(r["r_ind_inf_id"]), [])

            rel_mw = {
                "id": str(r["r_ind_mw_id"]),
                "relationship_type": "INDICATES",
                "source_id": str(r["ind_id"]),
                "target_id": str(r["malware_id"]),
                "validity_intervals": invs_mw,
            }
            rel_inf = {
                "id": str(r["r_ind_inf_id"]),
                "relationship_type": "HOSTED_ON",
                "source_id": str(r["ind_id"]),
                "target_id": str(r["infra_id"]),
                "validity_intervals": invs_inf,
            }

            eval_res = evaluate_path_temporal_eligibility([rel_mw, rel_inf], as_of=ref_time)

            if eval_res.status == TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE:
                # Reject path: non-overlapping validity intervals
                self.unresolved_temporal_paths.append({
                    "rule": "malware_infrastructure_links",
                    "participating_entities": [
                        {"id": str(r["ind_id"]), "canonical_name": r["ind_name"], "entity_type": "indicator"},
                        {"id": str(r["malware_id"]), "canonical_name": r["malware_name"], "entity_type": "malware"},
                        {"id": str(r["infra_id"]), "canonical_name": infra_name, "entity_type": "infrastructure"},
                    ],
                    "participating_relationships": [
                        {"id": str(r["r_ind_mw_id"]), "relationship_type": "INDICATES"},
                        {"id": str(r["r_ind_inf_id"]), "relationship_type": "HOSTED_ON"},
                    ],
                    "validity_intervals": [invs_mw, invs_inf],
                    "temporal_statuses": [
                        [i.get("temporal_status") for i in invs_mw] if invs_mw else ["UNKNOWN"],
                        [i.get("temporal_status") for i in invs_inf] if invs_inf else ["UNKNOWN"],
                    ],
                    "eligibility_status": eval_res.status,
                    "reason": eval_res.rejection_reason,
                    "missing_evidence": eval_res.missing_evidence,
                })
                continue

            if eval_res.status == TemporalEligibilityStatus.TEMPORAL_STATUS_UNKNOWN:
                # Retain candidate as unresolved for analyst review (Phase 4B.2.3 Section 6)
                self.unresolved_temporal_paths.append({
                    "rule": "malware_infrastructure_links",
                    "participating_entities": [
                        {"id": str(r["ind_id"]), "canonical_name": r["ind_name"], "entity_type": "indicator"},
                        {"id": str(r["malware_id"]), "canonical_name": r["malware_name"], "entity_type": "malware"},
                        {"id": str(r["infra_id"]), "canonical_name": infra_name, "entity_type": "infrastructure"},
                    ],
                    "participating_relationships": [
                        {"id": str(r["r_ind_mw_id"]), "relationship_type": "INDICATES"},
                        {"id": str(r["r_ind_inf_id"]), "relationship_type": "HOSTED_ON"},
                    ],
                    "validity_intervals": [invs_mw, invs_inf],
                    "temporal_statuses": [
                        [i.get("temporal_status") for i in invs_mw] if invs_mw else ["UNKNOWN"],
                        [i.get("temporal_status") for i in invs_inf] if invs_inf else ["UNKNOWN"],
                    ],
                    "eligibility_status": eval_res.status,
                    "reason": eval_res.rejection_reason,
                    "missing_evidence": eval_res.missing_evidence,
                })
                _, is_new = self.db.upsert_relationship(
                    source_id=str(r["malware_id"]),
                    relationship_type="COMMUNICATES_WITH",
                    target_id=str(r["infra_id"]),
                    evidence_source_id="correlation-engine",
                    epistemic_claim="ASSESSED",
                    evidence_snippet=(
                        f"C2 indicator '{r['ind_name']}' for {r['malware_name']} "
                        f"communicates with dedicated adversary infrastructure '{infra_name}'."
                    ),
                    evidence_grade=4,
                    temporal_status="UNKNOWN",
                    analytical_notes=f"TEMPORAL_STATUS_UNKNOWN: {eval_res.missing_evidence}",
                )
                if is_new:
                    created += 1
                continue

            # TEMPORALLY_SUPPORTED: Overlapping validity confirmed
            primary_inv = eval_res.supported_intervals[0]
            val_from_str = primary_inv.raw_from
            val_until_str = primary_inv.raw_until
            t_stat = primary_inv.temporal_status

            created_rel_id, is_new = self.db.upsert_relationship(
                source_id=str(r["malware_id"]),
                relationship_type="COMMUNICATES_WITH",
                target_id=str(r["infra_id"]),
                evidence_source_id="correlation-engine",
                epistemic_claim="ASSESSED",
                evidence_snippet=(
                    f"Temporally supported correlation: C2 indicator '{r['ind_name']}' for {r['malware_name']} "
                    f"communicates with dedicated adversary infrastructure '{infra_name}' during verified overlapping period "
                    f"[{val_from_str or 'origin'} to {val_until_str or 'ongoing'}]."
                ),
                evidence_grade=4,
                valid_from=val_from_str,
                valid_until=val_until_str,
                temporal_status=t_stat,
            )
            if is_new:
                created += 1

            for add_inv in eval_res.supported_intervals[1:]:
                self.db.upsert_relationship_validity(
                    relationship_id=created_rel_id,
                    valid_from=add_inv.raw_from,
                    valid_until=add_inv.raw_until,
                    temporal_status=add_inv.temporal_status,
                    source_id="correlation-engine",
                    evidence_snippet="Disjoint verified temporal interval from multi-hop correlation.",
                )

        return created

    def _correlate_indicators_to_actors_via_malware(self, reference_time: Optional[dt.datetime] = None) -> int:
        """
        Rule 2: When Indicator I --[INDICATES (CONFIRMED/REPORTED)]--> Malware M
        and Threat Actor A --[USES (CONFIRMED/REPORTED)]--> Malware M:
          - If Malware M is EXCLUSIVE (non-commodity, used by 1 actor), create an
            ASSESSED `ATTRIBUTED_TO` link (`Indicator I -> ATTRIBUTED_TO -> Actor A`).
          - If Malware M is a COMMODITY / SHARED tool (e.g. Cobalt Strike, QakBot, Mimikatz),
            do NOT assert exclusive attribution; create at most an INFERRED link with
            `via_commodity_tool=True` so Attribution Confidence is capped (<=35%).
        Phase 4B.2.3: Enforces temporal eligibility between the Indicator observation
        and Threat Actor usage period. Incompatible periods reject attribution.
        """
        ref_time = reference_time or dt.datetime.now(dt.timezone.utc)
        rows = self.db.conn.execute(
            """
            SELECT
                r_ind.id AS rel_ind_id,
                r_ind.source_id AS indicator_id,
                e_ind.canonical_name AS indicator_name,
                e_ind.warninglist_match,
                e_mw.id AS malware_id,
                e_mw.canonical_name AS malware_name,
                e_mw.attributes_json AS mw_attrs,
                r_act.id AS rel_act_id,
                r_act.source_id AS actor_id,
                e_act.canonical_name AS actor_name
            FROM relationships r_ind
            JOIN entities e_ind ON r_ind.source_id = e_ind.id
            JOIN entities e_mw ON r_ind.target_id = e_mw.id
            JOIN relationships r_act ON r_act.target_id = e_mw.id
            JOIN entities e_act ON r_act.source_id = e_act.id
            WHERE r_ind.relationship_type = 'INDICATES'
              AND r_ind.epistemic_status IN ('CONFIRMED', 'REPORTED')
              AND r_act.relationship_type = 'USES'
              AND r_act.epistemic_status IN ('CONFIRMED', 'REPORTED')
              AND e_act.entity_type = 'threat-actor'
              AND e_ind.warninglist_match IS NULL
            """
        ).fetchall()

        # Phase 4B.2.4: Batch prefetch actor counts and validity intervals
        mw_ids = list({str(r["malware_id"]) for r in rows})
        actor_counts: Dict[str, int] = {}
        if mw_ids:
            chunk_size = 500
            for i in range(0, len(mw_ids), chunk_size):
                chunk = mw_ids[i : i + chunk_size]
                placeholders = ",".join("?" * len(chunk))
                count_rows = self.db.conn.execute(
                    f"""
                    SELECT target_id, COUNT(DISTINCT source_id) AS cnt
                    FROM relationships
                    WHERE target_id IN ({placeholders}) AND relationship_type = 'USES'
                    GROUP BY target_id
                    """,
                    chunk,
                ).fetchall()
                for crow in count_rows:
                    actor_counts[str(crow["target_id"])] = int(crow["cnt"])

        needed_rel_ids = set()
        for r in rows:
            needed_rel_ids.add(str(r["rel_ind_id"]))
            needed_rel_ids.add(str(r["rel_act_id"]))
        batch_validity = (
            self.db.get_batch_relationship_validity_intervals(list(needed_rel_ids))
            if needed_rel_ids
            else {}
        )

        created = 0
        for r in rows:
            mw_name = str(r["malware_name"])
            mw_attrs = json.loads(r["mw_attrs"] or "{}")
            is_commodity = bool(mw_attrs.get("is_commodity")) or is_commodity_malware_or_tool(mw_name)

            # Count how many distinct actors use this malware in our graph
            actor_count = actor_counts.get(str(r["malware_id"]), 1)

            # Phase 4B.2.3: Evaluate temporal eligibility of the Indicator -> Malware -> Actor path
            invs_ind = batch_validity.get(str(r["rel_ind_id"]), [])
            invs_act = batch_validity.get(str(r["rel_act_id"]), [])

            rel_ind = {
                "id": str(r["rel_ind_id"]),
                "relationship_type": "INDICATES",
                "source_id": str(r["indicator_id"]),
                "target_id": str(r["malware_id"]),
                "validity_intervals": invs_ind,
            }
            rel_act = {
                "id": str(r["rel_act_id"]),
                "relationship_type": "USES",
                "source_id": str(r["actor_id"]),
                "target_id": str(r["malware_id"]),
                "validity_intervals": invs_act,
            }

            eval_res = evaluate_path_temporal_eligibility([rel_ind, rel_act], as_of=ref_time)

            if eval_res.status == TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE:
                self.unresolved_temporal_paths.append({
                    "rule": "actor_indicator_pivots",
                    "participating_entities": [
                        {"id": str(r["indicator_id"]), "canonical_name": r["indicator_name"], "entity_type": "indicator"},
                        {"id": str(r["malware_id"]), "canonical_name": mw_name, "entity_type": "malware"},
                        {"id": str(r["actor_id"]), "canonical_name": r["actor_name"], "entity_type": "threat-actor"},
                    ],
                    "participating_relationships": [
                        {"id": str(r["rel_ind_id"]), "relationship_type": "INDICATES"},
                        {"id": str(r["rel_act_id"]), "relationship_type": "USES"},
                    ],
                    "validity_intervals": [invs_ind, invs_act],
                    "temporal_statuses": [
                        [i.get("temporal_status") for i in invs_ind] if invs_ind else ["UNKNOWN"],
                        [i.get("temporal_status") for i in invs_act] if invs_act else ["UNKNOWN"],
                    ],
                    "eligibility_status": eval_res.status,
                    "reason": eval_res.rejection_reason,
                    "missing_evidence": eval_res.missing_evidence,
                })
                continue

            if eval_res.status == TemporalEligibilityStatus.TEMPORAL_STATUS_UNKNOWN:
                self.unresolved_temporal_paths.append({
                    "rule": "actor_indicator_pivots",
                    "participating_entities": [
                        {"id": str(r["indicator_id"]), "canonical_name": r["indicator_name"], "entity_type": "indicator"},
                        {"id": str(r["malware_id"]), "canonical_name": mw_name, "entity_type": "malware"},
                        {"id": str(r["actor_id"]), "canonical_name": r["actor_name"], "entity_type": "threat-actor"},
                    ],
                    "participating_relationships": [
                        {"id": str(r["rel_ind_id"]), "relationship_type": "INDICATES"},
                        {"id": str(r["rel_act_id"]), "relationship_type": "USES"},
                    ],
                    "validity_intervals": [invs_ind, invs_act],
                    "temporal_statuses": [
                        [i.get("temporal_status") for i in invs_ind] if invs_ind else ["UNKNOWN"],
                        [i.get("temporal_status") for i in invs_act] if invs_act else ["UNKNOWN"],
                    ],
                    "eligibility_status": eval_res.status,
                    "reason": eval_res.rejection_reason,
                    "missing_evidence": eval_res.missing_evidence,
                })
                if is_commodity or actor_count > 1:
                    epistemic = "INFERRED"
                    grade = 2
                    snippet = (
                        f"Unresolved Hypothesis (Shared Tool Guardrail): Indicator '{r['indicator_name']}' "
                        f"indicates '{mw_name}', which is a shared commodity tool used by multiple threat actors ({actor_count} tracked in local KB). "
                        f"Automated actor attribution is suppressed from verified findings and retained as an unproven hypothesis requiring analyst review."
                    )
                    commodity_flag = True
                    review_flag = True
                else:
                    epistemic = "ASSESSED"
                    grade = 4
                    snippet = (
                        f"Indicator '{r['indicator_name']}' indicates non-commodity malware '{mw_name}', "
                        f"which is exclusively linked in local KB to {r['actor_name']}."
                    )
                    commodity_flag = False
                    review_flag = False

                _, is_new = self.db.upsert_relationship(
                    source_id=str(r["indicator_id"]),
                    relationship_type="ATTRIBUTED_TO",
                    target_id=str(r["actor_id"]),
                    evidence_source_id="correlation-engine",
                    epistemic_claim=epistemic,
                    evidence_snippet=snippet,
                    evidence_grade=grade,
                    via_commodity_tool=commodity_flag,
                    needs_review=review_flag,
                    temporal_status="UNKNOWN",
                    analytical_notes=f"TEMPORAL_STATUS_UNKNOWN: {eval_res.missing_evidence}",
                )
                if is_new:
                    created += 1
                continue

            # TEMPORALLY_SUPPORTED: Overlapping validity confirmed
            primary_inv = eval_res.supported_intervals[0]
            if is_commodity or actor_count > 1:
                epistemic = "INFERRED"
                grade = 2
                snippet = (
                    f"Unresolved Hypothesis (Shared Tool Guardrail): Indicator '{r['indicator_name']}' "
                    f"indicates '{mw_name}', which is a shared commodity tool used by multiple threat actors ({actor_count} tracked in local KB). "
                    f"Automated actor attribution is suppressed from verified findings and retained as an unproven hypothesis requiring analyst review."
                )
                commodity_flag = True
                review_flag = True
            else:
                epistemic = "ASSESSED"
                grade = 4
                snippet = (
                    f"Temporally supported attribution: Indicator '{r['indicator_name']}' indicates non-commodity malware '{mw_name}', "
                    f"which is exclusively linked in local KB to {r['actor_name']} during verified overlapping period "
                    f"[{primary_inv.raw_from or 'origin'} to {primary_inv.raw_until or 'ongoing'}]."
                )
                commodity_flag = False
                review_flag = False

            created_rel_id, is_new = self.db.upsert_relationship(
                source_id=str(r["indicator_id"]),
                relationship_type="ATTRIBUTED_TO",
                target_id=str(r["actor_id"]),
                evidence_source_id="correlation-engine",
                epistemic_claim=epistemic,
                evidence_snippet=snippet,
                evidence_grade=grade,
                via_commodity_tool=commodity_flag,
                needs_review=review_flag,
                valid_from=primary_inv.raw_from,
                valid_until=primary_inv.raw_until,
                temporal_status=primary_inv.temporal_status,
            )
            if is_new:
                created += 1

            for add_inv in eval_res.supported_intervals[1:]:
                self.db.upsert_relationship_validity(
                    relationship_id=created_rel_id,
                    valid_from=add_inv.raw_from,
                    valid_until=add_inv.raw_until,
                    temporal_status=add_inv.temporal_status,
                    source_id="correlation-engine",
                    evidence_snippet="Disjoint verified temporal interval from multi-hop correlation.",
                )

        return created

    def _correlate_campaigns_and_vulnerabilities(self, reference_time: Optional[dt.datetime] = None) -> int:
        """
        Rule 3: Link Campaigns, Exploited CVEs, and Threat Actors when a Campaign's
        description or associated reports contain explicit, context-verified exploitation claims.
        Phase 4B.1 Guardrails:
          - A CVE mention alone must NEVER create a CONFIRMED exploitation relationship.
          - Casual references, background descriptions, patch announcements, mitigations,
            remediations, and statements of unaffected systems must NOT create EXPLOITS edges.
          - Only explicit active exploitation claims establish EXPLOITS edges (epistemic_claim: ASSESSED).
          - Actor propagation requires analyst review (needs_review = True).
        Phase 4B.2.3: Enforces temporal eligibility between Campaign exploitation and Actor attribution.
        """
        ref_time = reference_time or dt.datetime.now(dt.timezone.utc)
        campaigns = self.db.conn.execute(
            "SELECT id, canonical_name, description FROM entities WHERE entity_type = 'campaign'"
        ).fetchall()
        cves = self.db.conn.execute(
            "SELECT id, canonical_name, attributes_json FROM entities WHERE entity_type = 'vulnerability'"
        ).fetchall()

        created = 0
        for camp in campaigns:
            c_text = f"{camp['canonical_name']} {camp['description']}"
            for cve in cves:
                cve_name = str(cve["canonical_name"]).upper()
                cve_check = validate_cve_id(cve_name)
                if not cve_check["is_valid_format"]:
                    continue
                cattrs = json.loads(cve["attributes_json"] or "{}")
                if cattrs.get("needs_review") or cattrs.get("cve_syntax_status") == "INVALID_FORMAT":
                    continue

                eval_res = evaluate_cve_exploitation_context(c_text, cve_name)
                if not eval_res["is_exploited"]:
                    continue

                camp_exp_id, is_new = self.db.upsert_relationship(
                    source_id=str(camp["id"]),
                    relationship_type="EXPLOITS",
                    target_id=str(cve["id"]),
                    evidence_source_id="correlation-engine",
                    epistemic_claim="ASSESSED",
                    evidence_snippet=(
                        f"Contextual analysis confirms explicit active exploitation claims linking "
                        f"campaign '{camp['canonical_name']}' to {cve_name}."
                    ),
                    evidence_grade=4,
                    source_reference=eval_res.get("snippet", ""),
                )
                if is_new:
                    created += 1

                # Propagate Campaign -> ATTRIBUTED_TO -> Actor => Actor -> EXPLOITS -> CVE
                actor_rels = self.db.conn.execute(
                    """
                    SELECT id, target_id FROM relationships
                    WHERE source_id = ? AND relationship_type = 'ATTRIBUTED_TO'
                      AND epistemic_status IN ('CONFIRMED', 'REPORTED')
                    """,
                    (camp["id"],),
                ).fetchall()

                camp_exp_invs = self.db.get_relationship_validity_intervals(camp_exp_id)
                rel_camp_exp = {
                    "id": camp_exp_id,
                    "relationship_type": "EXPLOITS",
                    "source_id": str(camp["id"]),
                    "target_id": str(cve["id"]),
                    "validity_intervals": camp_exp_invs,
                }

                # Phase 4B.2.4: Batch prefetch validity intervals for candidate actor relationships
                ar_ids = [str(ar["id"]) for ar in actor_rels]
                ar_validity_map = (
                    self.db.get_batch_relationship_validity_intervals(ar_ids)
                    if ar_ids
                    else {}
                )

                for ar in actor_rels:
                    ar_id = str(ar["id"])
                    ar_invs = ar_validity_map.get(ar_id, [])
                    rel_att = {
                        "id": ar_id,
                        "relationship_type": "ATTRIBUTED_TO",
                        "source_id": str(camp["id"]),
                        "target_id": str(ar["target_id"]),
                        "validity_intervals": ar_invs,
                    }

                    t_eval = evaluate_path_temporal_eligibility([rel_att, rel_camp_exp], as_of=ref_time)

                    if t_eval.status == TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE:
                        self.unresolved_temporal_paths.append({
                            "rule": "campaign_vulnerability_links",
                            "participating_entities": [
                                {"id": str(camp["id"]), "canonical_name": camp["canonical_name"], "entity_type": "campaign"},
                                {"id": str(ar["target_id"]), "canonical_name": str(ar["target_id"]), "entity_type": "threat-actor"},
                                {"id": str(cve["id"]), "canonical_name": cve_name, "entity_type": "vulnerability"},
                            ],
                            "participating_relationships": [
                                {"id": ar_id, "relationship_type": "ATTRIBUTED_TO"},
                                {"id": camp_exp_id, "relationship_type": "EXPLOITS"},
                            ],
                            "validity_intervals": [ar_invs, camp_exp_invs],
                            "temporal_statuses": [
                                [i.get("temporal_status") for i in ar_invs] if ar_invs else ["UNKNOWN"],
                                [i.get("temporal_status") for i in camp_exp_invs] if camp_exp_invs else ["UNKNOWN"],
                            ],
                            "eligibility_status": t_eval.status,
                            "reason": t_eval.rejection_reason,
                            "missing_evidence": t_eval.missing_evidence,
                        })
                        continue

                    if t_eval.status == TemporalEligibilityStatus.TEMPORAL_STATUS_UNKNOWN:
                        self.unresolved_temporal_paths.append({
                            "rule": "campaign_vulnerability_links",
                            "participating_entities": [
                                {"id": str(camp["id"]), "canonical_name": camp["canonical_name"], "entity_type": "campaign"},
                                {"id": str(ar["target_id"]), "canonical_name": str(ar["target_id"]), "entity_type": "threat-actor"},
                                {"id": str(cve["id"]), "canonical_name": cve_name, "entity_type": "vulnerability"},
                            ],
                            "participating_relationships": [
                                {"id": ar_id, "relationship_type": "ATTRIBUTED_TO"},
                                {"id": camp_exp_id, "relationship_type": "EXPLOITS"},
                            ],
                            "validity_intervals": [ar_invs, camp_exp_invs],
                            "temporal_statuses": [
                                [i.get("temporal_status") for i in ar_invs] if ar_invs else ["UNKNOWN"],
                                [i.get("temporal_status") for i in camp_exp_invs] if camp_exp_invs else ["UNKNOWN"],
                            ],
                            "eligibility_status": t_eval.status,
                            "reason": t_eval.rejection_reason,
                            "missing_evidence": t_eval.missing_evidence,
                        })
                        _, a_new = self.db.upsert_relationship(
                            source_id=str(ar["target_id"]),
                            relationship_type="EXPLOITS",
                            target_id=str(cve["id"]),
                            evidence_source_id="correlation-engine",
                            epistemic_claim="ASSESSED",
                            evidence_snippet=(
                                f"Assessed via attributed campaign '{camp['canonical_name']}' exploiting {cve_name} (indirect attribution)."
                            ),
                            evidence_grade=3,
                            needs_review=True,
                            temporal_status="UNKNOWN",
                            analytical_notes=f"TEMPORAL_STATUS_UNKNOWN: {t_eval.missing_evidence}",
                        )
                        if a_new:
                            created += 1
                        continue

                    # TEMPORALLY_SUPPORTED: Overlapping validity confirmed
                    primary_inv = t_eval.supported_intervals[0]
                    act_exp_id, a_new = self.db.upsert_relationship(
                        source_id=str(ar["target_id"]),
                        relationship_type="EXPLOITS",
                        target_id=str(cve["id"]),
                        evidence_source_id="correlation-engine",
                        epistemic_claim="ASSESSED",
                        evidence_snippet=(
                            f"Temporally supported: Assessed via attributed campaign '{camp['canonical_name']}' exploiting {cve_name} "
                            f"during verified overlapping period [{primary_inv.raw_from or 'origin'} to {primary_inv.raw_until or 'ongoing'}]."
                        ),
                        evidence_grade=3,
                        needs_review=True,
                        valid_from=primary_inv.raw_from,
                        valid_until=primary_inv.raw_until,
                        temporal_status=primary_inv.temporal_status,
                    )
                    if a_new:
                        created += 1

                    for add_inv in t_eval.supported_intervals[1:]:
                        self.db.upsert_relationship_validity(
                            relationship_id=act_exp_id,
                            valid_from=add_inv.raw_from,
                            valid_until=add_inv.raw_until,
                            temporal_status=add_inv.temporal_status,
                            source_id="correlation-engine",
                            evidence_snippet="Disjoint verified temporal interval from multi-hop correlation.",
                        )

        return created

    def _promote_multi_source_corroborations(self, reference_time: Optional[dt.datetime] = None) -> int:
        """
        Rule 4: When an UNVERIFIED relationship that is NOT flagged for analyst review
        (`needs_review = 0`) is independently corroborated by >= 2 distinct non-contradictory
        sources with non-UNVERIFIED epistemic claims, promote its epistemic status from
        UNVERIFIED to REPORTED and recompute its confidence score.
        Guardrail: Never promote unsupported relationship types, self-loops, or relationships
        involving invalid entity types or malformed CVE identifiers.
        Phase 4B.2.3: Enforces temporal compatibility across corroborating sources.
        Distinct sources with strictly disjoint observation epochs cannot corroborate.
        """
        ref_time = reference_time or dt.datetime.now(dt.timezone.utc)
        unverified_rels = self.db.conn.execute(
            """
            SELECT r.id, r.relationship_type, r.source_id, r.target_id,
                   es.entity_type AS src_type, es.canonical_name AS src_name, es.attributes_json AS src_attrs,
                   et.entity_type AS tgt_type, et.canonical_name AS tgt_name, et.attributes_json AS tgt_attrs
            FROM relationships r
            LEFT JOIN entities es ON r.source_id = es.id
            LEFT JOIN entities et ON r.target_id = et.id
            WHERE r.epistemic_status = 'UNVERIFIED'
              AND r.has_conflict = 0
              AND COALESCE(r.needs_review, 0) = 0
            """
        ).fetchall()

        # Phase 4B.2.4: Batch prefetch evidence for all unverified candidate relationships
        unv_rel_ids = [str(row["id"]) for row in unverified_rels]
        batch_evidence: Dict[str, List[sqlite3.Row]] = {rid: [] for rid in unv_rel_ids}
        if unv_rel_ids:
            chunk_size = 500
            for i in range(0, len(unv_rel_ids), chunk_size):
                chunk = unv_rel_ids[i : i + chunk_size]
                placeholders = ",".join("?" * len(chunk))
                ev_rows = self.db.conn.execute(
                    f"""
                    SELECT id, relationship_id, source_id, observed_at, first_observed_at, last_observed_at, published_at, collected_at
                    FROM relationship_evidence
                    WHERE relationship_id IN ({placeholders})
                      AND is_contradiction = 0
                      AND epistemic_claim != 'UNVERIFIED'
                    ORDER BY relationship_id ASC, id ASC
                    """,
                    chunk,
                ).fetchall()
                for ev in ev_rows:
                    batch_evidence[str(ev["relationship_id"])].append(dict(ev))

        promoted = 0
        for row in unverified_rels:
            rel_id = str(row["id"])
            rtype = str(row["relationship_type"])
            src_type = str(row["src_type"] or "")
            tgt_type = str(row["tgt_type"] or "")

            r_keys = row.keys()
            src_raw_attrs = row["src_attrs"] if "src_attrs" in r_keys else None
            tgt_raw_attrs = row["tgt_attrs"] if "tgt_attrs" in r_keys else None
            src_attrs_dict = (
                json.loads(src_raw_attrs)
                if isinstance(src_raw_attrs, str)
                else (src_raw_attrs or {})
            )
            tgt_attrs_dict = (
                json.loads(tgt_raw_attrs)
                if isinstance(tgt_raw_attrs, str)
                else (tgt_raw_attrs or {})
            )
            src_sub = src_attrs_dict.get("entity_subtype") or src_attrs_dict.get("sub_type")
            tgt_sub = tgt_attrs_dict.get("entity_subtype") or tgt_attrs_dict.get("sub_type")

            # Guardrail: validate relationship vocabulary and endpoints
            rel_check = validate_relationship_record(
                relationship_type=rtype,
                source_entity_type=src_type,
                target_entity_type=tgt_type,
                source_id=str(row["source_id"]),
                target_id=str(row["target_id"]),
                source_entity_subtype=src_sub,
                target_entity_subtype=tgt_sub,
            )
            if not rel_check["is_valid"]:
                continue

            # Guardrail: check if either endpoint entity is invalid
            src_v = validate_entity_record(src_type, str(row["src_name"] or ""))
            tgt_v = validate_entity_record(tgt_type, str(row["tgt_name"] or ""))
            if not src_v["is_valid"] or not tgt_v["is_valid"]:
                continue

            ev_rows = batch_evidence.get(rel_id, [])

            # Group evidence by source_id
            sources_map: Dict[str, List[Any]] = {}
            for ev in ev_rows:
                # Phase 4B.2.5: In historical as_of mode, evidence published or collected after reference_time is excluded
                if reference_time is not None:
                    ref_utc = reference_time if reference_time.tzinfo else reference_time.replace(tzinfo=dt.timezone.utc)
                    raw_pub = ev.get("published_at")
                    raw_col = ev.get("collected_at")
                    if raw_pub and str(raw_pub).strip():
                        p_res = parse_and_validate_timestamp(str(raw_pub).strip(), reference_time=ref_utc)
                        if p_res["is_valid"] and p_res["datetime_utc"] and p_res["datetime_utc"] > ref_utc:
                            continue
                    if raw_col and str(raw_col).strip():
                        c_res = parse_and_validate_timestamp(str(raw_col).strip(), reference_time=ref_utc)
                        if c_res["is_valid"] and c_res["datetime_utc"] and c_res["datetime_utc"] > ref_utc:
                            continue
                s_id = str(ev["source_id"])
                sources_map.setdefault(s_id, []).append(ev)

            if len(sources_map) < 2:
                continue

            # Phase 4B.2.3: Verify temporal compatibility between corroborating sources
            source_intervals: List[TemporalInterval] = []
            for s_id, s_evs in sources_map.items():
                s_obs_first = None
                s_obs_last = None
                for ev in s_evs:
                    obs = ev["observed_at"] or ev["first_observed_at"] or ev["last_observed_at"]
                    if obs:
                        if s_obs_first is None or obs < s_obs_first:
                            s_obs_first = obs
                        if s_obs_last is None or obs > s_obs_last:
                            s_obs_last = obs
                source_intervals.append(
                    parse_interval_from_record(
                        {
                            "valid_from": s_obs_first,
                            "valid_until": s_obs_last,
                            "temporal_status": "HISTORICAL" if s_obs_last else "UNKNOWN",
                            "source_id": s_id,
                        },
                        reference_time=ref_time,
                    )
                )

            # Check if there is at least one compatible pair of distinct sources
            has_compatible_corroboration = False
            for i in range(len(source_intervals)):
                for j in range(i + 1, len(source_intervals)):
                    _, st, _ = intersect_two_intervals(source_intervals[i], source_intervals[j], as_of=ref_time)
                    if st != TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE:
                        has_compatible_corroboration = True
                        break
                if has_compatible_corroboration:
                    break

            if not has_compatible_corroboration:
                # Sources assert strictly disjoint time periods; cannot corroborate
                continue

            with self.db.conn:
                self.db.conn.execute(
                    "UPDATE relationships SET epistemic_status = 'REPORTED' WHERE id = ?",
                    (rel_id,),
                )
            self.db._recompute_relationship_score(rel_id)
            promoted += 1

        return promoted

    def _reconcile_warninglist_and_cloud_cidrs(self) -> int:
        """
        Reconcile active indicator entities against built-in MISP Warninglists and
        synced DB benign-provider / warninglist CIDRs (AWS, GCP, Cloudflare, etc.).
        """
        cidr_idx = build_benign_cidr_index_from_db(self.db)
        rows = self.db.conn.execute(
            """
            SELECT id, canonical_name, sub_type, attributes_json
            FROM entities
            WHERE entity_type = 'indicator'
              AND COALESCE(is_revoked, 0) = 0
              AND COALESCE(warninglist_match, '') = ''
              AND COALESCE(json_extract(attributes_json, '$.lifecycle_state'), 'active') != 'expired'
            """
        ).fetchall()

        updates: List[Tuple[str, str, str]] = []
        for row in rows:
            eid = str(row["id"])
            cname = str(row["canonical_name"] or "").strip()
            sub_type = str(row["sub_type"] or "").strip().lower()
            wl_label = check_warninglist(cname, sub_type) or ""
            hit: Optional[Dict[str, Any]] = None

            if (
                not wl_label
                and cidr_idx.total_networks > 0
                and sub_type in ("ipv4-addr", "ipv4-scanner", "ip:port", "c2-endpoint", "network-endpoint")
            ):
                ip_cand = cname.split(":", 1)[0].strip() if (":" in cname and "://" not in cname) else cname
                if IPV4_RE.fullmatch(ip_cand):
                    hit = cidr_idx.lookup_best(ip_cand)
                    if hit:
                        bent = hit.get("entity") or {}
                        b_attrs: Dict[str, Any] = {}
                        try:
                            parsed = json.loads(bent.get("attributes_json") or "{}")
                            if isinstance(parsed, dict):
                                b_attrs = parsed
                        except (json.JSONDecodeError, TypeError, ValueError):
                            b_attrs = {}
                        wl_name = str(b_attrs.get("warninglist") or "").strip()
                        provider = str(b_attrs.get("provider") or "").strip()
                        if wl_name:
                            wl_label = f"MISP Warninglist: {wl_name} ({hit['cidr']})"
                        else:
                            wl_label = f"Cloud Provider CIDR: {provider or 'Benign Provider'} ({hit['cidr']})"

            if not wl_label:
                continue

            attrs: Dict[str, Any] = {}
            try:
                parsed_attrs = json.loads(row["attributes_json"] or "{}")
                if isinstance(parsed_attrs, dict):
                    attrs = parsed_attrs
            except (json.JSONDecodeError, TypeError, ValueError):
                attrs = {}
            if hit:
                attrs["warninglist_cidr"] = hit["cidr"]
            updates.append((wl_label, json.dumps(attrs, sort_keys=True), eid))

        if updates:
            with self.db.conn:
                self.db.conn.executemany(
                    "UPDATE entities SET warninglist_match = ?, attributes_json = ? WHERE id = ?",
                    updates,
                )
        return len(updates)

    def _detect_and_flag_conflicts(self) -> int:
        """
        Rule 5: Flag relationships as conflicted (`has_conflict = 1`) when the source
        or target indicator has a MISP Warninglist match or a benign source observation
        (e.g., GreyNoise RIOT / benign scanner).
        """
        flagged = 0
        conflicted_entities = self.db.conn.execute(
            """
            SELECT DISTINCT e.id, e.canonical_name, e.warninglist_match
            FROM entities e
            LEFT JOIN entity_observations eo ON e.id = eo.entity_id
            WHERE e.warninglist_match IS NOT NULL OR eo.is_benign_claim = 1
            """
        ).fetchall()

        for ent in conflicted_entities:
            eid = str(ent["id"])
            reason = (
                f"MISP Warninglist match ({ent['warninglist_match']})"
                if ent["warninglist_match"]
                else "Benign/RIOT classification reported by enrichment source"
            )
            rels = self.db.conn.execute(
                """
                SELECT id, source_id, relationship_type, target_id, has_conflict
                FROM relationships
                WHERE (source_id = ? OR target_id = ?)
                  AND relationship_type IN ('ATTRIBUTED_TO', 'INDICATES', 'COMMUNICATES_WITH')
                """,
                (eid, eid),
            ).fetchall()

            for rel in rels:
                if not rel["has_conflict"]:
                    self.db.upsert_relationship(
                        source_id=str(rel["source_id"]),
                        relationship_type=str(rel["relationship_type"]),
                        target_id=str(rel["target_id"]),
                        evidence_source_id="misp-warninglists",
                        epistemic_claim="UNVERIFIED",
                        evidence_snippet=f"CONFLICT ALERT: Entity '{ent['canonical_name']}' triggered {reason}.",
                        evidence_grade=4,
                        is_contradiction=True,
                    )
                    flagged += 1
        return flagged
