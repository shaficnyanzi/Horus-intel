#!/usr/bin/env python3
"""
CloudSentinel — Temporal Correlation Engine
============================================
Deterministic temporal eligibility evaluator and interval intersection engine
for multi-hop CTI graph correlation.

Core principle:
  A graph path is not automatically a temporally valid intelligence relationship.
  Correlation requires temporally compatible evidence before promoting a multi-hop
  relationship into a supported intelligence finding.

Outcomes:
  - TEMPORALLY_SUPPORTED: The participating relationships have explicit, defensible
    temporal validity evidence with a non-empty common overlap.
  - TEMPORALLY_INCOMPATIBLE: The explicit validity periods are strictly disjoint or
    non-overlapping.
  - TEMPORAL_STATUS_UNKNOWN: The available evidence does not establish defensible
    validity boundaries to confirm compatibility.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from cti.scoring import parse_and_validate_timestamp


# --- Temporal Eligibility Constants ---
class TemporalEligibilityStatus:
    TEMPORALLY_SUPPORTED = "TEMPORALLY_SUPPORTED"
    TEMPORALLY_INCOMPATIBLE = "TEMPORALLY_INCOMPATIBLE"
    TEMPORAL_STATUS_UNKNOWN = "TEMPORAL_STATUS_UNKNOWN"


@dataclass(frozen=True)
class TemporalInterval:
    """
    Immutable representation of a normalized UTC temporal validity interval.
    Boundary convention: Inclusive [valid_from, valid_until].
    """
    valid_from: Optional[dt.datetime] = None
    valid_until: Optional[dt.datetime] = None
    temporal_status: str = "UNKNOWN"  # CURRENT, HISTORICAL, UNKNOWN
    interval_id: Optional[str] = None
    source_id: Optional[str] = None
    evidence_id: Optional[int] = None
    raw_from: Optional[str] = None
    raw_until: Optional[str] = None

    def is_bounded(self) -> bool:
        """Return True if both start and end boundaries are known."""
        return self.valid_from is not None and self.valid_until is not None

    def is_indeterminate(self) -> bool:
        """
        Return True if interval cannot establish defensible bounds (status UNKNOWN or no boundaries).
        """
        if self.temporal_status == "UNKNOWN":
            return True
        return self.valid_from is None and self.valid_until is None

    def effective_end(self, as_of: Optional[dt.datetime] = None) -> Optional[dt.datetime]:
        """
        Determine the effective end time of the interval:
          - If valid_until is present -> valid_until
          - If valid_until is None and temporal_status == 'CURRENT' -> as_of (active at reference time)
          - Otherwise -> None (indeterminate end)
        """
        if self.valid_until is not None:
            return self.valid_until
        if self.temporal_status == "CURRENT":
            return as_of or dt.datetime.now(dt.timezone.utc)
        return None

    def to_dict(self) -> Dict[str, Any]:
        """Serialize interval to dictionary."""
        return {
            "id": self.interval_id,
            "valid_from": self.valid_from.strftime("%Y-%m-%dT%H:%M:%SZ") if self.valid_from else self.raw_from,
            "valid_until": self.valid_until.strftime("%Y-%m-%dT%H:%M:%SZ") if self.valid_until else self.raw_until,
            "temporal_status": self.temporal_status,
            "source_id": self.source_id,
            "evidence_id": self.evidence_id,
        }


@dataclass
class TemporalPathEvaluation:
    """Comprehensive evaluation record for a candidate multi-hop correlation path."""
    status: str  # TEMPORALLY_SUPPORTED, TEMPORALLY_INCOMPATIBLE, TEMPORAL_STATUS_UNKNOWN
    is_eligible: bool
    supported_intervals: List[TemporalInterval] = field(default_factory=list)
    rejection_reason: Optional[str] = None
    missing_evidence: Optional[str] = None
    participating_relationship_ids: List[str] = field(default_factory=list)
    participating_entity_ids: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "is_eligible": self.is_eligible,
            "supported_intervals": [i.to_dict() for i in self.supported_intervals],
            "rejection_reason": self.rejection_reason,
            "missing_evidence": self.missing_evidence,
            "participating_relationship_ids": self.participating_relationship_ids,
            "participating_entity_ids": self.participating_entity_ids,
            "details": self.details,
        }


def parse_interval_from_record(
    rec: Dict[str, Any],
    reference_time: Optional[dt.datetime] = None,
) -> TemporalInterval:
    """
    Parse a dictionary record (from relationship_validity or in-memory dict)
    into a TemporalInterval with normalized UTC datetimes.
    Never invents missing boundaries or defaults.
    """
    raw_from = rec.get("valid_from")
    raw_until = rec.get("valid_until")
    raw_status = str(rec.get("temporal_status") or "").strip().upper() or "UNKNOWN"
    if raw_status not in ("CURRENT", "HISTORICAL", "UNKNOWN"):
        raw_status = "UNKNOWN"

    dt_from: Optional[dt.datetime] = None
    if raw_from and str(raw_from).strip():
        res_f = parse_and_validate_timestamp(str(raw_from).strip(), reference_time=reference_time)
        if res_f["is_valid"]:
            dt_from = res_f["datetime_utc"]

    dt_until: Optional[dt.datetime] = None
    if raw_until and str(raw_until).strip():
        res_u = parse_and_validate_timestamp(str(raw_until).strip(), reference_time=reference_time)
        if res_u["is_valid"]:
            dt_until = res_u["datetime_utc"]

    # Conservative Temporal Status:
    # If valid_until is present and expired relative to reference_time, status cannot be CURRENT.
    if raw_status == "CURRENT" and dt_until is not None and reference_time is not None:
        ref_utc = reference_time if reference_time.tzinfo else reference_time.replace(tzinfo=dt.timezone.utc)
        if dt_until < ref_utc:
            raw_status = "HISTORICAL"

    # Missing valid_until must never automatically produce CURRENT
    if raw_status == "UNKNOWN" and dt_until is not None:
        raw_status = "HISTORICAL"

    return TemporalInterval(
        valid_from=dt_from,
        valid_until=dt_until,
        temporal_status=raw_status,
        interval_id=rec.get("id"),
        source_id=rec.get("source_id"),
        evidence_id=rec.get("evidence_id"),
        raw_from=raw_from,
        raw_until=raw_until,
    )


def intersect_two_intervals(
    i1: TemporalInterval,
    i2: TemporalInterval,
    as_of: Optional[dt.datetime] = None,
) -> Tuple[Optional[TemporalInterval], str, Optional[str]]:
    """
    Mathematically compute the intersection between two temporal validity intervals.
    Convention: Inclusive interval boundaries [valid_from, valid_until].
    Touching boundaries (e.g. [2021, 2022] and [2022, 2023]) are considered overlapping.

    Returns:
      (intersection_interval, status, explanation)
      status is one of TEMPORALLY_SUPPORTED, TEMPORALLY_INCOMPATIBLE, TEMPORAL_STATUS_UNKNOWN.
    """
    ref_dt = as_of or dt.datetime.now(dt.timezone.utc)
    if ref_dt.tzinfo is None:
        ref_dt = ref_dt.replace(tzinfo=dt.timezone.utc)

    # 1. Check for definitive incompatibility first, even if one interval is partially indeterminate:
    # If i1 has a bounded end e1 and i2 has a start s2 where s2 > e1, no overlap is possible.
    e1_eff = i1.effective_end(ref_dt)
    e2_eff = i2.effective_end(ref_dt)

    if i1.valid_from is not None and e2_eff is not None and i1.valid_from > e2_eff:
        return (
            None,
            TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE,
            f"Non-overlapping intervals: start ({i1.valid_from.isoformat()}) is strictly after counterpart end ({e2_eff.isoformat()}).",
        )

    if i2.valid_from is not None and e1_eff is not None and i2.valid_from > e1_eff:
        return (
            None,
            TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE,
            f"Non-overlapping intervals: start ({i2.valid_from.isoformat()}) is strictly after counterpart end ({e1_eff.isoformat()}).",
        )

    # 2. Check for indeterminate status (unknown boundaries)
    if i1.is_indeterminate() or i2.is_indeterminate():
        missing_parts = []
        if i1.is_indeterminate():
            missing_parts.append(f"hop 1 (status={i1.temporal_status}, bounds={i1.raw_from}..{i1.raw_until})")
        if i2.is_indeterminate():
            missing_parts.append(f"hop 2 (status={i2.temporal_status}, bounds={i2.raw_from}..{i2.raw_until})")
        return (
            None,
            TemporalEligibilityStatus.TEMPORAL_STATUS_UNKNOWN,
            f"Indeterminate temporal validity: {' and '.join(missing_parts)} lacks defensible temporal bounds.",
        )

    # 3. Both have defensible bounds; calculate intersection
    # Start of intersection: max of starts
    if i1.valid_from is not None and i2.valid_from is not None:
        s_inter = max(i1.valid_from, i2.valid_from)
    else:
        s_inter = i1.valid_from or i2.valid_from

    # End of intersection: min of effective ends
    if e1_eff is not None and e2_eff is not None:
        e_inter = min(e1_eff, e2_eff)
    else:
        e_inter = e1_eff or e2_eff

    # Boundary check (inclusive convention): s_inter <= e_inter
    if s_inter is not None and e_inter is not None and s_inter > e_inter:
        return (
            None,
            TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE,
            f"Strictly disjoint validity ranges: max start ({s_inter.isoformat()}) exceeds min end ({e_inter.isoformat()}).",
        )

    # Determine status of the intersection:
    # If both are CURRENT and intersection end is ongoing (>= ref_dt or unbounded), status is CURRENT.
    # If either was HISTORICAL or the intersection end is in the past, status is HISTORICAL.
    if i1.temporal_status == "CURRENT" and i2.temporal_status == "CURRENT":
        if e_inter is None or e_inter >= ref_dt:
            inter_status = "CURRENT"
        else:
            inter_status = "HISTORICAL"
    else:
        inter_status = "HISTORICAL"

    raw_from_str = s_inter.strftime("%Y-%m-%dT%H:%M:%SZ") if s_inter else None
    raw_until_str = e_inter.strftime("%Y-%m-%dT%H:%M:%SZ") if e_inter else None

    # Preserve provenance pointers from participating intervals
    combined_source = f"{i1.source_id}+{i2.source_id}" if i1.source_id != i2.source_id else (i1.source_id or "temporal-correlator")
    combined_ev = i1.evidence_id if i1.evidence_id == i2.evidence_id else None

    inter_interval = TemporalInterval(
        valid_from=s_inter,
        valid_until=e_inter,
        temporal_status=inter_status,
        interval_id=None,
        source_id=combined_source,
        evidence_id=combined_ev,
        raw_from=raw_from_str,
        raw_until=raw_until_str,
    )

    return (inter_interval, TemporalEligibilityStatus.TEMPORALLY_SUPPORTED, None)


def evaluate_path_temporal_eligibility(
    participating_relationships: Sequence[Dict[str, Any]],
    as_of: Optional[dt.datetime] = None,
) -> TemporalPathEvaluation:
    """
    Evaluate the temporal eligibility of a candidate multi-hop correlation path.
    A path consists of an ordered sequence of relationships [R_1, R_2, ..., R_k].

    Rules:
      1. Retrieve validity intervals for every participating relationship.
      2. If a relationship has multiple disjoint intervals, evaluate each interval combination.
         Do NOT merge disjoint intervals into a continuous span.
      3. Evaluate whether intervals across all participating hops have a non-empty common overlap.
      4. Reject incompatible paths as TEMPORALLY_INCOMPATIBLE.
      5. Mark paths with missing or unknown validity as TEMPORAL_STATUS_UNKNOWN.
      6. Return TEMPORALLY_SUPPORTED with the derived intersected interval(s) only when
         a defensible common overlap exists.
    """
    ref_dt = as_of or dt.datetime.now(dt.timezone.utc)
    if ref_dt.tzinfo is None:
        ref_dt = ref_dt.replace(tzinfo=dt.timezone.utc)

    rel_ids = [str(r.get("id")) for r in participating_relationships if r.get("id")]
    ent_ids: List[str] = []
    for r in participating_relationships:
        if r.get("source_id") and str(r["source_id"]) not in ent_ids:
            ent_ids.append(str(r["source_id"]))
        if r.get("target_id") and str(r["target_id"]) not in ent_ids:
            ent_ids.append(str(r["target_id"]))

    if not participating_relationships:
        return TemporalPathEvaluation(
            status=TemporalEligibilityStatus.TEMPORAL_STATUS_UNKNOWN,
            is_eligible=False,
            rejection_reason="No participating relationships provided.",
            missing_evidence="Path is empty.",
            participating_relationship_ids=rel_ids,
            participating_entity_ids=ent_ids,
        )

    # 1. Extract and parse intervals for each relationship in the path
    hops_intervals: List[List[TemporalInterval]] = []
    for _idx, r in enumerate(participating_relationships):
        inv_list = r.get("validity_intervals") or []
        parsed_invs: List[TemporalInterval] = []

        if inv_list:
            for inv_rec in inv_list:
                parsed = parse_interval_from_record(inv_rec, reference_time=ref_dt)
                parsed_invs.append(parsed)
        else:
            # Fall back to top-level relationship temporal fields if explicit intervals list is missing
            val_from = r.get("valid_from") or r.get("first_observed_at")
            val_until = r.get("valid_until") or r.get("last_observed_at")
            t_status = r.get("temporal_status") or ("CURRENT" if not val_until and r.get("epistemic_status") == "CONFIRMED" else "UNKNOWN")
            
            # If relationship has neither intervals nor bounds, record as UNKNOWN
            parsed = parse_interval_from_record(
                {
                    "valid_from": val_from,
                    "valid_until": val_until,
                    "temporal_status": t_status,
                    "source_id": r.get("evidence_source_id") or r.get("source_id"),
                },
                reference_time=ref_dt,
            )
            parsed_invs.append(parsed)

        hops_intervals.append(parsed_invs)

    # 2. Test combinations across hops using depth-first search / cartesian product
    # Each valid path across hops must have a compatible chain of intervals
    supported_intersections: List[TemporalInterval] = []
    has_unknown_branch = False
    incompatible_reasons: List[str] = []

    def _intersect_chain(hop_idx: int, current_inter: TemporalInterval) -> None:
        nonlocal has_unknown_branch
        if hop_idx >= len(hops_intervals):
            # Successfully intersected across all hops!
            # Deduplicate by bounds
            for existing in supported_intersections:
                if (
                    existing.valid_from == current_inter.valid_from
                    and existing.valid_until == current_inter.valid_until
                    and existing.temporal_status == current_inter.temporal_status
                ):
                    return
            supported_intersections.append(current_inter)
            return

        for next_inv in hops_intervals[hop_idx]:
            inter, status, reason = intersect_two_intervals(current_inter, next_inv, as_of=ref_dt)
            if status == TemporalEligibilityStatus.TEMPORALLY_SUPPORTED and inter is not None:
                _intersect_chain(hop_idx + 1, inter)
            elif status == TemporalEligibilityStatus.TEMPORAL_STATUS_UNKNOWN:
                has_unknown_branch = True
            elif status == TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE:
                if reason and reason not in incompatible_reasons:
                    incompatible_reasons.append(reason)

    # Start recursion from each interval of hop 0
    for initial_inv in hops_intervals[0]:
        if initial_inv.is_indeterminate():
            has_unknown_branch = True
            continue
        _intersect_chain(1, initial_inv)

    # 3. Determine final path classification
    if supported_intersections:
        return TemporalPathEvaluation(
            status=TemporalEligibilityStatus.TEMPORALLY_SUPPORTED,
            is_eligible=True,
            supported_intervals=supported_intersections,
            rejection_reason=None,
            missing_evidence=None,
            participating_relationship_ids=rel_ids,
            participating_entity_ids=ent_ids,
            details={
                "hop_count": len(participating_relationships),
                "supported_interval_count": len(supported_intersections),
            },
        )

    if has_unknown_branch:
        # One or more participating relationships lack explicit, defensible validity bounds
        unknown_hops = []
        for idx, inv_list in enumerate(hops_intervals):
            if any(i.is_indeterminate() for i in inv_list) or not inv_list:
                r_label = participating_relationships[idx].get("id") or f"hop_{idx+1}"
                unknown_hops.append(str(r_label))

        missing_desc = f"Missing explicit validity intervals or verified event observation bounds for: {', '.join(unknown_hops)}."
        return TemporalPathEvaluation(
            status=TemporalEligibilityStatus.TEMPORAL_STATUS_UNKNOWN,
            is_eligible=False,
            supported_intervals=[],
            rejection_reason="Participating relationships contain unknown or unverified temporal validity.",
            missing_evidence=missing_desc,
            participating_relationship_ids=rel_ids,
            participating_entity_ids=ent_ids,
            details={
                "hop_count": len(participating_relationships),
                "unknown_hops": unknown_hops,
                "incompatible_reasons": incompatible_reasons,
            },
        )

    # All interval combinations were evaluated and are strictly disjoint/incompatible
    primary_reason = (
        "; ".join(incompatible_reasons[:3])
        if incompatible_reasons
        else "Participating relationships have non-overlapping validity periods."
    )
    return TemporalPathEvaluation(
        status=TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE,
        is_eligible=False,
        supported_intervals=[],
        rejection_reason=f"Temporal Incompatibility: {primary_reason}",
        missing_evidence="No common temporal overlap exists between participating validity periods.",
        participating_relationship_ids=rel_ids,
        participating_entity_ids=ent_ids,
        details={
            "hop_count": len(participating_relationships),
            "incompatible_reasons": incompatible_reasons,
        },
    )


# --- Phase 4B.2.5: As-of Investigation & Historical Knowledge Helpers ---

def parse_as_of_timestamp(
    as_of: Optional[Any]
) -> Optional[dt.datetime]:
    """
    Parse, validate, and normalize an explicit reference time (`as_of`) to UTC.

    Phase 4B.2.5 Specification:
      - Accepts ISO-8601 strings and datetime objects.
      - Converts timezone-aware datetimes/strings to UTC.
      - Rejects malformed timestamps with ValueError.
      - Documented behavior for timezone-naive inputs:
        Timezone-naive datetimes or ISO strings without timezone offsets are ambiguous
        and strictly rejected with ValueError. Callers must provide an explicit UTC
        designator ('Z') or offset (+HH:MM / -HH:MM).
      - Returns None when as_of is None (indicating current live evaluation).
    """
    if as_of is None:
        return None

    if isinstance(as_of, dt.datetime):
        if as_of.tzinfo is None or as_of.tzinfo.utcoffset(as_of) is None:
            raise ValueError(
                "Timezone-naive datetime provided for as_of; a timezone-aware UTC datetime or ISO-8601 string with explicit timezone offset is required."
            )
        return as_of.astimezone(dt.timezone.utc)

    if not isinstance(as_of, str):
        raise TypeError(
            f"as_of must be an ISO-8601 string or timezone-aware datetime, got {type(as_of).__name__}"
        )

    clean = as_of.strip()
    if not clean:
        raise ValueError("as_of timestamp string cannot be empty.")

    # Check for timezone designation:
    has_tz = False
    if clean.endswith("Z") or clean.endswith("z"):
        has_tz = True
    elif "T" in clean:
        time_part = clean.split("T", 1)[1]
        if "+" in time_part or "-" in time_part or time_part.endswith("Z") or time_part.endswith("z"):
            has_tz = True
    elif " " in clean:
        time_part = clean.split(" ", 1)[1]
        if "+" in time_part or "-" in time_part or time_part.endswith("Z") or time_part.endswith("z") or "UTC" in time_part:
            has_tz = True

    if not has_tz:
        raise ValueError(
            f"Timezone-naive timestamp '{clean}' is ambiguous; an explicit timezone offset (e.g. 'Z' or '+00:00') is required."
        )

    ts_info = parse_and_validate_timestamp(clean)
    if not ts_info["is_valid"] or ts_info["datetime_utc"] is None:
        raise ValueError(
            f"Malformed as_of timestamp '{clean}': invalid ISO-8601 format."
        )

    return ts_info["datetime_utc"]


def evaluate_evidence_historical_availability(
    ev: Dict[str, Any],
    as_of: dt.datetime,
) -> Dict[str, Any]:
    """
    Evaluate whether an evidence record was available to CloudSentinel as defensible knowledge
    as of the historical reference time `as_of`.

    Distinguishes:
      - published_at: when the source published the information.
      - observed_at: when the underlying event was observed.
      - collected_at: when CloudSentinel retrieved/ingested the evidence.
      - as_of: the requested historical reference time.

    Outcomes:
      - AVAILABLE: Published and collected on or before `as_of`.
      - EXCLUDED_FUTURE_PUBLICATION: Published after `as_of`.
      - EXCLUDED_FUTURE_COLLECTION: Collected after `as_of`.
      - INDETERMINATE_AVAILABILITY: Missing both published_at and collected_at.
    """
    ref_utc = as_of if as_of.tzinfo else as_of.replace(tzinfo=dt.timezone.utc)

    raw_pub = ev.get("published_at")
    raw_col = ev.get("collected_at")
    raw_obs = ev.get("observed_at") or ev.get("last_observed_at") or ev.get("first_observed_at")

    dt_pub: Optional[dt.datetime] = None
    if raw_pub and str(raw_pub).strip():
        res_p = parse_and_validate_timestamp(str(raw_pub).strip(), reference_time=ref_utc)
        if res_p["is_valid"]:
            dt_pub = res_p["datetime_utc"]

    dt_col: Optional[dt.datetime] = None
    if raw_col and str(raw_col).strip():
        res_c = parse_and_validate_timestamp(str(raw_col).strip(), reference_time=ref_utc)
        if res_c["is_valid"]:
            dt_col = res_c["datetime_utc"]

    dt_obs: Optional[dt.datetime] = None
    if raw_obs and str(raw_obs).strip():
        res_o = parse_and_validate_timestamp(str(raw_obs).strip(), reference_time=ref_utc)
        if res_o["is_valid"]:
            dt_obs = res_o["datetime_utc"]

    # 1. Neither published_at nor collected_at is available
    if dt_pub is None and dt_col is None:
        return {
            "is_available": False,
            "status": "INDETERMINATE_AVAILABILITY",
            "reason": "Missing both published_at and collected_at; availability provenance is indeterminate.",
            "published_at": raw_pub,
            "collected_at": raw_col,
            "observed_at": raw_obs,
            "evidence_id": ev.get("id"),
            "source_id": ev.get("source_id"),
        }

    # 2. Check future publication
    if dt_pub is not None and dt_pub > ref_utc:
        return {
            "is_available": False,
            "status": "EXCLUDED_FUTURE_PUBLICATION",
            "reason": f"Evidence published at {raw_pub} after reference time {ref_utc.strftime('%Y-%m-%dT%H:%M:%SZ')}.",
            "published_at": raw_pub,
            "collected_at": raw_col,
            "observed_at": raw_obs,
            "evidence_id": ev.get("id"),
            "source_id": ev.get("source_id"),
        }

    # 3. Check future collection
    if dt_col is not None and dt_col > ref_utc:
        obs_note = f" (even though observed earlier at {raw_obs})" if dt_obs and dt_obs <= ref_utc else ""
        return {
            "is_available": False,
            "status": "EXCLUDED_FUTURE_COLLECTION",
            "reason": f"Evidence collected by CloudSentinel at {raw_col} after reference time {ref_utc.strftime('%Y-%m-%dT%H:%M:%SZ')}{obs_note}.",
            "published_at": raw_pub,
            "collected_at": raw_col,
            "observed_at": raw_obs,
            "evidence_id": ev.get("id"),
            "source_id": ev.get("source_id"),
        }

    # 4. Defensibly available as of reference time
    return {
        "is_available": True,
        "status": "AVAILABLE",
        "reason": "Evidence was published and collected on or before the historical reference time.",
        "published_at": raw_pub,
        "collected_at": raw_col,
        "observed_at": raw_obs,
        "evidence_id": ev.get("id"),
        "source_id": ev.get("source_id"),
    }


def evaluate_relationship_validity_at_reference_time(
    intervals: Sequence[Dict[str, Any]],
    as_of: dt.datetime,
) -> Dict[str, Any]:
    """
    Evaluate relationship validity intervals at an explicit reference time `as_of`.

    Requirements (Phase 4B.2.5 Section 5):
      - CURRENT intervals evaluated against explicit boundaries.
      - HISTORICAL intervals remain available for historical dates when boundaries encompass as_of.
      - UNKNOWN intervals must not be silently treated as CURRENT.
      - Expired intervals must not be presented as valid at later reference times.
      - Multiple disjoint intervals remain separate.
      - Relationships without defensible validity information remain temporally indeterminate.
    """
    ref_utc = as_of if as_of.tzinfo else as_of.replace(tzinfo=dt.timezone.utc)

    if not intervals:
        return {
            "status": "UNKNOWN_TEMPORAL_VALIDITY",
            "is_valid": False,
            "valid_intervals": [],
            "expired_intervals": [],
            "future_intervals": [],
            "indeterminate_intervals": [],
            "reason": "No validity intervals recorded for relationship; temporal status is UNKNOWN.",
        }

    valid_invs: List[Dict[str, Any]] = []
    expired_invs: List[Dict[str, Any]] = []
    future_invs: List[Dict[str, Any]] = []
    indeterminate_invs: List[Dict[str, Any]] = []

    for item in intervals:
        t_inv = parse_interval_from_record(item, reference_time=ref_utc)
        i_dict = dict(item)

        if t_inv.is_indeterminate():
            indeterminate_invs.append(i_dict)
            continue

        s_dt = t_inv.valid_from
        e_dt = t_inv.effective_end(as_of=ref_utc)

        if s_dt is not None and e_dt is not None:
            if s_dt <= ref_utc <= e_dt:
                valid_invs.append(i_dict)
            elif ref_utc < s_dt:
                future_invs.append(i_dict)
            else:
                expired_invs.append(i_dict)
        elif s_dt is not None and e_dt is None:
            if t_inv.temporal_status == "CURRENT":
                if ref_utc >= s_dt:
                    valid_invs.append(i_dict)
                else:
                    future_invs.append(i_dict)
            else:
                indeterminate_invs.append(i_dict)
        else:
            indeterminate_invs.append(i_dict)

    if valid_invs:
        return {
            "status": "VALID_AT_AS_OF",
            "is_valid": True,
            "valid_intervals": valid_invs,
            "expired_intervals": expired_invs,
            "future_intervals": future_invs,
            "indeterminate_intervals": indeterminate_invs,
            "reason": f"Relationship was temporally valid at {ref_utc.strftime('%Y-%m-%dT%H:%M:%SZ')} ({len(valid_invs)} active interval(s)).",
        }

    if expired_invs or future_invs:
        reasons = []
        if expired_invs:
            reasons.append(f"{len(expired_invs)} interval(s) expired prior to as_of")
        if future_invs:
            reasons.append(f"{len(future_invs)} interval(s) not yet valid at as_of")
        return {
            "status": "INVALID_AT_AS_OF",
            "is_valid": False,
            "valid_intervals": [],
            "expired_intervals": expired_invs,
            "future_intervals": future_invs,
            "indeterminate_intervals": indeterminate_invs,
            "reason": f"Relationship was not valid at {ref_utc.strftime('%Y-%m-%dT%H:%M:%SZ')}: {'; '.join(reasons)}.",
        }

    return {
        "status": "UNKNOWN_TEMPORAL_VALIDITY",
        "is_valid": False,
        "valid_intervals": [],
        "expired_intervals": [],
        "future_intervals": [],
        "indeterminate_intervals": indeterminate_invs,
        "reason": "All recorded validity intervals have UNKNOWN or indeterminate boundaries.",
    }
