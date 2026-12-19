"""
Explainable Four-Dimensional CTI Confidence & Freshness Scoring Engine
======================================================================
Implements separate, mathematically transparent assessments for:
  1. Source Reliability (Admiralty A-F scale)
  2. Evidence Confidence (Epistemic tier + independent corroboration - conflict penalty)
  3. Indicator Freshness (Exponential half-life decay based on indicator sub-type)
  4. Attribution & Entity Composite Confidence
"""

from __future__ import annotations

import datetime as dt
import email.utils
import json
import math
import re
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from cti.models import (
    ADMIRALTY_WEIGHTS,
    ASSESSED_CREDIBILITY_WEIGHTS,
    CREDIBILITY_WEIGHTS,
    EPISTEMIC_STATUS_WEIGHTS,
    get_confidence_band,
    is_commodity_malware_or_tool,
)

# Half-life in days (T_1/2) per entity/indicator sub-type
FRESHNESS_HALF_LIFE_DAYS: Dict[str, float] = {
    "ipv4-addr": 14.0,       # Ephemeral cloud/VPS IPs rotate rapidly
    "ipv6-addr": 14.0,       # Ephemeral cloud/VPS IPv6 endpoints
    "ipv4-scanner": 10.0,    # Opportunistic scanner IPs
    "ipv4-cidr": 30.0,       # Hijacked/bulletproof IPv4 routing netblocks
    "ipv6-cidr": 30.0,       # Hijacked/bulletproof IPv6 routing netblocks
    "c2-endpoint": 14.0,     # Active C2 endpoints
    "port-telemetry": 7.0,   # Daily internet port scan volume
    "url": 21.0,             # Malware payload URLs
    "url-endpoint": 21.0,
    "url-probe": 21.0,
    "ssrf-signature": 180.0, # Structural probe URI pattern
    "domain-name": 60.0,     # C2 domains
    "sha256": 365.0,         # Cryptographic file hashes
    "file:sha256": 365.0,
    "sha1": 365.0,
    "file:sha1": 365.0,
    "md5": 365.0,
    "file:md5": 365.0,
    "file-hash": 365.0,
}

# Internal ranking policy fallback used ONLY for composite score calculation when
# an indicator has a missing, malformed, or unverified future timestamp.
# This is an explicit ranking policy weight (0.35), NEVER a measured freshness value.
UNKNOWN_TIMESTAMP_RANKING_POLICY_WEIGHT: float = 0.35

# Asymptotic mathematical floor for relationship freshness decay
RELATIONSHIP_FRESHNESS_FLOOR: float = 0.05

# Categorical status threshold boundaries
RELATIONSHIP_FRESHNESS_THRESHOLD_ACTIVE_FRESH: float = 0.75
RELATIONSHIP_FRESHNESS_THRESHOLD_AGING: float = 0.40
RELATIONSHIP_FRESHNESS_THRESHOLD_STALE: float = 0.15

# Context-Aware Relationship Half-Life Policy Table (in days)
RELATIONSHIP_FRESHNESS_HALF_LIFE_DAYS: Dict[str, float] = {
    # Ephemeral network communications rotate rapidly
    "COMMUNICATES_WITH": 14.0,
    # Specific hosting infrastructure (C2 server, tenant IP, dedicated domain)
    "HOSTED_ON_INFRASTRUCTURE": 60.0,
    # Indicators based on observable sub-type
    "INDICATES_IP": 14.0,
    "INDICATES_DOMAIN": 60.0,
    "INDICATES_URL": 30.0,
    "INDICATES_FILE_HASH": 365.0,
    # Active in-the-wild exploitation telemetry
    "EXPLOITS_TELEMETRY": 180.0,
    # Target software tradecraft: commodity tools rotate across campaigns
    "USES_COMMODITY_SOFTWARE": 365.0,
    # Tactical campaign target (specific tenant, victim asset, host)
    "TARGETS_TACTICAL": 180.0,
    # Strategic sector / industry target (persistent adversary interest)
    "TARGETS_STRATEGIC": 730.0,
    # Phase 4B.3.2 Cloud behavioral runtime relationships
    "ASSUMED_IDENTITY": 1.0,
    "INVOKED_CONTROL_PLANE": 7.0,
    "ACCESSED_RESOURCE": 7.0,
}

# Verified Shared Provider ASNs (Cloud IaaS, CDN, Major VPS Providers)
# where HOSTED_ON represents shared carrier/hosting infrastructure and does NOT decay as a tactical relationship.
VERIFIED_SHARED_PROVIDER_ASNS: Set[str] = {
    "AS16509",   # Amazon AWS
    "AS14618",   # Amazon AWS
    "AS15169",   # Google Cloud
    "AS396982",  # Google Cloud
    "AS8075",    # Microsoft Azure
    "AS13335",   # Cloudflare
    "AS14061",   # DigitalOcean
    "AS63949",   # Linode / Akamai
    "AS16276",   # OVH
    "AS20473",   # Choopa / Vultr
    "AS24940",   # Hetzner
    "AS51167",   # Contabo
    "AS20940",   # Akamai
    "AS32934",   # Facebook / Meta
    "AS2635",    # Automattic
    "AS54113",   # Fastly
}

_ISO_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ISO_DATETIME_PREFIX_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}")
_RFC2822_TIME_RE = re.compile(r"\b\d{1,2}:\d{2}:\d{2}\b")


def parse_and_validate_timestamp(
    ts_str: Optional[str],
    reference_time: Optional[dt.datetime] = None,
    clock_skew_tolerance_seconds: int = 0,
) -> Dict[str, Any]:
    """
    Parse and validate an ISO-8601 or RFC-2822 timestamp string, converting valid
    timestamps to UTC consistently.
    - Never substitutes `datetime.now()` for missing or malformed timestamps.
    - Detects future timestamps relative to `reference_time` (or current UTC time)
      and flags clock-skew / validation warnings.
    """
    if ts_str is None or not str(ts_str).strip():
        return {
            "is_valid": False,
            "status": "MISSING_TIMESTAMP",
            "datetime_utc": None,
            "normalized_utc": None,
            "original_timestamp": ts_str,
            "format_detected": None,
            "is_future": False,
            "clock_skew_seconds": None,
            "warning": "Timestamp is missing or empty.",
        }

    clean = str(ts_str).strip()
    parsed_utc: Optional[dt.datetime] = None
    fmt_detected: Optional[str] = None

    # 1. Try strict ISO-8601 date-only (YYYY-MM-DD)
    if _ISO_DATE_ONLY_RE.fullmatch(clean):
        try:
            parsed_utc = dt.datetime.strptime(clean, "%Y-%m-%d").replace(
                tzinfo=dt.timezone.utc
            )
            fmt_detected = "ISO-8601-DATE"
        except ValueError:
            parsed_utc = None

    # 2. Try ISO-8601 datetime
    if parsed_utc is None and _ISO_DATETIME_PREFIX_RE.match(clean):
        try:
            iso_candidate = clean[:-1] + "+00:00" if clean.endswith(("Z", "z")) else clean
            dt_obj = dt.datetime.fromisoformat(iso_candidate)
            if dt_obj.tzinfo is None:
                parsed_utc = dt_obj.replace(tzinfo=dt.timezone.utc)
            else:
                parsed_utc = dt_obj.astimezone(dt.timezone.utc)
            fmt_detected = "ISO-8601"
        except ValueError:
            parsed_utc = None

    # 3. Try RFC-2822 / RFC-5322 datetime (requires complete time HH:MM:SS or explicit timezone)
    if parsed_utc is None:
        try:
            rfc_dt = email.utils.parsedate_to_datetime(clean)
            if rfc_dt is not None and (
                rfc_dt.tzinfo is not None or _RFC2822_TIME_RE.search(clean)
            ):
                if rfc_dt.tzinfo is None:
                    parsed_utc = rfc_dt.replace(tzinfo=dt.timezone.utc)
                else:
                    parsed_utc = rfc_dt.astimezone(dt.timezone.utc)
                fmt_detected = "RFC-2822"
        except (ValueError, TypeError, OverflowError):
            parsed_utc = None

    if parsed_utc is None:
        return {
            "is_valid": False,
            "status": "INVALID_TIMESTAMP",
            "datetime_utc": None,
            "normalized_utc": None,
            "original_timestamp": ts_str,
            "format_detected": None,
            "is_future": False,
            "clock_skew_seconds": None,
            "warning": f"Malformed or unrecognized timestamp format: {ts_str!r}",
        }

    now = reference_time or dt.datetime.now(dt.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=dt.timezone.utc)
    else:
        now = now.astimezone(dt.timezone.utc)

    normalized_utc = parsed_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    delta_ahead = (parsed_utc - now).total_seconds()
    if delta_ahead > clock_skew_tolerance_seconds:
        return {
            "is_valid": True,
            "status": "FUTURE_TIMESTAMP_CLOCK_SKEW",
            "datetime_utc": parsed_utc,
            "normalized_utc": normalized_utc,
            "original_timestamp": ts_str,
            "format_detected": fmt_detected,
            "is_future": True,
            "clock_skew_seconds": round(delta_ahead, 1),
            "warning": (
                f"Future timestamp detected ({normalized_utc} is {round(delta_ahead, 1)}s "
                f"ahead of reference UTC {now.strftime('%Y-%m-%dT%H:%M:%SZ')}); "
                "flagged for clock-skew or timestamp validation review."
            ),
        }

    return {
        "is_valid": True,
        "status": "VALID",
        "datetime_utc": parsed_utc,
        "normalized_utc": normalized_utc,
        "original_timestamp": ts_str,
        "format_detected": fmt_detected,
        "is_future": False,
        "clock_skew_seconds": 0.0,
        "warning": None,
    }


def normalize_timestamp_utc(
    ts_str: Optional[str],
    reference_time: Optional[dt.datetime] = None,
    allow_future: bool = False,
) -> Optional[str]:
    """
    Convert a valid ISO-8601 or RFC-2822 timestamp to canonical UTC ISO-8601
    (`YYYY-MM-DDTHH:MM:SSZ`). Returns `None` if missing, malformed, or disallowed future.
    Never substitutes `datetime.now()`.
    """
    info = parse_and_validate_timestamp(ts_str, reference_time=reference_time)
    if not info["is_valid"]:
        return None
    if info["is_future"] and not allow_future:
        return None
    return str(info["normalized_utc"])


def parse_iso_timestamp(ts_str: Optional[str]) -> Optional[dt.datetime]:
    """
    Parse an ISO-8601 or RFC-2822 date/timestamp into a timezone-aware UTC datetime.
    Returns `None` when missing or malformed. Never substitutes `datetime.now()`.
    """
    info = parse_and_validate_timestamp(ts_str)
    return info["datetime_utc"] if info["is_valid"] else None


def compute_freshness_score(
    entity_type: str,
    sub_type: str,
    last_seen_at: Optional[str],
    is_revoked: bool = False,
    reference_time: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    """
    Compute exponential half-life decay F_decay(Delta_t) = max(0.05, 2^(-Delta_t / T_half)).
    - Structural knowledge entities (threat-actor, vulnerability, attack-pattern, malware, tool)
      do not decay like ephemeral network indicators.
    - Missing, malformed, or future-skewed indicator timestamps NEVER receive maximum
      freshness (`1.0`) and never substitute `datetime.now()`. Their `measured_freshness_score`
      is `None`, and any numerical fallback (`UNKNOWN_TIMESTAMP_RANKING_POLICY_WEIGHT = 0.35`)
      is explicitly labeled as an internal ranking policy (`ranking_policy_fallback_used = True`).
    """
    now = reference_time or dt.datetime.now(dt.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=dt.timezone.utc)
    else:
        now = now.astimezone(dt.timezone.utc)

    ts_info = parse_and_validate_timestamp(last_seen_at, reference_time=now)
    ts_meta = {k: v for k, v in ts_info.items() if k != "datetime_utc"}

    if is_revoked:
        return {
            "freshness_score": 0.0,
            "measured_freshness_score": 0.0,
            "ranking_policy_fallback_used": False,
            "ranking_policy_reason": None,
            "age_days": 0.0,
            "half_life_days": None,
            "status": "REVOKED_OR_WARNINGLISTED",
            "original_timestamp": ts_info["original_timestamp"],
            "normalized_timestamp_utc": ts_info["normalized_utc"],
            "is_future_timestamp": ts_info["is_future"],
            "validation_warning": ts_info["warning"],
            "timestamp_validation": ts_meta,
        }

    seen_dt: Optional[dt.datetime] = ts_info["datetime_utc"]

    if entity_type != "indicator":
        structural_age: Optional[float] = None
        if ts_info["is_valid"] and seen_dt is not None and not ts_info["is_future"]:
            structural_age = round((now - seen_dt).total_seconds() / 86400.0, 1)
        return {
            "freshness_score": 1.0,
            "measured_freshness_score": None,
            "ranking_policy_fallback_used": False,
            "ranking_policy_reason": None,
            "age_days": structural_age,
            "half_life_days": None,
            "status": "STRUCTURAL_ENTITY",
            "original_timestamp": ts_info["original_timestamp"],
            "normalized_timestamp_utc": ts_info["normalized_utc"],
            "is_future_timestamp": ts_info["is_future"],
            "validation_warning": ts_info["warning"],
            "timestamp_validation": ts_meta,
        }

    half_life = FRESHNESS_HALF_LIFE_DAYS.get(sub_type.lower(), 30.0)

    # Missing or malformed timestamp -> never substitute datetime.now(), never grant maximum freshness
    if not ts_info["is_valid"] or seen_dt is None:
        return {
            "freshness_score": UNKNOWN_TIMESTAMP_RANKING_POLICY_WEIGHT,
            "measured_freshness_score": None,
            "ranking_policy_fallback_used": True,
            "ranking_policy_reason": (
                f"Internal ranking policy weight ({UNKNOWN_TIMESTAMP_RANKING_POLICY_WEIGHT}) "
                f"applied because timestamp status is {ts_info['status']}; measured freshness is unknown."
            ),
            "age_days": None,
            "half_life_days": half_life,
            "status": ts_info["status"],
            "original_timestamp": ts_info["original_timestamp"],
            "normalized_timestamp_utc": None,
            "is_future_timestamp": False,
            "validation_warning": ts_info["warning"],
            "timestamp_validation": ts_meta,
        }

    # Future timestamp -> flag clock-skew warning, never grant maximum freshness
    if ts_info["is_future"]:
        future_age_days = round((now - seen_dt).total_seconds() / 86400.0, 1)
        return {
            "freshness_score": UNKNOWN_TIMESTAMP_RANKING_POLICY_WEIGHT,
            "measured_freshness_score": None,
            "ranking_policy_fallback_used": True,
            "ranking_policy_reason": (
                f"Internal ranking policy weight ({UNKNOWN_TIMESTAMP_RANKING_POLICY_WEIGHT}) "
                "applied because timestamp is in the future (clock-skew warning); measured freshness is unverified."
            ),
            "age_days": future_age_days,
            "half_life_days": half_life,
            "status": "FUTURE_TIMESTAMP_CLOCK_SKEW",
            "original_timestamp": ts_info["original_timestamp"],
            "normalized_timestamp_utc": ts_info["normalized_utc"],
            "is_future_timestamp": True,
            "validation_warning": ts_info["warning"],
            "timestamp_validation": ts_meta,
        }

    age_days = max(0.0, (now - seen_dt).total_seconds() / 86400.0)
    decay = max(0.05, math.pow(2.0, -age_days / half_life))
    if decay >= 0.75:
        status = "ACTIVE_FRESH"
    elif decay >= 0.40:
        status = "AGING"
    elif decay >= 0.15:
        status = "STALE"
    else:
        status = "EXPIRED_HISTORICAL"

    measured = round(decay, 4)
    return {
        "freshness_score": measured,
        "measured_freshness_score": measured,
        "ranking_policy_fallback_used": False,
        "ranking_policy_reason": None,
        "age_days": round(age_days, 1),
        "half_life_days": half_life,
        "status": status,
        "original_timestamp": ts_info["original_timestamp"],
        "normalized_timestamp_utc": ts_info["normalized_utc"],
        "is_future_timestamp": False,
        "validation_warning": None,
        "timestamp_validation": ts_meta,
    }


def compute_source_reliability(admiralty_ratings: Sequence[str]) -> Dict[str, Any]:
    """
    Compute aggregate Source Reliability S_rel in [0.20, 1.00] from Admiralty ratings (A-F or UNKNOWN).
    """
    valid = [r.strip().upper() for r in admiralty_ratings if r and r.strip()]
    if not valid:
        return {
            "source_reliability": 0.40,
            "best_rating": "UNKNOWN",
            "independent_sources": 0,
        }

    def _norm_rating(val: str) -> str:
        if val in ADMIRALTY_WEIGHTS:
            return val
        first = val[:1]
        return first if first in ADMIRALTY_WEIGHTS else "UNKNOWN"

    normalized = [_norm_rating(r) for r in valid]
    weights = [ADMIRALTY_WEIGHTS[r] for r in normalized]
    best_weight = max(weights)
    best_rating = sorted(
        normalized,
        key=lambda r: (ADMIRALTY_WEIGHTS[r], r != "UNKNOWN"),
        reverse=True,
    )[0]

    return {
        "source_reliability": round(best_weight, 4),
        "best_rating": best_rating,
        "independent_sources": len(valid),
    }


def compute_information_credibility(credibility_ratings: Sequence[str]) -> Dict[str, Any]:
    """
    Compute aggregate Information Credibility I_cred in [0.20, 1.00] from Admiralty ratings (1-6 or UNKNOWN).
    Phase 4B.1.2 Guardrails:
      - Ratings 1-5: Assessed information credibility (1=1.00, 2=0.85, 3=0.70, 4=0.50, 5=0.30).
      - Rating 6: Indeterminate / Truth cannot be judged. Does NOT have assessed weight.
      - UNKNOWN: Unassessed baseline.
      - UNKNOWN and Rating 6 must NEVER increase the score of an assessed rating (e.g. ['5', 'UNKNOWN'] <= 0.30).
      - Conflicting assessed ratings (e.g. 1 vs 5) are penalized and flagged rather than silently resolved via max().
      - Maps to qualitative credibility bands (CONFIRMED, PROBABLY_TRUE, POSSIBLY_TRUE, DOUBTFUL, IMPROBABLE, CONFLICTING, TRUTH_CANNOT_BE_JUDGED, UNKNOWN).
    """
    valid = [str(r).strip().upper() for r in credibility_ratings if r is not None and str(r).strip()]
    cred_bands = {
        "1": "CONFIRMED",
        "2": "PROBABLY_TRUE",
        "3": "POSSIBLY_TRUE",
        "4": "DOUBTFUL",
        "5": "IMPROBABLE",
        "6": "TRUTH_CANNOT_BE_JUDGED",
        "UNKNOWN": "UNKNOWN",
    }
    if not valid:
        return {
            "information_credibility": 0.40,
            "best_credibility": "UNKNOWN",
            "is_assessed": False,
            "is_unknown": True,
            "has_conflict": False,
            "independent_assessments": 0,
            "credibility_band": "UNKNOWN",
            "raw_ratings": [],
        }

    def _norm_cred(val: str) -> str:
        if val in CREDIBILITY_WEIGHTS:
            return val
        first = val[:1]
        return first if first in CREDIBILITY_WEIGHTS else "UNKNOWN"

    normalized = [_norm_cred(r) for r in valid]
    assessed_ratings = [r for r in normalized if r in ASSESSED_CREDIBILITY_WEIGHTS]
    indeterminate_ratings = [r for r in normalized if r not in ASSESSED_CREDIBILITY_WEIGHTS]

    if not assessed_ratings:
        # Only indeterminate (6 or UNKNOWN) ratings present
        best_cred = "6" if "6" in indeterminate_ratings else "UNKNOWN"
        return {
            "information_credibility": 0.40,
            "best_credibility": best_cred,
            "is_assessed": False,
            "is_unknown": True,
            "has_conflict": False,
            "independent_assessments": len(valid),
            "credibility_band": cred_bands.get(best_cred, "UNKNOWN"),
            "raw_ratings": normalized,
        }

    # Assessed ratings (1-5) are present: UNKNOWN and 6 must NOT inflate or override assessed score
    assessed_weights = [ASSESSED_CREDIBILITY_WEIGHTS[r] for r in assessed_ratings]
    min_w = min(assessed_weights)
    max_w = max(assessed_weights)
    has_conflict = (max_w - min_w) >= 0.30

    if has_conflict:
        # Conflicting assessed ratings: penalize the mean weight
        avg_w = sum(assessed_weights) / len(assessed_weights)
        comp_weight = max(0.20, avg_w - 0.15)
        band = "CONFLICTING"
        # Pick the most conservative / lower credibility as primary label for transparency
        best_cred = sorted(assessed_ratings, key=lambda r: ASSESSED_CREDIBILITY_WEIGHTS[r])[0]
    else:
        # Concordant assessed ratings: mean of assessed weights
        comp_weight = sum(assessed_weights) / len(assessed_weights)
        best_cred = sorted(assessed_ratings, key=lambda r: ASSESSED_CREDIBILITY_WEIGHTS[r], reverse=True)[0]
        band = cred_bands.get(best_cred, "UNKNOWN")

    return {
        "information_credibility": round(comp_weight, 4),
        "best_credibility": best_cred,
        "is_assessed": True,
        "is_unknown": False,
        "has_conflict": has_conflict,
        "independent_assessments": len(valid),
        "credibility_band": band,
        "raw_ratings": normalized,
    }


def compute_evidence_confidence(
    epistemic_status: str,
    independent_source_count: int,
    avg_evidence_grade: float = 3.0,
    has_conflict: bool = False,
) -> Dict[str, Any]:
    """
    Compute Evidence Confidence E_conf in [0.10, 1.00] from:
      - Epistemic base weight (CONFIRMED=1.0, REPORTED=0.80, ASSESSED=0.65, INFERRED=0.45, UNVERIFIED=0.25)
      - Corroboration bonus (+0.08 per additional independent source, up to +0.24)
      - Evidence grade modifier ((grade - 3) * 0.04)
      - Conflict penalty (-0.25 if conflicting intelligence exists)
    """
    base = EPISTEMIC_STATUS_WEIGHTS.get(epistemic_status.upper(), 0.45)
    corroboration_bonus = min(0.24, max(0, independent_source_count - 1) * 0.08)
    grade_mod = (max(1.0, min(5.0, avg_evidence_grade)) - 3.0) * 0.04
    conflict_penalty = 0.25 if has_conflict else 0.0

    raw = base + corroboration_bonus + grade_mod - conflict_penalty
    score = max(0.10, min(1.00, raw))

    return {
        "evidence_confidence": round(score, 4),
        "epistemic_base": base,
        "corroboration_bonus": round(corroboration_bonus, 4),
        "grade_modifier": round(grade_mod, 4),
        "conflict_penalty": conflict_penalty,
    }


def compute_entity_confidence(
    *,
    entity_type: str,
    sub_type: str,
    admiralty_ratings: Sequence[str],
    credibility_ratings: Optional[Sequence[str]] = None,
    independent_source_count: int,
    last_seen_at: Optional[str],
    is_revoked: bool = False,
    warninglist_match: Optional[str] = None,
    has_conflict: bool = False,
    cve_existence_status: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Calculate the explainable composite confidence score [0.0 - 100.0] for an entity
    alongside separate dimensions for source reliability, information credibility,
    evidence confidence, temporal freshness, and operational relevance.
    Phase 4B.1: Integrates Admiralty Information Credibility into the mathematical composite
    and exposes qualitative confidence bands (VERY_HIGH, HIGH, MODERATE, LOW, VERY_LOW).
    """
    src_info = compute_source_reliability(admiralty_ratings)
    cred_info = compute_information_credibility(credibility_ratings or [])
    fresh_info = compute_freshness_score(
        entity_type=entity_type,
        sub_type=sub_type,
        last_seen_at=last_seen_at,
        is_revoked=is_revoked,
    )
    if entity_type == "vulnerability" and cve_existence_status == "UNKNOWN_EXISTENCE":
        ep_status = "REPORTED"
    else:
        ep_status = "CONFIRMED" if src_info["best_rating"] == "A" else "REPORTED"

    combined_conflict = has_conflict or bool(warninglist_match) or cred_info.get("has_conflict", False)
    ev_info = compute_evidence_confidence(
        epistemic_status=ep_status,
        independent_source_count=independent_source_count,
        avg_evidence_grade=4.0 if src_info["best_rating"] in ("A", "B") else 3.0,
        has_conflict=combined_conflict,
    )

    operational_relevance = 0.05 if (is_revoked or warninglist_match) else 1.0

    if is_revoked or warninglist_match:
        composite = 5.0
    elif entity_type == "indicator":
        # Four-Dimensional Assessment for Technical IOCs:
        # 30% Source Reliability (S_rel) + 20% Information Credibility (I_cred)
        # + 30% Evidence Confidence (E_conf) + 20% Freshness Score (F_decay)
        composite = 100.0 * (
            0.30 * src_info["source_reliability"]
            + 0.20 * cred_info["information_credibility"]
            + 0.30 * ev_info["evidence_confidence"]
            + 0.20 * fresh_info["freshness_score"]
        )
    else:
        # Three-Dimensional Assessment for Structural Knowledge Entities:
        # 40% Source Reliability (S_rel) + 25% Information Credibility (I_cred)
        # + 35% Evidence Confidence (E_conf)
        composite = 100.0 * (
            0.40 * src_info["source_reliability"]
            + 0.25 * cred_info["information_credibility"]
            + 0.35 * ev_info["evidence_confidence"]
        )

    conf_score = round(composite, 1)
    conf_band = get_confidence_band(conf_score)

    return {
        "confidence_score": conf_score,
        "confidence_band": conf_band,
        "freshness_score": fresh_info["freshness_score"],
        "evidence_credibility_score": round(ev_info["evidence_confidence"] * 100.0, 1),
        "operational_relevance_score": round(operational_relevance * 100.0, 1),
        "source_reliability": src_info,
        "information_credibility": cred_info,
        "evidence_confidence": ev_info,
        "freshness": fresh_info,
        "warninglist_match": warninglist_match,
        "has_conflict": has_conflict,
        **({"cve_existence_status": cve_existence_status} if cve_existence_status else {}),
    }


def compute_relationship_confidence(
    *,
    relationship_type: str,
    epistemic_status: str,
    source_status: Optional[str] = None,
    admiralty_ratings: Sequence[str],
    credibility_ratings: Optional[Sequence[str]] = None,
    independent_source_count: int,
    avg_evidence_grade: float = 3.0,
    has_conflict: bool = False,
    via_Shared_or_commodity_tool: bool = False,
    target_name: str = "",
) -> Dict[str, Any]:
    """
    Calculate explainable confidence [0.0 - 100.0] for a relationship edge,
    including dedicated Attribution Confidence logic for ATTRIBUTED_TO edges.
    Phase 4B.1: Integrates Admiralty Information Credibility into the mathematical composite
    and exposes qualitative confidence bands.
    """
    src_info = compute_source_reliability(admiralty_ratings)
    cred_info = compute_information_credibility(credibility_ratings or [])
    combined_conflict = has_conflict or cred_info.get("has_conflict", False)
    ev_info = compute_evidence_confidence(
        epistemic_status=epistemic_status,
        independent_source_count=independent_source_count,
        avg_evidence_grade=avg_evidence_grade,
        has_conflict=combined_conflict,
    )

    is_commodity = via_Shared_or_commodity_tool or is_commodity_malware_or_tool(target_name)
    specificity = 0.20 if is_commodity else 1.00

    attribution_conf = 100.0 * (
        0.35 * ev_info["evidence_confidence"]
        + 0.25 * src_info["source_reliability"]
        + 0.20 * cred_info["information_credibility"]
        + 0.20 * specificity
    )
    if is_commodity:
        attribution_conf = min(attribution_conf, 35.0)
    elif epistemic_status == "UNVERIFIED":
        attribution_conf = min(attribution_conf, 30.0)

    if relationship_type == "ATTRIBUTED_TO":
        composite = attribution_conf
    else:
        composite = 100.0 * (
            0.40 * ev_info["evidence_confidence"]
            + 0.35 * src_info["source_reliability"]
            + 0.25 * cred_info["information_credibility"]
        )
        if epistemic_status == "UNVERIFIED":
            if relationship_type == "COMMUNICATES_WITH":
                composite = min(composite, 25.0)
            else:
                composite = min(composite, 35.0)

    conf_score = round(composite, 1)
    conf_band = get_confidence_band(conf_score)

    return {
        "confidence_score": conf_score,
        "confidence_band": conf_band,
        "attribution_confidence_score": round(attribution_conf, 1),
        "epistemic_status": epistemic_status,
        "source_status": source_status or epistemic_status,
        "source_reliability": src_info,
        "information_credibility": cred_info,
        "evidence_confidence": ev_info,
        "asset_specificity": specificity,
        "has_conflict": has_conflict,
    }


def classify_software_tradecraft(
    target_entity_type: Optional[str] = None,
    target_sub_type: Optional[str] = None,
    target_attributes: Optional[Dict[str, Any]] = None,
    target_name: Optional[str] = None,
) -> str:
    """
    Classify software as 'COMMODITY', 'BESPOKE', or 'UNKNOWN'.

    CRITICAL SAFEGUARD: Never uses the relationship's `via_commodity_tool` flag,
    which represents attribution provenance from graph correlation, not target software classification.
    """
    attrs = target_attributes or {}
    explicit = attrs.get("software_classification") or attrs.get("tradecraft_classification")
    if explicit:
        clean = str(explicit).strip().upper()
        if clean in ("COMMODITY", "SHARED", "DUAL_USE", "PUBLIC", "OFF_THE_SHELF"):
            return "COMMODITY"
        if clean in ("BESPOKE", "PROPRIETARY", "CUSTOM", "TARGETED"):
            return "BESPOKE"

    if "is_commodity" in attrs:
        return "COMMODITY" if attrs["is_commodity"] else "BESPOKE"

    name = (target_name or "").strip()
    if name and is_commodity_malware_or_tool(name):
        return "COMMODITY"

    if attrs.get("is_bespoke") or attrs.get("is_proprietary"):
        return "BESPOKE"

    return "UNKNOWN"


def is_shared_infrastructure_provider(
    target_entity_type: Optional[str] = None,
    target_sub_type: Optional[str] = None,
    target_attributes: Optional[Dict[str, Any]] = None,
    target_name: Optional[str] = None,
) -> bool:
    """
    Determine if target entity represents a shared cloud/CDN/VPS hosting provider.
    """
    sub = (target_sub_type or "").strip().lower()
    if sub in ("cloud_iaas", "vps_hosting_isp", "cloud_provider", "shared_hosting", "cdn"):
        return True

    attrs = target_attributes or {}
    if attrs.get("is_shared_provider") or attrs.get("infrastructure_category") in (
        "shared_cloud",
        "cdn",
        "vps_provider",
    ):
        return True

    name = (target_name or "").strip().upper()
    for asn in VERIFIED_SHARED_PROVIDER_ASNS:
        if asn == name or f"{asn} " in name or f"({asn})" in name or name.startswith(f"{asn}-"):
            return True

    return False


def classify_relationship_freshness_policy(
    relationship: Dict[str, Any],
    counterparty_entity: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Resolve the context-aware half-life policy for a relationship.
    Returns:
      {
        "policy": "DECAYING" | "NOT_APPLICABLE" | "UNKNOWN_RECENCY",
        "half_life_days": float | None,
        "category": str,
        "policy_reason": str,
      }
    """
    rtype = str(relationship.get("relationship_type") or "").strip().upper().replace("-", "_")

    tgt_type = relationship.get("target_type")
    tgt_sub = relationship.get("target_sub_type")
    tgt_name = relationship.get("target_name")
    tgt_attrs = relationship.get("target_attributes")
    if tgt_attrs is None and relationship.get("target_attributes_json"):
        try:
            tgt_attrs = json.loads(relationship["target_attributes_json"])
        except (json.JSONDecodeError, TypeError, ValueError):
            tgt_attrs = {}

    src_type = relationship.get("source_type")
    src_sub = relationship.get("source_sub_type")
    src_attrs = relationship.get("source_attributes")
    if src_attrs is None and relationship.get("source_attributes_json"):
        try:
            src_attrs = json.loads(relationship["source_attributes_json"])
        except (json.JSONDecodeError, TypeError, ValueError):
            src_attrs = {}

    if counterparty_entity:
        tgt_type = tgt_type or counterparty_entity.get("entity_type")
        tgt_sub = tgt_sub or counterparty_entity.get("sub_type")
        tgt_name = tgt_name or counterparty_entity.get("canonical_name")
        if not tgt_attrs:
            c_attrs = counterparty_entity.get("attributes")
            if c_attrs is None and counterparty_entity.get("attributes_json"):
                try:
                    c_attrs = json.loads(counterparty_entity["attributes_json"])
                except (json.JSONDecodeError, TypeError, ValueError):
                    c_attrs = {}
            tgt_attrs = c_attrs

    # 1. COMMUNICATES_WITH: Ephemeral network communications rotate rapidly
    if rtype == "COMMUNICATES_WITH":
        return {
            "policy": "DECAYING",
            "half_life_days": RELATIONSHIP_FRESHNESS_HALF_LIFE_DAYS["COMMUNICATES_WITH"],
            "category": "COMMUNICATION",
            "policy_reason": "Ephemeral network communications rotate rapidly (14d half-life).",
        }

    # 2. HOSTED_ON: Specific infrastructure vs. Shared Provider ASN
    if rtype == "HOSTED_ON":
        if is_shared_infrastructure_provider(tgt_type, tgt_sub, tgt_attrs, tgt_name):
            return {
                "policy": "NOT_APPLICABLE",
                "half_life_days": None,
                "category": "SHARED_PROVIDER_HOSTING",
                "policy_reason": "Target is a shared cloud/CDN/VPS provider ASN; structural hosting relationship with no decay.",
            }
        return {
            "policy": "DECAYING",
            "half_life_days": RELATIONSHIP_FRESHNESS_HALF_LIFE_DAYS["HOSTED_ON_INFRASTRUCTURE"],
            "category": "INFRASTRUCTURE_HOSTING",
            "policy_reason": "Specific tenant/IP/C2 hosting infrastructure decays over 60d half-life.",
        }

    # 3. INDICATES: Observable subtype classification
    if rtype == "INDICATES":
        ind_sub = None
        if tgt_type == "indicator":
            ind_sub = tgt_sub
        elif src_type == "indicator":
            ind_sub = src_sub
        else:
            ind_sub = tgt_sub or src_sub or relationship.get("indicator_sub_type")

        clean_sub = (ind_sub or "").strip().lower()
        if clean_sub in ("ipv4-addr", "ipv6-addr", "ipv4-cidr", "ipv6-cidr", "ipv4-scanner", "c2-endpoint"):
            return {
                "policy": "DECAYING",
                "half_life_days": RELATIONSHIP_FRESHNESS_HALF_LIFE_DAYS["INDICATES_IP"],
                "category": "INDICATOR_IP",
                "policy_reason": f"IP indicator relationship decays over 14d half-life ({clean_sub}).",
            }
        if clean_sub == "domain-name":
            return {
                "policy": "DECAYING",
                "half_life_days": RELATIONSHIP_FRESHNESS_HALF_LIFE_DAYS["INDICATES_DOMAIN"],
                "category": "INDICATOR_DOMAIN",
                "policy_reason": "Domain indicator relationship decays over 60d half-life.",
            }
        if clean_sub in ("url", "url-probe", "url-endpoint"):
            return {
                "policy": "DECAYING",
                "half_life_days": RELATIONSHIP_FRESHNESS_HALF_LIFE_DAYS["INDICATES_URL"],
                "category": "INDICATOR_URL",
                "policy_reason": f"URL payload/probe relationship decays over 30d half-life ({clean_sub}).",
            }
        if clean_sub in ("sha256", "file:sha256", "md5", "file:md5"):
            return {
                "policy": "DECAYING",
                "half_life_days": RELATIONSHIP_FRESHNESS_HALF_LIFE_DAYS["INDICATES_FILE_HASH"],
                "category": "INDICATOR_HASH",
                "policy_reason": f"Cryptographic file hash relationship decays over 365d half-life ({clean_sub}).",
            }
        return {
            "policy": "UNKNOWN_RECENCY",
            "half_life_days": None,
            "category": "UNKNOWN_INDICATOR_SUBTYPE",
            "policy_reason": f"Indicator subtype is missing or unrecognized ('{clean_sub}'); recency cannot be determined without valid half-life.",
        }

    # 4. EXPLOITS: Active telemetry vs. Static advisory / capability
    if rtype == "EXPLOITS":
        evidence = relationship.get("evidence") or []
        has_active_telemetry = False
        has_dated_evidence = False
        is_kev_only = False
        for ev in evidence:
            if ev.get("is_contradiction"):
                continue
            claim = str(ev.get("epistemic_claim") or "").upper()
            snip = str(ev.get("evidence_snippet") or "").lower()
            if "cisa kev" in snip or "known exploited vulnerability" in snip or "in_cisa_kev" in snip:
                is_kev_only = True
            if (
                claim in ("OBSERVED_IN_WILD", "ACTIVE_EXPLOITATION", "INCIDENT_TELEMETRY", "HONEYPOT_TELEMETRY")
                or "in the wild" in snip
                or "in-the-wild" in snip
                or "active exploitation" in snip
                or "honeypot telemetry" in snip
                or "incident response observation" in snip
            ):
                has_active_telemetry = True
                if ev.get("observed_at") or ev.get("last_observed_at"):
                    has_dated_evidence = True

        rel_attrs = tgt_attrs or {}
        if relationship.get("attributes"):
            rel_attrs = {**rel_attrs, **relationship["attributes"]}

        if has_active_telemetry or rel_attrs.get("has_active_telemetry"):
            if has_dated_evidence or relationship.get("last_observed_at"):
                return {
                    "policy": "DECAYING",
                    "half_life_days": RELATIONSHIP_FRESHNESS_HALF_LIFE_DAYS["EXPLOITS_TELEMETRY"],
                    "category": "EXPLOITATION_TELEMETRY",
                    "policy_reason": "Active in-the-wild exploitation telemetry decays over 180d half-life.",
                }
            return {
                "policy": "UNKNOWN_RECENCY",
                "half_life_days": RELATIONSHIP_FRESHNESS_HALF_LIFE_DAYS["EXPLOITS_TELEMETRY"],
                "category": "UNDATED_EXPLOITATION_TELEMETRY",
                "policy_reason": "Active exploitation reported but telemetry lacks valid observation timestamp.",
            }

        if is_kev_only or rel_attrs.get("in_cisa_kev"):
            return {
                "policy": "UNKNOWN_RECENCY",
                "half_life_days": None,
                "category": "UNDATED_KEV_LISTING",
                "policy_reason": "KEV membership alone indicates known exploitation but lacks incident observation timestamp.",
            }

        return {
            "policy": "NOT_APPLICABLE",
            "half_life_days": None,
            "category": "VULNERABILITY_CAPABILITY",
            "policy_reason": "Static advisory, PoC, or capability pairing without active incident telemetry.",
        }

    # 5. USES: Software classification tradecraft
    if rtype == "USES":
        sw_class = classify_software_tradecraft(tgt_type, tgt_sub, tgt_attrs, tgt_name)
        if sw_class == "COMMODITY":
            return {
                "policy": "DECAYING",
                "half_life_days": RELATIONSHIP_FRESHNESS_HALF_LIFE_DAYS["USES_COMMODITY_SOFTWARE"],
                "category": "COMMODITY_SOFTWARE",
                "policy_reason": "Verified commodity/dual-use software decays over 365d half-life (campaign rotation).",
            }
        if sw_class == "BESPOKE":
            return {
                "policy": "NOT_APPLICABLE",
                "half_life_days": None,
                "category": "BESPOKE_SOFTWARE",
                "policy_reason": "Target software is verified bespoke/proprietary; structural tradecraft marker with no decay.",
            }
        return {
            "policy": "UNKNOWN_RECENCY",
            "half_life_days": None,
            "category": "UNKNOWN_SOFTWARE_CLASSIFICATION",
            "policy_reason": "Target software classification is unknown; cannot determine whether commodity decay applies.",
        }

    # 6. TARGETS: Target victimology classification
    if rtype == "TARGETS":
        sub = (tgt_sub or "").strip().lower()
        etype = (tgt_type or "").strip().lower()
        if sub in ("tenant", "victim-asset", "campaign-target", "victim_asset", "host", "endpoint"):
            return {
                "policy": "DECAYING",
                "half_life_days": RELATIONSHIP_FRESHNESS_HALF_LIFE_DAYS["TARGETS_TACTICAL"],
                "category": "TACTICAL_CAMPAIGN_TARGET",
                "policy_reason": "Tactical campaign victim/tenant asset decays over 180d half-life.",
            }
        if sub in ("sector", "industry", "region", "csp", "country", "vertical") or (not sub and etype == "identity"):
            return {
                "policy": "DECAYING",
                "half_life_days": RELATIONSHIP_FRESHNESS_HALF_LIFE_DAYS["TARGETS_STRATEGIC"],
                "category": "STRATEGIC_SECTOR_TARGET",
                "policy_reason": "Strategic sector/industry victimology decays over 730d half-life (persistent targeting).",
            }
        return {
            "policy": "UNKNOWN_RECENCY",
            "half_life_days": None,
            "category": "UNKNOWN_TARGET_CLASSIFICATION",
            "policy_reason": f"Target entity classification is unknown ('{sub}' / '{etype}'); recency cannot be determined.",
        }

    # 7. Phase 4B.3.2 Cloud Structural Configuration Relationships
    if rtype in ("ATTACHED_TO", "GRANTS_PERMISSION_ON", "CAN_ASSUME", "BELONGS_TO_SCOPE"):
        return {
            "policy": "NOT_APPLICABLE",
            "half_life_days": None,
            "category": "STRUCTURAL_CLOUD_CONFIGURATION",
            "policy_reason": f"{rtype} represents static cloud configuration/posture state evaluated via validity intervals.",
        }

    # 8. Phase 4B.3.2 Cloud Behavioral Runtime Relationships
    if rtype == "ASSUMED_IDENTITY":
        return {
            "policy": "DECAYING",
            "half_life_days": RELATIONSHIP_FRESHNESS_HALF_LIFE_DAYS["ASSUMED_IDENTITY"],
            "category": "CLOUD_SESSION_AUTHENTICATION",
            "policy_reason": "Observed cloud authentication / token exchange decays over 1.0d half-life.",
        }

    if rtype == "INVOKED_CONTROL_PLANE":
        return {
            "policy": "DECAYING",
            "half_life_days": RELATIONSHIP_FRESHNESS_HALF_LIFE_DAYS["INVOKED_CONTROL_PLANE"],
            "category": "CLOUD_CONTROL_PLANE_MUTATION",
            "policy_reason": "Observed cloud management/control-plane mutation decays over 7.0d half-life.",
        }

    if rtype == "ACCESSED_RESOURCE":
        return {
            "policy": "DECAYING",
            "half_life_days": RELATIONSHIP_FRESHNESS_HALF_LIFE_DAYS["ACCESSED_RESOURCE"],
            "category": "CLOUD_DATA_PLANE_ACCESS",
            "policy_reason": "Observed cloud data-plane interaction decays over 7.0d half-life.",
        }

    # 9. Structural non-decaying relationships
    if rtype in ("USES_TECHNIQUE", "REPORTED_IN", "ATTRIBUTED_TO", "PART_OF"):
        return {
            "policy": "NOT_APPLICABLE",
            "half_life_days": None,
            "category": "STRUCTURAL_ASSERTION",
            "policy_reason": f"{rtype} is a persistent structural knowledge or analytical attribution relationship.",
        }

    return {
        "policy": "NOT_APPLICABLE",
        "half_life_days": None,
        "category": "NON_DECAYING_RELATIONSHIP",
        "policy_reason": f"Relationship type '{rtype}' does not decay under temporal freshness policy.",
    }


_EVENT_PROVENANCE_PREFIXES: Tuple[str, ...] = (
    "sensor-event:",
    "telemetry-event:",
    "telemetry:",
    "flow-id:",
    "flow:",
    "pcap:",
    "zeek-uid:",
    "zeek:",
    "edr-event-id:",
    "edr-event:",
    "edr:",
    "log-event:",
    "event-id:",
    "auditd:",
    "cloudtrail-event:",
    "honeypot-event:",
)


def has_verified_event_provenance(ev: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    """
    Verify whether an individual evidence record possesses reliable, record-specific
    provenance establishing that its timestamp represents a genuine event observation
    rather than collection, ingestion, publication, or report reading time.

    Phase 4B.2.2.2.1 Guardrail:
      - Source identifiers (analyst, sensor, internal_sensor, realtime_collector, live_stream)
        alone must NEVER establish event observation provenance.
      - Source reliability ratings (e.g. Admiralty 'A') or generic source names
        must NEVER bypass quarantine.
      - Provenance must be associated with the individual evidence record.
      - A sensor ingesting an older report does not qualify as a new observation.
    """
    # 1. Guard against sensor / analyst ingesting an older report or advisory
    if ev.get("report_entity_id"):
        return False, "Disqualified: evidence is linked to a secondary report entity, not direct event telemetry"

    pub_str = ev.get("published_at")
    obs_str = ev.get("observed_at") or ev.get("last_observed_at")
    if pub_str and obs_str:
        pub_info = parse_and_validate_timestamp(pub_str)
        obs_info = parse_and_validate_timestamp(obs_str)
        if pub_info["is_valid"] and obs_info["is_valid"]:
            delta = (obs_info["datetime_utc"] - pub_info["datetime_utc"]).total_seconds()
            ref_lower = str(ev.get("source_reference") or "").lower()
            snip_lower = str(ev.get("evidence_snippet") or "").lower()
            claim_upper = str(ev.get("epistemic_claim") or "").upper()
            if delta > 86400.0:
                if (
                    "report" in ref_lower
                    or "advisory" in ref_lower
                    or "bulletin" in ref_lower
                    or "cve" in ref_lower
                    or "whitepaper" in ref_lower
                    or "published" in snip_lower
                    or "according to" in snip_lower
                    or claim_upper in ("REPORTED", "ASSESSED")
                ):
                    return False, "Disqualified: sensor ingestion of an older publication does not establish a new observation"

    # 2. Check for explicit individual record-level event provenance flags
    if (
        bool(ev.get("event_provenance_verified"))
        or bool(ev.get("has_event_provenance"))
        or bool(ev.get("event_time_provenance"))
    ):
        return True, None

    prov_meta = ev.get("provenance")
    if isinstance(prov_meta, dict):
        if prov_meta.get("is_event_observation") or prov_meta.get("event_id"):
            return True, None

    # 3. Check for record-specific event/telemetry URI or artifact ID in source_reference
    src_ref = str(ev.get("source_reference") or "").strip().lower()
    if src_ref:
        for prefix in _EVENT_PROVENANCE_PREFIXES:
            if src_ref.startswith(prefix) or f" {prefix}" in src_ref:
                return True, None
        if "[event_provenance" in src_ref or "[telemetry_provenance" in src_ref:
            return True, None

    # 4. Check for explicit provenance tags in analyst_interpretation or credibility_note
    interp = str(ev.get("analyst_interpretation") or "").lower()
    cred_note = str(ev.get("credibility_note") or "").lower()
    for tag in ("[event_provenance:", "[verified_observation:", "[analyst_event_provenance:"):
        if tag in interp or tag in cred_note:
            return True, None

    return False, "Record lacks verified individual event-level provenance"


def classify_freshness_status(raw_score: float) -> str:
    """
    Classify categorical relationship freshness status using unrounded raw floating-point score.
    - Raw score >= 0.75: ACTIVE_FRESH
    - Raw score >= 0.40 and < 0.75: AGING
    - Raw score >= 0.15 and < 0.40: STALE
    - Raw score < 0.15: VERY_STALE
    """
    if raw_score >= RELATIONSHIP_FRESHNESS_THRESHOLD_ACTIVE_FRESH:
        return "ACTIVE_FRESH"
    if raw_score >= RELATIONSHIP_FRESHNESS_THRESHOLD_AGING:
        return "AGING"
    if raw_score >= RELATIONSHIP_FRESHNESS_THRESHOLD_STALE:
        return "STALE"
    return "VERY_STALE"


def is_evidence_eligible_for_freshness(
    ev: Dict[str, Any],
    reference_time: Optional[dt.datetime] = None,
    clock_skew_tolerance_seconds: int = 300,
) -> Tuple[bool, Optional[str], Optional[dt.datetime]]:
    """
    Evaluate whether a relationship evidence record is eligible to establish
    telemetry recency for relationship freshness.
    Returns: (is_eligible, rejection_reason, parsed_observed_dt)
    """
    if bool(ev.get("is_contradiction")):
        return False, "Contradiction evidence cannot establish freshness recency", None

    ep_claim = str(ev.get("epistemic_claim") or ev.get("epistemic_status") or "").upper()
    valid_claims = (
        "CONFIRMED",
        "REPORTED",
        "ASSESSED",
        "OBSERVED_IN_WILD",
        "ACTIVE_EXPLOITATION",
        "INCIDENT_TELEMETRY",
        "HONEYPOT_TELEMETRY",
    )
    if ep_claim not in valid_claims:
        return False, f"Ineligible epistemic status: {ep_claim} (must be CONFIRMED, REPORTED, or ASSESSED)", None

    obs_str = ev.get("observed_at") or ev.get("last_observed_at")
    if not obs_str or not str(obs_str).strip():
        return False, "Missing observation timestamp (observed_at)", None

    ts_info = parse_and_validate_timestamp(
        obs_str,
        reference_time=reference_time,
        clock_skew_tolerance_seconds=clock_skew_tolerance_seconds,
    )
    if not ts_info["is_valid"]:
        return False, f"Invalid observation timestamp: {obs_str}", None

    if ts_info["is_future"]:
        return False, f"Observation timestamp is in the future (>300s): {obs_str}", None

    obs_dt = ts_info["datetime_utc"]

    # Verify event-level provenance and guard against ingestion of old reports
    has_prov, prov_reason = has_verified_event_provenance(ev)
    if not has_prov and prov_reason and "Disqualified:" in prov_reason:
        return False, prov_reason, None

    coll_str = ev.get("collected_at")
    if coll_str and str(coll_str).strip():
        coll_info = parse_and_validate_timestamp(coll_str, reference_time=reference_time)
        if coll_info["is_valid"]:
            coll_dt = coll_info["datetime_utc"]
            # If observed_at == collected_at (normalized UTC equality):
            # A source identifier (sensor, analyst, etc.) alone NEVER bypasses quarantine.
            # Requires reliable, individual-record provenance proving genuine event observation.
            if coll_info["normalized_utc"] == ts_info["normalized_utc"]:
                if not has_prov:
                    return (
                        False,
                        "Quarantined: legacy evidence record where observed_at == collected_at lacks verified individual event-level provenance",
                        None,
                    )
            elif (obs_dt - coll_dt).total_seconds() > clock_skew_tolerance_seconds:
                # Observation timestamp cannot postdate collection timestamp
                return False, "Ineligible: observation timestamp postdates collection timestamp", None
    else:
        # If collected_at is absent but record is an ingested report
        if not has_prov and prov_reason and "Disqualified:" in prov_reason:
            return False, prov_reason, None

    return True, None, obs_dt


def compute_relationship_freshness(
    relationship: Dict[str, Any],
    counterparty_entity: Optional[Dict[str, Any]] = None,
    reference_time: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    """
    Compute dynamic, context-aware relationship freshness relative to reference_time.
    Formula: F_decay(Delta_t) = max(0.05, 2^(-Delta_t / T_1/2)).
    Returns a comprehensive diagnostic dictionary without mutating any persistent state.
    """
    now = reference_time or dt.datetime.now(dt.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=dt.timezone.utc)
    else:
        now = now.astimezone(dt.timezone.utc)
    ref_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    rel_id = relationship.get("id")
    rtype = str(relationship.get("relationship_type") or "").strip().upper().replace("-", "_")

    policy_info = classify_relationship_freshness_policy(
        relationship, counterparty_entity=counterparty_entity
    )
    policy = policy_info["policy"]
    half_life = policy_info["half_life_days"]
    category = policy_info["category"]
    policy_reason = policy_info["policy_reason"]

    # 1. Non-decaying relationships (NOT_APPLICABLE)
    if policy == "NOT_APPLICABLE":
        return {
            "relationship_id": rel_id,
            "relationship_type": rtype,
            "policy": policy,
            "policy_category": category,
            "policy_reason": policy_reason,
            "half_life_days": None,
            "freshness_score": None,
            "measured_freshness_score": None,
            "status": "NOT_APPLICABLE",
            "effective_observed_at": None,
            "reference_time": ref_iso,
            "age_days": None,
            "ranking_policy_fallback_used": False,
            "ranking_policy_reason": None,
            "eligible_evidence_count": 0,
            "quarantined_evidence_count": 0,
            "ineligible_evidence_count": 0,
            "explanation": f"Freshness decay is not applicable for {rtype} ({policy_reason}).",
        }

    # 2. Indeterminate recency policy (UNKNOWN_RECENCY)
    if policy == "UNKNOWN_RECENCY":
        return {
            "relationship_id": rel_id,
            "relationship_type": rtype,
            "policy": policy,
            "policy_category": category,
            "policy_reason": policy_reason,
            "half_life_days": half_life,
            "freshness_score": None,
            "measured_freshness_score": None,
            "status": "UNKNOWN_RECENCY",
            "effective_observed_at": None,
            "reference_time": ref_iso,
            "age_days": None,
            "ranking_policy_fallback_used": False,
            "ranking_policy_reason": f"Recency cannot be measured: {policy_reason}",
            "eligible_evidence_count": 0,
            "quarantined_evidence_count": 0,
            "ineligible_evidence_count": 0,
            "explanation": policy_reason,
        }

    # 3. Decaying relationship: evaluate evidence records
    evidence_list = relationship.get("evidence") or []
    eligible_dts: List[dt.datetime] = []
    quarantined_count = 0
    ineligible_count = 0

    for ev in evidence_list:
        ev_copy = dict(ev)
        if not ev_copy.get("epistemic_claim"):
            ev_copy["epistemic_claim"] = relationship.get("epistemic_status") or "CONFIRMED"
        is_el, reason, obs_dt = is_evidence_eligible_for_freshness(ev_copy, reference_time=now)
        if is_el and obs_dt is not None:
            eligible_dts.append(obs_dt)
        else:
            if reason and "Quarantined:" in reason:
                quarantined_count += 1
            else:
                ineligible_count += 1

    # Check fallback last_observed_at if no evidence list provided
    if not eligible_dts and not evidence_list:
        fallback_obs = relationship.get("last_observed_at") or relationship.get("first_observed_at")
        if fallback_obs:
            mock_ev = {
                "source_id": relationship.get("source_id", "fallback"),
                "epistemic_claim": relationship.get("epistemic_status", "REPORTED"),
                "observed_at": fallback_obs,
                "collected_at": relationship.get("created_at"),
                "is_contradiction": relationship.get("has_conflict", 0),
            }
            is_el, reason, obs_dt = is_evidence_eligible_for_freshness(mock_ev, reference_time=now)
            if is_el and obs_dt is not None:
                eligible_dts.append(obs_dt)
            else:
                if reason and "Quarantined:" in reason:
                    quarantined_count += 1
                else:
                    ineligible_count += 1

    eligible_count = len(eligible_dts)

    if eligible_count == 0:
        quarantine_note = (
            f" ({quarantined_count} record(s) quarantined as legacy seed backfill)"
            if quarantined_count > 0
            else ""
        )
        return {
            "relationship_id": rel_id,
            "relationship_type": rtype,
            "policy": "DECAYING",
            "policy_category": category,
            "policy_reason": policy_reason,
            "half_life_days": half_life,
            "freshness_score": None,
            "measured_freshness_score": None,
            "status": "UNKNOWN_RECENCY",
            "effective_observed_at": None,
            "reference_time": ref_iso,
            "age_days": None,
            "ranking_policy_fallback_used": False,
            "ranking_policy_reason": (
                f"No eligible observation timestamps found for decaying relationship{quarantine_note}; "
                "measured freshness is unknown."
            ),
            "eligible_evidence_count": 0,
            "quarantined_evidence_count": quarantined_count,
            "ineligible_evidence_count": ineligible_count,
            "explanation": f"Recency is unknown because all observation evidence was absent, invalid, or quarantined{quarantine_note}.",
        }

    latest_obs_dt = max(eligible_dts)
    latest_iso = latest_obs_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    delta_seconds = (now - latest_obs_dt).total_seconds()
    age_days = max(0.0, delta_seconds / 86400.0)

    raw_decay = max(
        RELATIONSHIP_FRESHNESS_FLOOR,
        math.pow(2.0, -age_days / float(half_life)),
    )

    # Correction B: Classify categorical status using UNROUNDED raw floating-point score
    status = classify_freshness_status(raw_decay)

    # Presentation / display value is rounded to 4 decimal places
    display_score = round(raw_decay, 4)

    return {
        "relationship_id": rel_id,
        "relationship_type": rtype,
        "policy": "DECAYING",
        "policy_category": category,
        "policy_reason": policy_reason,
        "half_life_days": half_life,
        "freshness_score": display_score,
        "measured_freshness_score": display_score,
        "raw_freshness_score": raw_decay,
        "status": status,
        "effective_observed_at": latest_iso,
        "reference_time": ref_iso,
        "age_days": round(age_days, 1),
        "ranking_policy_fallback_used": False,
        "ranking_policy_reason": None,
        "eligible_evidence_count": eligible_count,
        "quarantined_evidence_count": quarantined_count,
        "ineligible_evidence_count": ineligible_count,
        "explanation": (
            f"Decayed over {round(age_days, 1)} days with T_1/2={half_life}d: "
            f"freshness={display_score:.4f} ({status})."
        ),
    }


def compute_relationship_relevance(
    confidence_score: float,
    freshness_info: Dict[str, Any],
    apply_ranking_fallback: bool = False,
) -> Dict[str, Any]:
    """
    Calculate the operational relevance score S_rel for a relationship.
    - NOT_APPLICABLE: Bypasses freshness modifier entirely (S_rel = confidence).
    - DECAYING: Multiplies confidence by measured_freshness_score.
    - UNKNOWN_RECENCY: By default excludes freshness modifier (S_rel = confidence).
      When apply_ranking_fallback=True, applies UNKNOWN_TIMESTAMP_RANKING_POLICY_WEIGHT (0.35).
    """
    conf = float(confidence_score)
    status = freshness_info.get("status")

    if status == "NOT_APPLICABLE":
        return {
            "relevance_score": round(conf, 1),
            "confidence_score": conf,
            "ranking_modifier": 1.0,
            "policy_branch": "NOT_APPLICABLE",
            "reason": "Structural or persistent relationship; freshness decay is not applicable.",
        }

    if status in ("ACTIVE_FRESH", "AGING", "STALE", "VERY_STALE"):
        m_score = float(freshness_info.get("measured_freshness_score", 1.0))
        rel_score = conf * m_score
        return {
            "relevance_score": round(rel_score, 1),
            "confidence_score": conf,
            "ranking_modifier": round(m_score, 4),
            "policy_branch": "DECAYING",
            "reason": f"Decayed by measured freshness factor {m_score:.4f} ({status}).",
        }

    if status == "UNKNOWN_RECENCY":
        if apply_ranking_fallback:
            fallback = UNKNOWN_TIMESTAMP_RANKING_POLICY_WEIGHT
            rel_score = conf * fallback
            return {
                "relevance_score": round(rel_score, 1),
                "confidence_score": conf,
                "ranking_modifier": fallback,
                "policy_branch": "UNKNOWN_RECENCY_FALLBACK",
                "reason": f"Internal ranking fallback weight ({fallback}) applied because recency is unknown.",
            }
        else:
            return {
                "relevance_score": round(conf, 1),
                "confidence_score": conf,
                "ranking_modifier": None,
                "policy_branch": "UNKNOWN_RECENCY_EXCLUDED",
                "reason": "Recency is unknown; freshness modifier is excluded by default.",
            }

    return {
        "relevance_score": round(conf, 1),
        "confidence_score": conf,
        "ranking_modifier": 1.0,
        "policy_branch": "DEFAULT_UNMODIFIED",
        "reason": f"Unmodified confidence score (status={status}).",
    }
