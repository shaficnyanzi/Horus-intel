"""
Cloudflare Radar, Tranco Ranking, RIPEstat RPKI & Supply-Chain Blog Feeds
=========================================================================
Modularized routing-security, domain popularity, RPKI ROA validation,
and SafeDep supply-chain blog collectors extracted from `cti/threat_feeds.py`.
"""

from __future__ import annotations

import json
import sqlite3
import requests
import os
import re
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote_plus

from cti.database import CTIGraphDB
from cti.http_client import CachedHttpClient
from cti.normalizer import check_warninglist

CLOUDFLARE_RADAR_DOMAIN_RANK_URL = "https://api.cloudflare.com/client/v4/radar/ranking/domain/{domain}"
CLOUDFLARE_RADAR_ASN_URL = "https://api.cloudflare.com/client/v4/radar/entities/asns/{asn}"
CLOUDFLARE_RADAR_BGP_HIJACKS_URL = "https://api.cloudflare.com/client/v4/radar/bgp/hijacks/events"
CLOUDFLARE_RADAR_BGP_LEAKS_URL = "https://api.cloudflare.com/client/v4/radar/bgp/leaks/events"
CLOUDFLARE_URLSCANNER_SEARCH_URL = "https://api.cloudflare.com/client/v4/accounts/{account_id}/urlscanner/v2/search?q={query}"

TRANCO_DOMAIN_RANK_URL = "https://tranco-list.eu/api/ranks/domain/{domain}"
RIPESTAT_NETWORK_INFO_URL = "https://stat.ripe.net/data/network-info/data.json?resource={ip}"
RIPESTAT_RPKI_VALIDATION_URL = "https://stat.ripe.net/data/rpki-validation/data.json?resource={asn}&prefix={prefix}"


def _utc_now_iso() -> str:
    from cti.threat_feeds import _utc_now_iso as _fn
    return _fn()


def _parse_ts_iso(value: Any, fallback: Optional[str] = None) -> Optional[str]:
    from cti.threat_feeds import _parse_ts_iso as _fn
    return _fn(value, fallback=fallback)


def _is_valid_public_ipv4(ip_str: str) -> bool:
    from cti.threat_feeds import _is_valid_public_ipv4 as _fn
    return _fn(ip_str)


def ensure_extended_feed_source(db: CTIGraphDB, source_id: str) -> str:
    from cti.threat_feeds import ensure_extended_feed_source as _fn
    return _fn(db, source_id)


DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

# ---------------------------------------------------------------------------
# Pillar 5: Cloudflare Radar (Domain Ranking, ASN Context, BGP Hijacks/Leaks & URL Scanner)
# ---------------------------------------------------------------------------


def _cloudflare_radar_headers() -> Optional[Dict[str, str]]:
    """Return Bearer headers for Cloudflare Radar API when `CLOUDFLARE_API_TOKEN` or `CLOUDFLARE_RADAR_API_TOKEN` is set."""
    token = (
        os.environ.get("CLOUDFLARE_API_TOKEN", "")
        or os.environ.get("CLOUDFLARE_RADAR_API_TOKEN", "")
    ).strip()
    if not token:
        return None
    return {"Authorization": f"Bearer {token}", "Accept": "application/json"}


def _extract_asn_number(value: Any) -> Optional[int]:
    """Extract numeric ASN from formats like `'AS14061'`, `'14061'`, or `'AS14061 (DigitalOcean)'`."""
    raw = str(value or "").strip()
    if not raw:
        return None
    if raw.isdigit():
        return int(raw)
    m = re.search(r"\bAS(\d+)\b", raw, re.IGNORECASE)
    return int(m.group(1)) if m else None


def _extract_bucket_upper_bound(bucket_str: Optional[str]) -> Optional[int]:
    raw = str(bucket_str or "").strip().lower().replace(",", "").replace(" ", "")
    if not raw:
        return None
    m = re.search(r"(\d+)(k|m)?", raw)
    if not m:
        return None
    num = int(m.group(1))
    suffix = m.group(2)
    if suffix == "k":
        return num * 1000
    if suffix == "m":
        return num * 1000000
    return num


def _parse_radar_domain_rank(payload: Dict[str, Any]) -> Tuple[Optional[int], Optional[str], List[str]]:
    """Parse both `result.domain` and `result.details_0` shapes from Cloudflare Radar ranking endpoint."""
    res = payload.get("result") if isinstance(payload, dict) else None
    if not isinstance(res, dict):
        return None, None, []
    dom_obj = res.get("domain") or res.get("details_0") or {}
    if not isinstance(dom_obj, dict):
        return None, None, []

    raw_rank = dom_obj.get("rank")
    rank_val: Optional[int] = None
    if isinstance(raw_rank, (int, float)) and not isinstance(raw_rank, bool):
        rank_val = int(raw_rank)
    elif isinstance(raw_rank, str) and raw_rank.strip().isdigit():
        rank_val = int(raw_rank.strip())

    raw_bucket = dom_obj.get("bucket")
    bucket_str = str(raw_bucket).strip() if raw_bucket not in (None, "") else None
    if not bucket_str and isinstance(dom_obj.get("top_0"), dict):
        bucket_str = str(dom_obj["top_0"].get("bucket") or "").strip() or None

    cats: List[str] = []
    if dom_obj.get("categoryName"):
        cats.append(str(dom_obj["categoryName"]).strip())
    for cat in dom_obj.get("categories") or []:
        if isinstance(cat, dict) and cat.get("name"):
            cname = str(cat["name"]).strip()
            if cname and cname not in cats:
                cats.append(cname)
        elif isinstance(cat, str) and cat.strip() and cat.strip() not in cats:
            cats.append(cat.strip())
    return rank_val, bucket_str, cats[:8]


def _normalize_cf_bgp_bounds(ev: Dict[str, Any]) -> Tuple[str, Optional[str]]:
    start_iso = _parse_ts_iso(ev.get("startTime") or ev.get("start_time"), _utc_now_iso()) or _utc_now_iso()
    end_raw = ev.get("endTime") or ev.get("end_time")
    end_iso = _parse_ts_iso(end_raw, None) if end_raw else None
    if end_iso and end_iso < start_iso:
        end_iso = start_iso
    return start_iso, end_iso


def _persist_cf_bgp_events(
    db: CTIGraphDB,
    *,
    sid: str,
    hijacks: Sequence[Dict[str, Any]],
    leaks: Sequence[Dict[str, Any]],
    ref_hijacks_url: str,
    ref_leaks_url: str,
    linked_entity_id: Optional[str] = None,
    linked_entity_type: Optional[str] = None,
) -> Tuple[int, int, List[Dict[str, Any]]]:
    """
    Persist Cloudflare Radar BGP hijack & route-leak events as temporal `report` nodes
    linked via `REPORTED_IN` edges (`valid_from`..`valid_until`) to affected ASNs / entities.
    """
    hijack_count = 0
    leak_count = 0
    event_summaries: List[Dict[str, Any]] = []
    asn_hijack_notes: Dict[int, List[Dict[str, Any]]] = {}
    asn_leak_notes: Dict[int, List[Dict[str, Any]]] = {}

    def _upsert_asn_and_link(
        asn_int: int,
        rep_id: str,
        *,
        start_iso: str,
        end_iso: Optional[str],
        epistemic: str,
        snippet: str,
        ref_url: str,
        rel_attrs: Dict[str, Any],
    ) -> str:
        asn_name = f"AS{asn_int}"
        asn_ent_id, _ = db.upsert_entity(
            entity_type="infrastructure",
            canonical_name=asn_name,
            sub_type="asn-cluster",
            source_id=sid,
            observed_at=end_iso or start_iso,
            evidence_reference=ref_url,
        )
        db.upsert_relationship(
            source_id=asn_ent_id,
            relationship_type="REPORTED_IN",
            target_id=rep_id,
            evidence_source_id=sid,
            epistemic_claim=epistemic,
            evidence_snippet=snippet,
            evidence_grade=5 if epistemic == "CONFIRMED" else 4,
            observed_at=end_iso or start_iso,
            published_at=start_iso,
            source_reference=ref_url,
            valid_from=start_iso,
            valid_until=end_iso,
            relationship_attributes=rel_attrs,
        )
        return asn_ent_id

    for ev in hijacks[:50]:
        if not isinstance(ev, dict):
            continue
        hijacker = _extract_asn_number(ev.get("hijackerAsn") or ev.get("hijacker_asn"))
        if not hijacker:
            continue
        start_iso, end_iso = _normalize_cf_bgp_bounds(ev)
        ev_id = str(ev.get("id") or f"AS{hijacker}-{start_iso}").strip()
        victims = [
            v_num
            for v in (ev.get("victimAsns") or ev.get("victim_asns") or [])
            for v_num in (_extract_asn_number(v),)
            if v_num
        ][:10]
        prefixes = [str(p).strip() for p in (ev.get("prefixes") or []) if str(p).strip()][:10]
        conf_score = ev.get("confidenceScore") if ev.get("confidenceScore") is not None else ev.get("confidence_score")
        try:
            conf_num = float(conf_score) if conf_score is not None else 0.0
        except (TypeError, ValueError):
            conf_num = 0.0
        epistemic = "CONFIRMED" if conf_num >= 4 else "REPORTED"

        summary = {
            "type": "hijack",
            "id": ev_id,
            "hijacker_asn": f"AS{hijacker}",
            "victim_asns": [f"AS{v}" for v in victims],
            "prefixes": prefixes,
            "start_time": start_iso,
            "end_time": end_iso or "",
            "confidence_score": conf_num,
        }
        event_summaries.append(summary)
        asn_hijack_notes.setdefault(hijacker, []).append(summary)

        rep_name = f"Cloudflare Radar BGP Hijack {ev_id} (AS{hijacker})"
        rep_id, _ = db.upsert_entity(
            entity_type="report",
            canonical_name=rep_name,
            sub_type="telemetry-report",
            source_id=sid,
            description=(
                f"Cloudflare Radar detected BGP origin hijack by AS{hijacker} affecting prefixes "
                f"{', '.join(prefixes) or 'N/A'} (victims: {', '.join(summary['victim_asns']) or 'N/A'}, MITRE T1584.008)."
            ),
            tags=["bgp-hijack", "routing-security", "T1584.008"],
            observed_at=end_iso or start_iso,
            published_at=start_iso,
            evidence_reference=ref_hijacks_url,
            attributes=summary,
        )
        h_id = _upsert_asn_and_link(
            hijacker,
            rep_id,
            start_iso=start_iso,
            end_iso=end_iso,
            epistemic=epistemic,
            snippet=(
                f"AS{hijacker} originated BGP hijack {ev_id} for {', '.join(prefixes[:3]) or 'prefix'} "
                f"({start_iso} .. {end_iso or 'ongoing'})."
            ),
            ref_url=ref_hijacks_url,
            rel_attrs={"bgp_event_role": "hijacker", "prefixes": prefixes, "victim_asns": summary["victim_asns"]},
        )
        victim_ids: List[str] = []
        for v_num in victims:
            v_id = _upsert_asn_and_link(
                v_num,
                rep_id,
                start_iso=start_iso,
                end_iso=end_iso,
                epistemic=epistemic,
                snippet=f"AS{v_num} impacted as victim ASN in BGP hijack {ev_id} by AS{hijacker}.",
                ref_url=ref_hijacks_url,
                rel_attrs={"bgp_event_role": "victim", "hijacker_asn": f"AS{hijacker}", "prefixes": prefixes},
            )
            victim_ids.append(v_id)
        if (
            linked_entity_id
            and linked_entity_type in ("indicator", "infrastructure")
            and linked_entity_id not in ([h_id] + victim_ids)
        ):
            db.upsert_relationship(
                source_id=linked_entity_id,
                relationship_type="REPORTED_IN",
                target_id=rep_id,
                evidence_source_id=sid,
                epistemic_claim=epistemic,
                evidence_snippet=f"Entity associated with ASN involved in Cloudflare Radar BGP hijack {ev_id}.",
                evidence_grade=4,
                observed_at=end_iso or start_iso,
                published_at=start_iso,
                source_reference=ref_hijacks_url,
                valid_from=start_iso,
                valid_until=end_iso,
                relationship_attributes={"bgp_event_role": "associated_entity", "event_id": ev_id},
            )
        hijack_count += 1

    for ev in leaks[:50]:
        if not isinstance(ev, dict):
            continue
        leaker = _extract_asn_number(ev.get("leakingAsn") or ev.get("leaking_asn"))
        if not leaker:
            continue
        start_iso, end_iso = _normalize_cf_bgp_bounds(ev)
        ev_id = str(ev.get("id") or f"AS{leaker}-{start_iso}").strip()
        prefixes = [str(p).strip() for p in (ev.get("prefixes") or []) if str(p).strip()][:10]
        conf_score = ev.get("confidenceScore") if ev.get("confidenceScore") is not None else ev.get("confidence_score")
        try:
            conf_num = float(conf_score) if conf_score is not None else 0.0
        except (TypeError, ValueError):
            conf_num = 0.0
        epistemic = "CONFIRMED" if conf_num >= 4 else "REPORTED"

        summary = {
            "type": "leak",
            "id": ev_id,
            "leaking_asn": f"AS{leaker}",
            "prefixes": prefixes,
            "start_time": start_iso,
            "end_time": end_iso or "",
            "confidence_score": conf_num,
        }
        event_summaries.append(summary)
        asn_leak_notes.setdefault(leaker, []).append(summary)

        rep_name = f"Cloudflare Radar BGP Route Leak {ev_id} (AS{leaker})"
        rep_id, _ = db.upsert_entity(
            entity_type="report",
            canonical_name=rep_name,
            sub_type="telemetry-report",
            source_id=sid,
            description=(
                f"Cloudflare Radar detected BGP route leak from AS{leaker} across prefixes "
                f"{', '.join(prefixes) or 'N/A'}."
            ),
            tags=["bgp-leak", "routing-security"],
            observed_at=end_iso or start_iso,
            published_at=start_iso,
            evidence_reference=ref_leaks_url,
            attributes=summary,
        )
        l_id = _upsert_asn_and_link(
            leaker,
            rep_id,
            start_iso=start_iso,
            end_iso=end_iso,
            epistemic=epistemic,
            snippet=f"AS{leaker} originated BGP route leak {ev_id} ({start_iso} .. {end_iso or 'ongoing'}).",
            ref_url=ref_leaks_url,
            rel_attrs={"bgp_event_role": "leaker", "prefixes": prefixes},
        )
        if linked_entity_id and linked_entity_type in ("indicator", "infrastructure") and linked_entity_id != l_id:
            db.upsert_relationship(
                source_id=linked_entity_id,
                relationship_type="REPORTED_IN",
                target_id=rep_id,
                evidence_source_id=sid,
                epistemic_claim=epistemic,
                evidence_snippet=f"Entity associated with ASN involved in Cloudflare Radar BGP leak {ev_id}.",
                evidence_grade=4,
                observed_at=end_iso or start_iso,
                published_at=start_iso,
                source_reference=ref_leaks_url,
                valid_from=start_iso,
                valid_until=end_iso,
                relationship_attributes={"bgp_event_role": "associated_entity", "event_id": ev_id},
            )
        leak_count += 1

    # Annotate ASN infrastructure nodes with aggregate routing event counts & compact event metadata
    for asn_int in set(asn_hijack_notes) | set(asn_leak_notes):
        h_list = asn_hijack_notes.get(asn_int, [])
        l_list = asn_leak_notes.get(asn_int, [])
        db.upsert_entity(
            entity_type="infrastructure",
            canonical_name=f"AS{asn_int}",
            sub_type="asn-cluster",
            source_id=sid,
            attributes={
                "radar_asn": f"AS{asn_int}",
                "radar_asn_bgp_hijack_count": len(h_list),
                "radar_asn_bgp_leak_count": len(l_list),
                "radar_asn_bgp_events": (h_list + l_list)[:10],
            },
        )

    return hijack_count, leak_count, event_summaries


def sync_cloudflare_radar_bgp_events(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    date_range: str = "7d",
    per_page: int = 50,
    ttl_seconds: int = 3600,
    force_refresh: bool = False,
) -> Dict[str, Any]:
    """
    Sync recent BGP hijacks and route leaks from Cloudflare Radar Security Telemetry.
    Skips cleanly when `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_RADAR_API_TOKEN` is unset.
    """
    headers = _cloudflare_radar_headers()
    if headers is None:
        return {
            "source": "cloudflare-radar",
            "status": "SKIPPED_NO_TOKEN",
            "ingested": 0,
            "hijacks": 0,
            "leaks": 0,
            "error": None,
        }

    h_url = f"{CLOUDFLARE_RADAR_BGP_HIJACKS_URL}?dateRange={quote_plus(date_range)}&per_page={int(per_page)}"
    l_url = f"{CLOUDFLARE_RADAR_BGP_LEAKS_URL}?dateRange={quote_plus(date_range)}&per_page={int(per_page)}"

    hijacks: List[Dict[str, Any]] = []
    leaks: List[Dict[str, Any]] = []
    errors: List[str] = []

    h_status, h_body, _ = http.get_cached_or_fetch(
        h_url, headers=headers, ttl_seconds=ttl_seconds, force_refresh=force_refresh, source_id="cloudflare-radar"
    )
    if h_status == 200 and h_body:
        h_json = json.loads(h_body)
        if h_json.get("success", True):
            hijacks = ((h_json.get("result") or {}).get("events") or [])
    elif h_status not in (200, 404):
        errors.append(f"hijacks HTTP {h_status}")

    l_status, l_body, _ = http.get_cached_or_fetch(
        l_url, headers=headers, ttl_seconds=ttl_seconds, force_refresh=force_refresh, source_id="cloudflare-radar"
    )
    if l_status == 200 and l_body:
        l_json = json.loads(l_body)
        if l_json.get("success", True):
            leaks = ((l_json.get("result") or {}).get("events") or [])
    elif l_status not in (200, 404):
        errors.append(f"leaks HTTP {l_status}")

    if not hijacks and not leaks:
        return {
            "source": "cloudflare-radar",
            "status": "ERROR" if errors else "OK",
            "ingested": 0,
            "hijacks": 0,
            "leaks": 0,
            "error": "; ".join(errors) if errors else None,
        }

    sid = ensure_extended_feed_source(db, "cloudflare-radar")
    h_cnt, l_cnt, _ = _persist_cf_bgp_events(
        db,
        sid=sid,
        hijacks=hijacks,
        leaks=leaks,
        ref_hijacks_url=h_url,
        ref_leaks_url=l_url,
    )
    return {
        "source": "cloudflare-radar",
        "status": "OK" if not errors else "PARTIAL",
        "ingested": h_cnt + l_cnt,
        "hijacks": h_cnt,
        "leaks": l_cnt,
        "error": "; ".join(errors) if errors else None,
    }


_MULTI_PART_TLDS: FrozenSet[str] = frozenset({
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au",
    "co.jp", "ne.jp", "or.jp", "com.br", "co.nz", "co.za",
})


def _read_indicator_attrs(db: CTIGraphDB, canonical_name: str) -> Dict[str, Any]:
    """Read parsed attributes dict from stored indicator entity."""
    ent_row = db.find_entity(canonical_name, entity_type="indicator")
    raw_attrs_json = (ent_row or {}).get("attributes_json")
    if isinstance(raw_attrs_json, str) and raw_attrs_json.strip():
        try:
            parsed = json.loads(raw_attrs_json)
            return parsed if isinstance(parsed, dict) else {}
        except (json.JSONDecodeError, TypeError, ValueError):
            return {}
    raw = (ent_row or {}).get("attributes")
    return raw if isinstance(raw, dict) else {}


def _update_linked_asn_infra_attrs(
    db: CTIGraphDB,
    indicator_id: str,
    asn_num: int,
    *,
    sid: str,
    ref_url: str,
    attrs: Dict[str, Any],
) -> None:
    """Propagate ASN/RPKI telemetry onto any linked `HOSTED_ON` `AS<num>` infrastructure node."""
    row_targets = db.conn.execute(
        """
        SELECT e.canonical_name FROM relationships r
        JOIN entities e ON e.id = r.target_id
        WHERE r.source_id = ? AND r.relationship_type = 'HOSTED_ON'
          AND e.entity_type = 'infrastructure'
        """,
        (indicator_id,),
    ).fetchall()
    for rt in row_targets:
        if _extract_asn_number(rt[0]) == asn_num:
            db.upsert_entity(
                entity_type="infrastructure",
                canonical_name=rt[0],
                source_id=sid,
                observed_at=_utc_now_iso(),
                evidence_reference=ref_url,
                attributes=attrs,
            )


def _extract_tranco_apex(host_domain: str) -> Optional[str]:
    parts = [p for p in host_domain.lower().strip(".").split(".") if p]
    if len(parts) < 3:
        return None
    last2 = f"{parts[-2]}.{parts[-1]}"
    if last2 in _MULTI_PART_TLDS:
        return f"{parts[-3]}.{last2}" if len(parts) >= 4 else None
    return last2


def enrich_domain_tranco_ranking(
    db: CTIGraphDB,
    http: CachedHttpClient,
    canonical_name: str,
    host_domain: str,
    notes: List[str],
) -> None:
    """
    Keyless fallback domain popularity lookup via Tranco (`tranco-list.eu/api/ranks/domain/`).
    Flags Top-100k domains (`HIGH_POPULARITY_SHARED_OR_BENIGN`) and unranked domains
    (`UNRANKED_LONGTAIL_OR_NEW`) without requiring any Cloudflare account or API key.
    """
    if not host_domain or not DOMAIN_RE.fullmatch(host_domain) or host_domain.endswith((".local", ".internal", ".localhost")):
        return

    try:
        rank_url = TRANCO_DOMAIN_RANK_URL.format(domain=quote_plus(host_domain))
        st, body, _ = http.get_cached_or_fetch(
            rank_url,
            headers={"Accept": "application/json"},
            ttl_seconds=24 * 3600,
            source_id="tranco-ranking",
        )
        ranks_list: List[Dict[str, Any]] = []
        if st == 200 and body:
            ranks_list = list((json.loads(body) or {}).get("ranks") or [])

        queried_domain = host_domain
        if (st == 404 or not ranks_list) and (apex := _extract_tranco_apex(host_domain)):
            apex_url = TRANCO_DOMAIN_RANK_URL.format(domain=quote_plus(apex))
            st2, body2, _ = http.get_cached_or_fetch(
                apex_url,
                headers={"Accept": "application/json"},
                ttl_seconds=24 * 3600,
                source_id="tranco-ranking",
            )
            if st2 == 200 and body2:
                apex_ranks = list((json.loads(body2) or {}).get("ranks") or [])
                if apex_ranks:
                    ranks_list = apex_ranks
                    rank_url = apex_url
                    queried_domain = apex
                    st = st2

        if st not in (200, 404) and not ranks_list:
            return

        best_rank: Optional[int] = None
        best_date: str = ""
        valid_entries = [r for r in ranks_list if isinstance(r, dict) and r.get("rank") is not None]
        if valid_entries:
            valid_entries.sort(key=lambda r: str(r.get("date") or ""), reverse=True)
            top_entry = valid_entries[0]
            try:
                best_rank = int(top_entry["rank"])
                best_date = str(top_entry.get("date") or "").strip()
            except (TypeError, ValueError):
                best_rank = None

        sid = ensure_extended_feed_source(db, "tranco-ranking")
        if best_rank is not None and best_rank <= 100000:
            fp_mode = "HIGH_POPULARITY_SHARED_OR_BENIGN"
            benign = True
        elif best_rank is not None:
            fp_mode = "RANKED_MEDIUM_POPULARITY"
            benign = False
        else:
            fp_mode = "UNRANKED_LONGTAIL_OR_NEW"
            benign = False

        attrs: Dict[str, Any] = {
            "tranco_domain_ranked": best_rank is not None,
            "domain_rank_source": "tranco",
            "radar_domain_ranked": best_rank is not None,
            "radar_fp_suppression": fp_mode,
        }
        if best_rank is not None:
            attrs["tranco_domain_rank"] = best_rank
            attrs["radar_domain_rank"] = best_rank
            attrs["tranco_queried_domain"] = queried_domain
        if best_date:
            attrs["tranco_rank_date"] = best_date

        db.upsert_entity(
            entity_type="indicator",
            canonical_name=canonical_name,
            source_id=sid,
            observed_at=_utc_now_iso(),
            evidence_reference=rank_url,
            attributes=attrs,
            is_benign_claim=benign,
        )
        notes.append(
            f"Enriched {host_domain} via Tranco Ranking "
            f"(ranked={best_rank is not None}, rank={best_rank or 'unranked'}, queried={queried_domain})"
        )
    except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        notes.append(f"Tranco domain ranking skipped: {exc}")


def enrich_ip_ripestat_rpki(
    db: CTIGraphDB,
    http: CachedHttpClient,
    indicator_id: str,
    canonical_name: str,
    host_ip: str,
    notes: List[str],
) -> None:
    """
    Keyless RPKI ROA route validation via RIPEstat (`network-info` + `rpki-validation`).
    Detects unauthorized BGP announcements (`invalid_asn`, `invalid_length`) without any API key.
    """
    if not _is_valid_public_ipv4(host_ip) or check_warninglist(host_ip, "ipv4-addr"):
        return

    try:
        ent_attrs = _read_indicator_attrs(db, canonical_name)
        asn_num = _extract_asn_number(ent_attrs.get("bgp_asn") or ent_attrs.get("asn"))
        prefix = str(ent_attrs.get("bgp_prefix") or "").strip()

        if not asn_num or not prefix:
            net_url = RIPESTAT_NETWORK_INFO_URL.format(ip=host_ip)
            n_st, n_body, _ = http.get_cached_or_fetch(
                net_url,
                headers={"Accept": "application/json"},
                ttl_seconds=7 * 86400,
                source_id="ripestat-rpki",
            )
            if n_st == 200 and n_body:
                ndata = (json.loads(n_body) or {}).get("data") or {}
                if not asn_num:
                    asns = ndata.get("asns") or []
                    if asns:
                        asn_num = _extract_asn_number(asns[0])
                if not prefix:
                    prefix = str(ndata.get("prefix") or "").strip()

        if not asn_num or not prefix:
            return

        rpki_url = RIPESTAT_RPKI_VALIDATION_URL.format(asn=asn_num, prefix=quote_plus(prefix))
        r_st, r_body, _ = http.get_cached_or_fetch(
            rpki_url,
            headers={"Accept": "application/json"},
            ttl_seconds=6 * 3600,
            source_id="ripestat-rpki",
        )
        if r_st != 200 or not r_body:
            return

        rdata = (json.loads(r_body) or {}).get("data") or {}
        rpki_status = str(rdata.get("status") or "").strip().lower()
        if not rpki_status:
            return

        roas_raw = rdata.get("validating_roas") or []
        roas_compact = [
            {
                k: r.get(k)
                for k in ("origin", "prefix", "max_length", "validity")
                if r.get(k) is not None
            }
            for r in roas_raw[:5]
            if isinstance(r, dict)
        ]
        is_invalid = rpki_status.startswith("invalid")
        sid = ensure_extended_feed_source(db, "ripestat-rpki")
        attrs: Dict[str, Any] = {
            "rpki_status": rpki_status,
            "rpki_prefix": prefix,
            "rpki_asn": f"AS{asn_num}",
            "rpki_is_invalid": is_invalid,
            "rpki_validating_roas": roas_compact,
        }
        if not ent_attrs.get("bgp_asn"):
            attrs["bgp_asn"] = f"AS{asn_num}"
        if not ent_attrs.get("bgp_prefix"):
            attrs["bgp_prefix"] = prefix

        now_iso = _utc_now_iso()
        db.upsert_entity(
            entity_type="indicator",
            canonical_name=canonical_name,
            source_id=sid,
            observed_at=now_iso,
            evidence_reference=rpki_url,
            attributes=attrs,
        )
        _update_linked_asn_infra_attrs(
            db,
            indicator_id,
            asn_num,
            sid=sid,
            ref_url=rpki_url,
            attrs=attrs,
        )

        if is_invalid:
            rep_name = f"RIPEstat RPKI Invalid Route (AS{asn_num} -> {prefix})"
            rep_id, _ = db.upsert_entity(
                entity_type="report",
                canonical_name=rep_name,
                sub_type="telemetry-report",
                source_id=sid,
                description=(
                    f"RIPEstat RPKI validation reported '{rpki_status}' for AS{asn_num} "
                    f"announcing {prefix} (MITRE T1584.008 potential BGP hijack / unauthorized origin)."
                ),
                tags=["rpki-invalid", "bgp-hijack", "routing-security", "T1584.008"],
                observed_at=now_iso,
                published_at=now_iso,
                evidence_reference=rpki_url,
                attributes=attrs,
            )
            db.upsert_relationship(
                source_id=indicator_id,
                relationship_type="REPORTED_IN",
                target_id=rep_id,
                evidence_source_id=sid,
                epistemic_claim="CONFIRMED",
                evidence_snippet=f"RIPEstat RPKI check for {host_ip} ({prefix} / AS{asn_num}) returned status '{rpki_status}'.",
                evidence_grade=5,
                observed_at=now_iso,
                published_at=now_iso,
                source_reference=rpki_url,
                relationship_attributes={"rpki_status": rpki_status, "rpki_prefix": prefix, "rpki_asn": f"AS{asn_num}"},
            )

        notes.append(
            f"Enriched {host_ip} via RIPEstat RPKI (AS{asn_num}, prefix={prefix}, status={rpki_status})"
        )
    except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        notes.append(f"RIPEstat RPKI validation skipped: {exc}")


def enrich_asn_cloudflare_radar(
    db: CTIGraphDB,
    http: CachedHttpClient,
    target_entity_id: str,
    canonical_name: str,
    asn_num: int,
    notes: List[str],
    *,
    entity_type: str = "infrastructure",
) -> Dict[str, Any]:
    """
    Query Cloudflare Radar ASN metadata (`/radar/entities/asns/{asn}`) and recent
    BGP hijacks/leaks (`involvedAsn={asn}`), updating the target entity and linked AS node.
    """
    headers = _cloudflare_radar_headers()
    if headers is None or asn_num <= 0:
        return {}

    sid = ensure_extended_feed_source(db, "cloudflare-radar")
    attrs: Dict[str, Any] = {"radar_asn": f"AS{asn_num}"}
    asn_url = CLOUDFLARE_RADAR_ASN_URL.format(asn=asn_num)
    try:
        st, body, _ = http.get_cached_or_fetch(
            asn_url, headers=headers, ttl_seconds=7 * 86400, source_id="cloudflare-radar"
        )
        if st == 200 and body:
            payload = json.loads(body)
            asn_obj = (payload.get("result") or {}).get("asn") or {}
            if isinstance(asn_obj, dict) and asn_obj:
                if asn_obj.get("orgName"):
                    attrs["radar_asn_org"] = str(asn_obj["orgName"]).strip()
                if asn_obj.get("country"):
                    attrs["radar_asn_country"] = str(asn_obj["country"]).strip()
                if asn_obj.get("category"):
                    attrs["radar_asn_category"] = str(asn_obj["category"]).strip()
                if asn_obj.get("estimatedUsers") is not None:
                    attrs["radar_asn_estimated_users"] = asn_obj["estimatedUsers"]
                if asn_obj.get("confidenceLevel") is not None:
                    attrs["radar_asn_confidence"] = asn_obj["confidenceLevel"]
    except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        notes.append(f"Cloudflare Radar ASN lookup skipped: {exc}")

    h_url = f"{CLOUDFLARE_RADAR_BGP_HIJACKS_URL}?involvedAsn={asn_num}&dateRange=30d&per_page=10"
    l_url = f"{CLOUDFLARE_RADAR_BGP_LEAKS_URL}?involvedAsn={asn_num}&dateRange=30d&per_page=10"
    hijacks: List[Dict[str, Any]] = []
    leaks: List[Dict[str, Any]] = []
    try:
        h_st, h_body, _ = http.get_cached_or_fetch(h_url, headers=headers, ttl_seconds=6 * 3600, source_id="cloudflare-radar")
        if h_st == 200 and h_body:
            hijacks = ((json.loads(h_body).get("result") or {}).get("events") or [])
    except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        notes.append(f"Cloudflare Radar BGP hijack check skipped: {exc}")

    try:
        l_st, l_body, _ = http.get_cached_or_fetch(l_url, headers=headers, ttl_seconds=6 * 3600, source_id="cloudflare-radar")
        if l_st == 200 and l_body:
            leaks = ((json.loads(l_body).get("result") or {}).get("events") or [])
    except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        notes.append(f"Cloudflare Radar BGP leak check skipped: {exc}")

    h_cnt, l_cnt, summaries = _persist_cf_bgp_events(
        db,
        sid=sid,
        hijacks=hijacks,
        leaks=leaks,
        ref_hijacks_url=h_url,
        ref_leaks_url=l_url,
        linked_entity_id=target_entity_id,
        linked_entity_type=entity_type,
    )
    attrs["radar_asn_bgp_hijack_count"] = h_cnt
    attrs["radar_asn_bgp_leak_count"] = l_cnt
    if summaries:
        attrs["radar_asn_bgp_events"] = summaries[:10]

    if len(attrs) > 1:
        db.upsert_entity(
            entity_type=entity_type,
            canonical_name=canonical_name,
            source_id=sid,
            observed_at=_utc_now_iso(),
            evidence_reference=asn_url,
            attributes=attrs,
        )
        # Also enrich any existing linked `AS<num>` infrastructure node (e.g. created by BGPView)
        if entity_type == "indicator":
            _update_linked_asn_infra_attrs(
                db,
                target_entity_id,
                asn_num,
                sid=sid,
                ref_url=asn_url,
                attrs=attrs,
            )
        notes.append(
            f"Enriched AS{asn_num} via Cloudflare Radar "
            f"(category={attrs.get('radar_asn_category', 'unknown')}, hijacks={h_cnt}, leaks={l_cnt})"
        )
    return attrs


def enrich_indicator_cloudflare_radar(
    db: CTIGraphDB,
    http: CachedHttpClient,
    indicator_id: str,
    canonical_name: str,
    host_ip: str,
    host_domain: str,
    notes: List[str],
) -> None:
    """
    Enrich public indicators using Cloudflare Radar (`CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_RADAR_API_TOKEN`)
    and optional Cloudflare URL Scanner (`CLOUDFLARE_ACCOUNT_ID`), falling back automatically to keyless
    Tranco domain ranking and RIPEstat RPKI validation when no Cloudflare token is configured.
    """
    headers = _cloudflare_radar_headers()
    if headers is None:
        if host_domain:
            enrich_domain_tranco_ranking(db, http, canonical_name, host_domain, notes)
        if host_ip:
            enrich_ip_ripestat_rpki(db, http, indicator_id, canonical_name, host_ip, notes)
        return

    # 1. Domain Popularity Ranking & False-Positive Suppression
    if host_domain and DOMAIN_RE.fullmatch(host_domain) and not host_domain.endswith((".local", ".internal", ".localhost")):
        try:
            rank_url = CLOUDFLARE_RADAR_DOMAIN_RANK_URL.format(domain=quote_plus(host_domain))
            st, body, _ = http.get_cached_or_fetch(
                rank_url, headers=headers, ttl_seconds=24 * 3600, source_id="cloudflare-radar"
            )
            if st in (200, 404):
                sid = ensure_extended_feed_source(db, "cloudflare-radar")
                rank_val: Optional[int] = None
                bucket_str: Optional[str] = None
                cats: List[str] = []
                if st == 200 and body:
                    rank_val, bucket_str, cats = _parse_radar_domain_rank(json.loads(body))
                bucket_bound = _extract_bucket_upper_bound(bucket_str)
                is_top_ranked = (rank_val is not None and rank_val <= 100000) or (
                    bucket_bound is not None and bucket_bound <= 100000
                )
                ranked_flag = bool(rank_val is not None or bucket_str is not None)
                attrs: Dict[str, Any] = {
                    "radar_domain_ranked": ranked_flag,
                    "domain_rank_source": "cloudflare-radar",
                    "radar_fp_suppression": (
                        "HIGH_POPULARITY_SHARED_OR_BENIGN"
                        if is_top_ranked
                        else "UNRANKED_LONGTAIL_OR_NEW"
                    ),
                }
                if rank_val is not None:
                    attrs["radar_domain_rank"] = rank_val
                if bucket_str:
                    attrs["radar_domain_bucket"] = bucket_str
                if cats:
                    attrs["radar_domain_categories"] = cats
                db.upsert_entity(
                    entity_type="indicator",
                    canonical_name=canonical_name,
                    source_id=sid,
                    observed_at=_utc_now_iso(),
                    evidence_reference=rank_url,
                    attributes=attrs,
                    is_benign_claim=is_top_ranked,
                )
                notes.append(
                    f"Enriched {host_domain} via Cloudflare Radar Ranking "
                    f"(ranked={ranked_flag}, rank={rank_val or bucket_str or 'unranked'})"
                )
        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            notes.append(f"Cloudflare Radar domain ranking skipped: {exc}")

    # 2. ASN Metadata, BGP Hijack/Leak Check & Complementary Keyless RPKI Validation
    if host_ip and _is_valid_public_ipv4(host_ip) and not check_warninglist(host_ip, "ipv4-addr"):
        ent_attrs = _read_indicator_attrs(db, canonical_name)
        asn_num = _extract_asn_number(ent_attrs.get("bgp_asn") or ent_attrs.get("asn"))
        if asn_num:
            enrich_asn_cloudflare_radar(
                db, http, indicator_id, canonical_name, asn_num, notes, entity_type="indicator"
            )
        enrich_ip_ripestat_rpki(db, http, indicator_id, canonical_name, host_ip, notes)

    # 3. Optional Cloudflare URL Scanner when CLOUDFLARE_ACCOUNT_ID is configured
    acct_id = os.environ.get("CLOUDFLARE_ACCOUNT_ID", "").strip()
    scan_q = f"page.domain:{host_domain}" if host_domain else (f"page.ip:{host_ip}" if host_ip else "")
    if acct_id and scan_q:
        try:
            us_url = CLOUDFLARE_URLSCANNER_SEARCH_URL.format(
                account_id=quote_plus(acct_id), query=quote_plus(scan_q)
            )
            st, body, _ = http.get_cached_or_fetch(
                us_url, headers=headers, ttl_seconds=24 * 3600, source_id="cloudflare-urlscanner"
            )
            if st == 200 and body:
                res_obj = (json.loads(body) or {}).get("result") or {}
                tasks = res_obj.get("tasks") or res_obj.get("results") or []
                if tasks:
                    sid = ensure_extended_feed_source(db, "cloudflare-urlscanner")
                    malicious_cnt = 0
                    verdict_labels: Set[str] = set()
                    discovered_ips: Set[str] = set()
                    for item in tasks[:10]:
                        if not isinstance(item, dict):
                            continue
                        page = item.get("page") if isinstance(item.get("page"), dict) else {}
                        verdicts = item.get("verdicts") if isinstance(item.get("verdicts"), dict) else {}
                        overall = verdicts.get("overall") if isinstance(verdicts.get("overall"), dict) else verdicts
                        is_mal = bool(overall.get("malicious") or item.get("malicious"))
                        if is_mal:
                            malicious_cnt += 1
                            verdict_labels.add("malicious")
                        for cat in overall.get("categories") or []:
                            if cat:
                                verdict_labels.add(str(cat))
                        for ip_cand in [page.get("ip")] + list(item.get("ips") or []):
                            ip_s = str(ip_cand or "").strip()
                            if _is_valid_public_ipv4(ip_s) and not check_warninglist(ip_s, "ipv4-addr"):
                                discovered_ips.add(ip_s)
                    db.upsert_entity(
                        entity_type="indicator",
                        canonical_name=canonical_name,
                        source_id=sid,
                        observed_at=_utc_now_iso(),
                        evidence_reference=us_url,
                        attributes={
                            "cf_urlscanner_scans": len(tasks),
                            "cf_urlscanner_malicious": malicious_cnt,
                            "cf_urlscanner_verdicts": sorted(verdict_labels)[:10],
                        },
                    )
                    for disc_ip in sorted(discovered_ips)[:10]:
                        ip_ent_id, _ = db.upsert_entity(
                            entity_type="indicator",
                            canonical_name=disc_ip,
                            sub_type="ipv4-addr",
                            source_id=sid,
                            observed_at=_utc_now_iso(),
                            evidence_reference=us_url,
                        )
                        if ip_ent_id != indicator_id:
                            db.upsert_relationship(
                                source_id=indicator_id,
                                relationship_type="COMMUNICATES_WITH",
                                target_id=ip_ent_id,
                                evidence_source_id=sid,
                                epistemic_claim="REPORTED",
                                evidence_snippet=f"Cloudflare URL Scanner observed {canonical_name} connecting to {disc_ip}.",
                                evidence_grade=4,
                                observed_at=_utc_now_iso(),
                                source_reference=us_url,
                            )
                    notes.append(
                        f"Enriched {host_domain or host_ip} via Cloudflare URL Scanner "
                        f"({len(tasks)} scan(s), malicious={malicious_cnt}, ips={len(discovered_ips)})"
                    )
        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            notes.append(f"Cloudflare URL Scanner lookup skipped: {exc}")


# ---------------------------------------------------------------------------
# Unified Extended Feed Orchestration & Multi-Feed Overlap Summary
# ---------------------------------------------------------------------------


def sync_safedep_blog_feed(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    ttl_seconds: int = 3600,
    force_refresh: bool = False,
) -> Dict[str, Any]:
    """Synchronize SafeDep Security Research RSS (`safedep.io/rss.xml`) for supply-chain advisories."""
    from cti.collectors import MultiSourceCollector

    col = MultiSourceCollector(db, http)
    new_reports, notes = col.sync_extended_research_feeds(
        only_sources=["safedep-rss"],
        force_refresh=force_refresh,
    )
    return {
        "source": "safedep-rss",
        "status": "OK" if not notes else "PARTIAL",
        "ingested": new_reports,
        "error": "; ".join(notes) if notes else None,
    }


