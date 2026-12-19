"""
Organization Tech-Stack & Priority Intelligence Requirements (PIR) Profile
==========================================================================
Allows local workstation analysts and cyber-defense teams to register their
organization's technology stack, package dependencies, cloud providers, ASNs,
crown-jewel domains, industry sector, and PIR keywords inside SQLite.
Automatically highlights "IMPACTS YOUR STACK" across `daily-news`, `cve-watch`,
`triage`, and `sbom-scan` while staying a 100% zero-op when no profile exists.
"""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
from typing import Any, Dict, List, Optional, Sequence, Set


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean_str_list(val: Any) -> List[str]:
    if not val:
        return []
    if isinstance(val, str):
        items = [x.strip() for x in val.split(",") if x.strip()]
    elif isinstance(val, (list, tuple, set)):
        items = [str(x or "").strip() for x in val if str(x or "").strip()]
    else:
        return []
    out: List[str] = []
    seen: Set[str] = set()
    for it in items:
        low = it.lower()
        if low not in seen:
            seen.add(low)
            out.append(it)
    return out


def has_pir_table(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='org_profiles'"
    ).fetchone()
    return row is not None


def ensure_pir_table(conn: sqlite3.Connection) -> None:
    with conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS org_profiles (
                profile_name TEXT PRIMARY KEY,
                profile_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )


def save_org_profile(
    conn: sqlite3.Connection,
    profile: Dict[str, Any],
    *,
    profile_name: str = "default",
) -> Dict[str, Any]:
    """Normalize and persist an organization tech-stack & PIR profile in SQLite."""
    ensure_pir_table(conn)
    now_iso = _utc_now_iso()
    normalized = {
        "profile_name": str(profile_name or "default").strip() or "default",
        "organization": str(profile.get("organization") or "").strip(),
        "sector": str(profile.get("sector") or "").strip(),
        "regions": _clean_str_list(profile.get("regions")),
        "cloud_providers": [p.lower() for p in _clean_str_list(profile.get("cloud_providers"))],
        "tech_stack": _clean_str_list(profile.get("tech_stack")),
        "packages": _clean_str_list(profile.get("packages")),
        "crown_jewel_domains": [d.lower().lstrip(".") for d in _clean_str_list(profile.get("crown_jewel_domains"))],
        "crown_jewel_asns": [
            (a.upper() if a.upper().startswith("AS") else f"AS{a}")
            for a in _clean_str_list(profile.get("crown_jewel_asns"))
        ],
        "pir_keywords": _clean_str_list(profile.get("pir_keywords")),
        "updated_at": now_iso,
    }
    with conn:
        conn.execute(
            """
            INSERT INTO org_profiles (profile_name, profile_json, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(profile_name) DO UPDATE SET
                profile_json = excluded.profile_json,
                updated_at = excluded.updated_at
            """,
            (normalized["profile_name"], json.dumps(normalized), now_iso),
        )
    return normalized


def load_org_profile(
    conn: sqlite3.Connection,
    *,
    profile_name: str = "default",
) -> Optional[Dict[str, Any]]:
    """Load the saved organization profile, or `None` if unconfigured (safe in read-only DBs)."""
    if not has_pir_table(conn):
        return None
    row = conn.execute(
        "SELECT profile_json FROM org_profiles WHERE profile_name = ?",
        (str(profile_name or "default").strip() or "default",),
    ).fetchone()
    if not row or not row[0]:
        return None
    try:
        parsed = json.loads(str(row[0]))
        return parsed if isinstance(parsed, dict) else None
    except (json.JSONDecodeError, TypeError, ValueError):
        return None


def clear_org_profile(
    conn: sqlite3.Connection,
    *,
    profile_name: str = "default",
) -> bool:
    if not has_pir_table(conn):
        return False
    with conn:
        cur = conn.execute(
            "DELETE FROM org_profiles WHERE profile_name = ?",
            (str(profile_name or "default").strip() or "default",),
        )
        return (cur.rowcount or 0) > 0


def evaluate_pir_match(
    profile: Optional[Dict[str, Any]],
    *,
    text: str = "",
    vendor: str = "",
    product: str = "",
    packages: Sequence[str] = (),
    domains: Sequence[str] = (),
    asns: Sequence[str] = (),
    cloud_providers: Sequence[str] = (),
) -> Dict[str, Any]:
    """
    Match threat intelligence items against the configured Organization Asset / PIR Profile.
    Returns `matched`, `matched_terms`, `match_categories`, `pir_boost`, and `impact_label`.
    """
    if not isinstance(profile, dict) or not profile:
        return {
            "matched": False,
            "matched_terms": [],
            "match_categories": [],
            "pir_boost": 0.0,
            "impact_label": None,
        }

    haystack = " ".join(
        [
            str(text or ""),
            str(vendor or ""),
            str(product or ""),
            " ".join(str(p or "") for p in (packages or [])),
            " ".join(str(d or "") for d in (domains or [])),
            " ".join(str(a or "") for a in (asns or [])),
        ]
    ).lower()

    matched_terms: List[str] = []
    categories: List[str] = []

    def _add(term: str, cat: str) -> None:
        if term and term not in matched_terms:
            matched_terms.append(term)
        if cat and cat not in categories:
            categories.append(cat)

    for tech in profile.get("tech_stack") or []:
        t_low = str(tech).strip().lower()
        if len(t_low) >= 2 and t_low in haystack:
            _add(str(tech), "tech_stack")

    pkg_lows = {str(p or "").strip().lower() for p in (packages or []) if p}
    for p_prof in profile.get("packages") or []:
        pl = str(p_prof).strip().lower()
        if not pl:
            continue
        if pl in pkg_lows or any(pl == x.split(":", 1)[-1] for x in pkg_lows) or pl in haystack:
            _add(str(p_prof), "packages")

    dom_lows = [str(d or "").strip().lower().rstrip(".") for d in (domains or []) if d]
    for cj_dom in profile.get("crown_jewel_domains") or []:
        cd = str(cj_dom).strip().lower().lstrip(".")
        if not cd:
            continue
        if cd in haystack or any(d == cd or d.endswith(f".{cd}") for d in dom_lows):
            _add(cd, "crown_jewel_domains")

    asn_ups = {str(a or "").strip().upper() for a in (asns or []) if a}
    for cj_asn in profile.get("crown_jewel_asns") or []:
        ca = str(cj_asn).strip().upper()
        if ca and (ca in asn_ups or ca.lower() in haystack):
            _add(ca, "crown_jewel_asns")

    cp_lows = {str(c or "").strip().lower() for c in (cloud_providers or []) if c}
    for prof_cp in profile.get("cloud_providers") or []:
        pc = str(prof_cp).strip().lower()
        if pc and (pc in cp_lows or pc in haystack):
            _add(pc, "cloud_providers")

    sector = str(profile.get("sector") or "").strip()
    if len(sector) >= 3 and sector.lower() in haystack:
        _add(sector, "sector")

    for kw in profile.get("pir_keywords") or []:
        kl = str(kw).strip().lower()
        if len(kl) >= 3 and kl in haystack:
            _add(str(kw), "pir_keywords")

    boost = min(30.0, float(len(categories) * 12.0))
    matched = len(matched_terms) > 0
    return {
        "matched": matched,
        "matched_terms": matched_terms[:10],
        "match_categories": categories,
        "pir_boost": boost,
        "impact_label": "IMPACTS YOUR STACK" if matched else None,
    }
