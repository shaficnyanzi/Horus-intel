"""
Daily Threat Enrichment, Anti-Repetition Editorial Ledger & Local LLM News Publisher
====================================================================================
Enriches fresh unseen CTI entities on a daily cadence, clusters cross-source signals
into unified story candidates, suppresses exact & semantically similar repeats against a
persistent SQLite publication ledger (unless material deltas occur), and uses the local
private Ollama LLM to select the #1 story and draft a publication-ready Markdown article.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import requests
import re
import sqlite3
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from cti.collectors import MultiSourceCollector, summarize_agentic_tool_monitoring
from cti.cve_intel import (
    build_cve_briefing,
    fetch_cve_detail_record,
    load_local_cve_detail,
    parse_cvss_vector,
)
from cti.database import CTIGraphDB
from cti.llm_analyst import (
    draft_cve_analysis_with_llm,
    draft_news_article_with_llm,
    select_news_story_with_llm,
)
from cti.scoring import parse_and_validate_timestamp

_CVE_RE = re.compile(r"\bcve-\d{4}-\d{4,7}\b", re.IGNORECASE)
_MITRE_RE = re.compile(r"\bt\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9._-]{1,}")

_TOPIC_STOPWORDS: Set[str] = {
    "a", "about", "across", "active", "actively", "added", "adds", "advisory", "advisories",
    "after", "against", "all", "allows", "also", "an", "and", "another", "are", "around",
    "as", "at", "attack", "attacks", "based", "be", "been", "before", "being", "between",
    "both", "brief", "by", "campaign", "campaigns", "can", "cloud", "code", "compromise",
    "concerning", "critical", "currently", "cyber", "cybersecurity", "daily", "data",
    "detected", "disclosure", "disclosures", "discovered", "due", "during", "early",
    "emerging", "enables", "enterprise", "evidence", "execution", "exploit", "exploited",
    "exploiting", "exploits", "expose", "exposed", "feeding", "feeds", "findings", "flaw",
    "flaws", "for", "found", "from", "guidance", "has", "have", "high", "how", "identified",
    "impact", "impacting", "in", "incident", "includes", "including", "indicators", "into",
    "involving", "is", "issue", "issues", "it", "its", "known", "latest", "linked", "live",
    "local", "major", "malicious", "malware", "mitigation", "more", "most", "multiple",
    "new", "newly", "news", "not", "now", "observed", "of", "on", "one", "ongoing", "only",
    "or", "other", "our", "out", "over", "overview", "potential", "previously", "published",
    "recent", "recently", "related", "remote", "report", "reported", "reports", "research",
    "researchers", "risk", "risks", "running", "security", "seen", "several", "severe",
    "severity", "shared", "shows", "similar", "some", "source", "sources", "such", "target",
    "targeted", "targeting", "targets", "technical", "telemetry", "than", "that", "the",
    "their", "them", "these", "they", "this", "those", "threat", "threats", "through",
    "to", "today", "tool", "tools", "tracked", "tracker", "tracking", "trends", "two",
    "under", "unauthenticated", "unknown", "update", "updated", "updates", "used", "using",
    "via", "vulnerabilities", "vulnerability", "vulnerable", "warning", "was", "weekly",
    "were", "what", "when", "where", "which", "while", "who", "why", "wild", "with",
    "within", "without", "workloads",
}


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _utc_now_iso() -> str:
    return _utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_json_loads(raw: Any, default: Any) -> Any:
    if raw is None or raw == "":
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        parsed = json.loads(str(raw))
        return parsed if parsed is not None else default
    except (json.JSONDecodeError, TypeError, ValueError):
        return default


def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (table_name,),
    ).fetchone()
    return row is not None


def _parse_ts_dt(raw: Any) -> Optional[dt.datetime]:
    s = str(raw or "").strip()
    if not s:
        return None
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        s = f"{s}T00:00:00Z"
    info = parse_and_validate_timestamp(s)
    if info.get("is_valid") and info.get("normalized_utc"):
        norm = str(info["normalized_utc"])
        try:
            return dt.datetime.fromisoformat(norm.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def _ts_is_recent(raw: Any, cutoff_dt: Optional[dt.datetime]) -> bool:
    if cutoff_dt is None:
        return True
    parsed = _parse_ts_dt(raw)
    if parsed is None:
        return False
    return parsed >= cutoff_dt


def ensure_news_tables(conn: sqlite3.Connection) -> None:
    """Lazily create persistent daily news publication & anti-repetition ledger tables."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS published_news_editions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            edition_date TEXT NOT NULL,
            created_at TEXT NOT NULL,
            headline TEXT NOT NULL,
            lead_story_key TEXT NOT NULL,
            category TEXT NOT NULL,
            editorial_angle TEXT DEFAULT '',
            selection_rationale TEXT DEFAULT '',
            llm_provider TEXT DEFAULT '',
            llm_model TEXT DEFAULT '',
            local_private INTEGER NOT NULL DEFAULT 1,
            markdown_body TEXT NOT NULL,
            story_metadata_json TEXT NOT NULL DEFAULT '{}'
        );

        CREATE TABLE IF NOT EXISTS published_story_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            edition_id INTEGER NOT NULL REFERENCES published_news_editions(id) ON DELETE CASCADE,
            item_key TEXT NOT NULL,
            item_type TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'lead',
            title TEXT NOT NULL,
            url_hash TEXT DEFAULT '',
            cve_id TEXT DEFAULT '',
            topic_tokens_json TEXT NOT NULL DEFAULT '[]',
            snapshot_metrics_json TEXT NOT NULL DEFAULT '{}',
            published_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_news_editions_date ON published_news_editions(edition_date);
        CREATE INDEX IF NOT EXISTS idx_news_items_key ON published_story_items(item_key);
        CREATE INDEX IF NOT EXISTS idx_news_items_cve ON published_story_items(cve_id);
        CREATE INDEX IF NOT EXISTS idx_news_items_urlhash ON published_story_items(url_hash);
        CREATE INDEX IF NOT EXISTS idx_news_items_pub ON published_story_items(published_at);
        """
    )
    conn.commit()


def extract_topic_tokens(text: str, extra_terms: Sequence[str] = ()) -> List[str]:
    """
    Extract normalized, deduplicated domain topic tokens for similarity & deduplication.
    Preserves CVE IDs, MITRE ATT&CK technique IDs, vendor/product names, and actor/tool names.
    """
    combined = " ".join([str(text or ""), *(str(t or "") for t in (extra_terms or []))])
    lower = combined.lower()
    seen: Set[str] = set()
    ordered: List[str] = []

    def _add(tok: str) -> None:
        clean = tok.strip("._-")
        if not clean or clean in seen:
            return
        seen.add(clean)
        ordered.append(clean)

    for m in _CVE_RE.findall(lower):
        _add(m)
    for m in _MITRE_RE.findall(lower):
        _add(m)

    for raw_tok in _TOKEN_RE.findall(lower):
        # Split hyphenated multi-words while keeping alphanumeric core tokens
        parts = [raw_tok] + ([p for p in raw_tok.split("-") if len(p) >= 2] if "-" in raw_tok else [])
        for part in parts:
            t = part.strip("._-")
            if len(t) < 2 or t.isdigit() or t in _TOPIC_STOPWORDS:
                continue
            _add(t)

    return ordered


def compute_topic_similarity(
    tokens_a: Sequence[str],
    tokens_b: Sequence[str],
) -> Dict[str, float]:
    """Compute Jaccard similarity, Szymkiewicz-Simpson overlap coefficient, and shared token count."""
    set_a = {str(t).lower() for t in tokens_a if str(t).strip()}
    set_b = {str(t).lower() for t in tokens_b if str(t).strip()}
    if not set_a or not set_b:
        return {"jaccard": 0.0, "overlap": 0.0, "shared_count": 0}
    shared = len(set_a & set_b)
    union = len(set_a | set_b)
    min_len = min(len(set_a), len(set_b))
    return {
        "jaccard": round(shared / union, 4) if union else 0.0,
        "overlap": round(shared / min_len, 4) if min_len else 0.0,
        "shared_count": shared,
    }


def is_similar_topic(tokens_a: Sequence[str], tokens_b: Sequence[str]) -> bool:
    """True when two stories share substantial non-stopword domain terms (topic/entity overlap)."""
    sim = compute_topic_similarity(tokens_a, tokens_b)
    return bool(
        (sim["shared_count"] >= 3 and (sim["jaccard"] >= 0.45 or sim["overlap"] >= 0.65))
        or sim["shared_count"] >= 5
    )


def check_material_delta(
    prev_metrics: Dict[str, Any],
    cur_metrics: Dict[str, Any],
) -> Optional[str]:
    """
    Determine whether a previously covered CVE or live rolling feed has experienced a material
    real-world escalation warranting a follow-up news update instead of suppression.
    """
    prev = prev_metrics or {}
    cur = cur_metrics or {}
    reasons: List[str] = []

    if not prev.get("in_cisa_kev") and bool(cur.get("in_cisa_kev")):
        reasons.append("Newly added to CISA Known Exploited Vulnerabilities (KEV)")

    if (not prev.get("poc_available") and bool(cur.get("poc_available"))) or (
        not prev.get("nuclei_template_present") and bool(cur.get("nuclei_template_present"))
    ):
        reasons.append("Weaponized exploit PoC or Nuclei template newly published")

    prev_epss = float(prev.get("epss_score") or 0.0)
    cur_epss = float(cur.get("epss_score") or 0.0)
    if cur_epss - prev_epss >= 0.15:
        reasons.append(f"EPSS exploit probability jumped +{cur_epss - prev_epss:.2f}")

    prev_ips = int(prev.get("active_ip_count") or 0)
    cur_ips = int(cur.get("active_ip_count") or 0)
    if prev_ips > 0 and cur_ips > prev_ips:
        delta_ips = cur_ips - prev_ips
        rel_jump = delta_ips / prev_ips
        if delta_ips >= 25 and rel_jump >= 0.15:
            reasons.append(f"Active IPs surged +{rel_jump * 100:.1f}% (+{delta_ips} IPs)")

    prev_ov = int(prev.get("overlap_count") or 0)
    cur_ov = int(cur.get("overlap_count") or 0)
    if cur_ov > prev_ov:
        reasons.append(f"New cloud/network telemetry overlap detected ({cur_ov} total)")

    return "; ".join(reasons) if reasons else None


def _score_candidate(cand: Dict[str, Any]) -> float:
    """Compute a transparent 0-100 editorial priority score."""
    score = 28.0
    cat = str(cand.get("category") or "")
    if cat == "cloud_overlap":
        score += 36.0
    elif cat == "vulnerability":
        score += 18.0
    elif cat == "advisory":
        score += 20.0
    elif cat == "agentic_tool":
        score += 14.0

    if cand.get("in_cisa_kev"):
        score += 22.0
    if cand.get("known_ransomware"):
        score += 8.0
    if cand.get("poc_available") or cand.get("nuclei_template_present"):
        score += 10.0

    cvss = float(cand.get("cvss_v3_score") or 0.0)
    if cvss >= 9.0:
        score += 12.0
    elif cvss >= 7.0:
        score += 7.0

    epss = float(cand.get("epss_score") or 0.0)
    if epss >= 0.5:
        score += 10.0
    elif epss >= 0.1:
        score += 5.0

    if cand.get("cves"):
        score += min(8.0, 4.0 * len(cand["cves"]))
    if cand.get("cloud_providers"):
        score += 5.0
    if cand.get("entities"):
        score += min(6.0, 2.0 * len(cand["entities"]))
    src_cnt = len(cand.get("sources") or [])
    if src_cnt > 1:
        score += min(12.0, 6.0 * (src_cnt - 1))
    if cand.get("material_update_reason"):
        score += 10.0

    return round(min(100.0, score), 1)


def _extract_linked_context_for_entity(
    graph_db: CTIGraphDB,
    entity_id: str,
) -> Tuple[List[str], List[str], List[str]]:
    """Return linked actor/malware/tool names, MITRE techniques, and CVE IDs for an entity."""
    rows = graph_db.conn.execute(
        """
        SELECT
            CASE WHEN r.source_id = ? THEN e2.canonical_name ELSE e1.canonical_name END AS other_name,
            CASE WHEN r.source_id = ? THEN e2.entity_type ELSE e1.entity_type END AS other_type
        FROM relationships r
        JOIN entities e1 ON e1.id = r.source_id
        JOIN entities e2 ON e2.id = r.target_id
        WHERE r.source_id = ? OR r.target_id = ?
        LIMIT 50
        """,
        (entity_id, entity_id, entity_id, entity_id),
    ).fetchall()

    entities: List[str] = []
    mitres: List[str] = []
    cves: List[str] = []
    for row in rows:
        oname = str(row["other_name"] or "").strip()
        otype = str(row["other_type"] or "").strip()
        if not oname:
            continue
        if otype == "vulnerability" and oname.upper().startswith("CVE-"):
            cu = oname.upper()
            if cu not in cves:
                cves.append(cu)
        elif otype == "attack-pattern":
            m = _MITRE_RE.search(oname)
            tok = m.group(0).upper() if m else oname
            if tok not in mitres:
                mitres.append(tok)
        elif otype in ("threat-actor", "malware", "tool", "campaign"):
            if oname not in entities:
                entities.append(oname)
    return entities, mitres, cves


def _resolve_domain_filter(domain: Optional[str]) -> List[str]:
    text = str(domain or "").strip()
    if not text or text.lower() == "all":
        return []
    from cti.domains import parse_domain_list

    return parse_domain_list(text)


def _compute_candidate_domains(cand: Dict[str, Any]) -> List[str]:
    from cti.domains import classify_intel_domains

    stored: List[str] = []
    for item in cand.get("intel_domains") or []:
        d = str(item or "").strip().lower()
        if d and d not in stored:
            stored.append(d)

    sources = [str(s or "").strip() for s in (cand.get("sources") or []) if str(s or "").strip()]
    primary_src = sources[0] if sources else ""
    url_str = " ".join(str(u or "") for u in (cand.get("source_urls") or []))
    text = " ".join(
        str(x or "")
        for x in (
            cand.get("title"),
            cand.get("summary"),
            url_str,
            cand.get("vendor"),
            cand.get("product"),
        )
    )
    attrs = {
        "cves": cand.get("cves") or [],
        "cloud_providers": cand.get("cloud_providers") or [],
        "osv_affected_packages": cand.get("osv_affected_packages") or [],
        "ghsa_ids": cand.get("ghsa_ids") or [],
        "url": (cand.get("source_urls") or [""])[0],
    }
    inferred = classify_intel_domains(
        text=text,
        source_id=primary_src,
        entity_type="vulnerability" if cand.get("item_type") == "cve" else ("report" if cand.get("category") == "advisory" else ""),
        tags=cand.get("mitre_techniques") or [],
        attributes=attrs,
    )
    for sec_src in sources[1:]:
        for d in classify_intel_domains(source_id=sec_src):
            if d not in inferred:
                inferred.append(d)
    merged: List[str] = list(stored)
    for d in inferred:
        if d not in merged:
            merged.append(d)
    return merged


def _extract_stored_domains(attrs: Dict[str, Any]) -> List[str]:
    doms: List[str] = []
    raw_list = attrs.get("intel_domains")
    if isinstance(raw_list, (list, tuple)):
        for item in raw_list:
            d = str(item or "").strip().lower()
            if d and d not in doms:
                doms.append(d)
    p = str(attrs.get("primary_domain") or "").strip().lower()
    if p and p not in doms:
        doms.insert(0, p)
    return doms


def _entity_domain_sql_clause(dom_list: Sequence[str]) -> Tuple[str, List[str]]:
    ph = ",".join("?" for _ in dom_list)
    likes = " OR ".join("LOWER(COALESCE(attributes_json, '')) LIKE ?" for _ in dom_list)
    params = list(dom_list) + [f'%"{d}"%' for d in dom_list]
    clause = (
        f"(LOWER(COALESCE(json_extract(attributes_json, '$.primary_domain'), '')) IN ({ph}) "
        f"OR ({likes}))"
    )
    return clause, params


def _extract_raw_candidates(
    graph_db: CTIGraphDB,
    cutoff_dt: Optional[dt.datetime],
    *,
    scope: str = "all",
    domains: Optional[Sequence[str]] = None,
) -> List[Dict[str, Any]]:
    eff_scope = str(scope or "all").strip().lower()
    dom_list = sorted({str(d).strip().lower() for d in (domains or []) if str(d).strip()})
    dom_set = set(dom_list)
    raw_candidates: List[Dict[str, Any]] = []
    seen_url_hashes: Set[str] = set()
    seen_report_titles: Set[str] = set()
    cve_map: Dict[str, Dict[str, Any]] = {}

    # 1. Legacy `articles` table (RSS blogs & threat advisories)
    if eff_scope in ("all", "intel") and _table_exists(graph_db.conn, "articles"):
        art_sql = "SELECT * FROM articles ORDER BY COALESCE(NULLIF(published_at,''), first_seen_at) DESC"
        if not dom_set:
            art_sql += " LIMIT 150"
        rows = graph_db.conn.execute(art_sql).fetchall()
        matched_articles = 0
        for row in rows:
            ts = row["published_at"] or row["first_seen_at"]
            if not _ts_is_recent(ts, cutoff_dt):
                continue
            title = str(row["title"] or "").strip()
            url = str(row["url"] or "").strip()
            if not title:
                continue
            url_hash = str(row["url_hash"] or hashlib.sha256(url.encode("utf-8")).hexdigest())

            cves = [str(c).upper() for c in _safe_json_loads(row["extracted_cves"], []) if str(c).strip()]
            cves.extend(m.upper() for m in _CVE_RE.findall(f"{title} {row['summary'] or ''}") if m.upper() not in cves)
            mitres = [str(t).upper() for t in _safe_json_loads(row["mitre_techniques"], []) if str(t).strip()]
            clouds = [str(p) for p in _safe_json_loads(row["cloud_providers"], []) if str(p).strip()]
            source_name = str(row["source"] or "research-feed").strip()

            # Check if mirrored as graph report entity to inherit linked actors/malware & stored domains
            linked_ents: List[str] = []
            stored_doms: List[str] = []
            rep_ent = graph_db.conn.execute(
                "SELECT id, attributes_json FROM entities WHERE entity_type = 'report' AND LOWER(canonical_name) = LOWER(?) LIMIT 1",
                (title,),
            ).fetchone()
            if rep_ent:
                stored_doms = _extract_stored_domains(_safe_json_loads(rep_ent["attributes_json"], {}))
                l_ents, l_mitres, l_cves = _extract_linked_context_for_entity(graph_db, str(rep_ent["id"]))
                linked_ents.extend(l_ents)
                for lm in l_mitres:
                    if lm not in mitres:
                        mitres.append(lm)
                for lc in l_cves:
                    if lc not in cves:
                        cves.append(lc)

            cand: Dict[str, Any] = {
                "story_id": f"art_{url_hash[:12]}",
                "item_key": f"article:{url_hash}",
                "item_type": "article_url",
                "category": "advisory",
                "title": title,
                "summary": str(row["summary"] or "").strip(),
                "published_at": str(ts or ""),
                "sources": [source_name],
                "source_urls": [url] if url else [],
                "url_hashes": [url_hash] if url else [],
                "cves": cves,
                "mitre_techniques": mitres,
                "cloud_providers": clouds,
                "entities": linked_ents,
                "intel_domains": stored_doms,
                "item_keys": [f"article:{url_hash}"] + ([f"report_title:{title.lower()}"]),
                "snapshot_metrics": {},
            }
            if dom_set:
                cand["intel_domains"] = _compute_candidate_domains(cand)
                if not (set(cand["intel_domains"]) & dom_set):
                    continue
            if url:
                seen_url_hashes.add(url_hash)
            seen_report_titles.add(title.lower())
            raw_candidates.append(cand)
            matched_articles += 1
            if dom_set and matched_articles >= 150:
                break

    # 2. Graph `report` entities not already pulled from `articles`
    rep_order = (
        "COALESCE(NULLIF(json_extract(attributes_json, '$.published_at'), ''), "
        "NULLIF(last_observed_at, ''), first_reported_at, first_seen_at) DESC"
    )
    if eff_scope in ("all", "intel"):
        if dom_set:
            dom_clause, dom_params = _entity_domain_sql_clause(dom_list)
            rep_rows = list(
                graph_db.conn.execute(
                    f"""
                    SELECT id, canonical_name, description, attributes_json, first_seen_at, last_seen_at,
                           first_reported_at, last_observed_at, confidence_score
                    FROM entities
                    WHERE entity_type = 'report'
                      AND {dom_clause}
                    ORDER BY {rep_order}
                    LIMIT 150
                    """,
                    dom_params,
                ).fetchall()
            )
            if len(rep_rows) < 150:
                seen_rep_ids = {str(r["id"]) for r in rep_rows}
                fb_rows = graph_db.conn.execute(
                    f"""
                    SELECT id, canonical_name, description, attributes_json, first_seen_at, last_seen_at,
                           first_reported_at, last_observed_at, confidence_score
                    FROM entities
                    WHERE entity_type = 'report'
                      AND COALESCE(attributes_json, '{{}}') NOT LIKE '%intel_domains%'
                    ORDER BY {rep_order}
                    LIMIT ?
                    """,
                    (150 - len(rep_rows),),
                ).fetchall()
                for fr in fb_rows:
                    if str(fr["id"]) not in seen_rep_ids:
                        rep_rows.append(fr)
        else:
            rep_rows = graph_db.conn.execute(
                f"""
                SELECT id, canonical_name, description, attributes_json, first_seen_at, last_seen_at,
                       first_reported_at, last_observed_at, confidence_score
                FROM entities
                WHERE entity_type = 'report'
                ORDER BY {rep_order}
                LIMIT 150
                """
            ).fetchall()
    else:
        rep_rows = []
    for row in rep_rows:
        attrs = _safe_json_loads(row["attributes_json"], {})
        ts = (
            attrs.get("published_at")
            or row["first_reported_at"]
            or row["last_observed_at"]
            or row["first_seen_at"]
            or row["last_seen_at"]
        )
        if not _ts_is_recent(ts, cutoff_dt):
            continue
        title = str(row["canonical_name"] or "").strip()
        url = str(attrs.get("url") or attrs.get("reference") or "").strip()
        url_hash = hashlib.sha256(url.encode("utf-8")).hexdigest() if url else ""
        if (url_hash and url_hash in seen_url_hashes) or title.lower() in seen_report_titles:
            continue

        obs_sources = [
            str(r["source_id"])
            for r in graph_db.conn.execute(
                "SELECT DISTINCT source_id FROM entity_observations WHERE entity_id = ?",
                (row["id"],),
            ).fetchall()
            if r["source_id"]
        ]
        summary = str(attrs.get("summary") or row["description"] or "").strip()
        linked_ents, l_mitres, l_cves = _extract_linked_context_for_entity(graph_db, str(row["id"]))
        cves = list(dict.fromkeys([c.upper() for c in l_cves] + [m.upper() for m in _CVE_RE.findall(f"{title} {summary}")]))
        mitres = list(dict.fromkeys(l_mitres + [str(t).upper() for t in (attrs.get("mitre_techniques") or [])]))
        clouds = [str(p) for p in (attrs.get("cloud_providers") or []) if str(p).strip()]
        ikey = f"report:{row['id']}"
        raw_candidates.append(
            {
                "story_id": f"rep_{str(row['id'])[-12:]}",
                "item_key": ikey,
                "item_type": "report_entity",
                "category": "advisory",
                "title": title,
                "summary": summary,
                "published_at": str(ts or ""),
                "sources": obs_sources or ["cti-report"],
                "source_urls": [url] if url else [],
                "url_hashes": [url_hash] if url_hash else [],
                "cves": cves,
                "mitre_techniques": mitres,
                "cloud_providers": clouds,
                "entities": linked_ents,
                "intel_domains": _extract_stored_domains(attrs),
                "item_keys": [ikey] + ([f"article:{url_hash}"] if url_hash else []),
                "snapshot_metrics": {},
            }
        )

    # 3. Vulnerabilities (`cves` table + `vulnerability` entities)
    if eff_scope in ("all", "cve") and _table_exists(graph_db.conn, "cves"):
        cves_sql = "SELECT * FROM cves ORDER BY COALESCE(NULLIF(first_seen_at,''), date_added) DESC"
        if not dom_set:
            cves_sql += " LIMIT 150"
        matched_cves = 0
        for row in graph_db.conn.execute(cves_sql).fetchall():
            ts = row["first_seen_at"] or row["date_added"]
            if not _ts_is_recent(ts, cutoff_dt):
                continue
            cve_id = str(row["cve_id"] or "").upper().strip()
            if not cve_id:
                continue
            vname = str(row["vulnerability_name"] or "").strip()
            vendor = str(row["vendor"] or "").strip()
            product = str(row["product"] or "").strip()
            title = f"{cve_id}: {vname}" if vname else f"{cve_id} ({vendor} {product})".strip()
            cand_cve: Dict[str, Any] = {
                "story_id": f"cve_{cve_id.lower().replace('-', '_')}",
                "item_key": f"cve:{cve_id}",
                "item_type": "cve",
                "category": "vulnerability",
                "title": title,
                "summary": str(row["short_description"] or "").strip(),
                "published_at": str(ts or ""),
                "vendor": vendor,
                "product": product,
                "required_action": str(row["required_action"] or "").strip(),
                "known_ransomware": str(row["known_ransomware"] or "").lower() == "known",
                "sources": [str(row["source"] or "cisa-kev")],
                "source_urls": [
                    f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                    f"https://radar.cloudflare.com/zero-wire/cves/{cve_id}",
                ],
                "zero_wire_url": f"https://radar.cloudflare.com/zero-wire/cves/{cve_id}",
                "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "url_hashes": [],
                "cves": [cve_id],
                "mitre_techniques": [str(t).upper() for t in _safe_json_loads(row["mitre_techniques"], [])],
                "cloud_providers": [str(p) for p in _safe_json_loads(row["cloud_providers"], [])],
                "entities": [],
                "in_cisa_kev": str(row["source"] or "") == "cisa-kev",
                "item_keys": [f"cve:{cve_id}"],
                "snapshot_metrics": {},
            }
            if dom_set:
                cand_cve["intel_domains"] = _compute_candidate_domains(cand_cve)
                if not (set(cand_cve["intel_domains"]) & dom_set):
                    continue
            cve_map[cve_id] = cand_cve
            matched_cves += 1
            if dom_set and matched_cves >= 150:
                break

    vuln_order = "COALESCE(NULLIF(last_observed_at,''), NULLIF(first_observed_at,''), first_seen_at, last_seen_at) DESC"
    if eff_scope in ("all", "cve"):
        if dom_set:
            dom_clause, dom_params = _entity_domain_sql_clause(dom_list)
            vrows = list(
                graph_db.conn.execute(
                    f"""
                    SELECT * FROM entities
                    WHERE entity_type = 'vulnerability'
                      AND {dom_clause}
                    ORDER BY {vuln_order}
                    LIMIT 150
                    """,
                    dom_params,
                ).fetchall()
            )
            if len(vrows) < 150:
                seen_v_ids = {str(r["id"]) for r in vrows}
                fb_vrows = graph_db.conn.execute(
                    f"""
                    SELECT * FROM entities
                    WHERE entity_type = 'vulnerability'
                      AND COALESCE(attributes_json, '{{}}') NOT LIKE '%intel_domains%'
                    ORDER BY {vuln_order}
                    LIMIT ?
                    """,
                    (150 - len(vrows),),
                ).fetchall()
                for fr in fb_vrows:
                    if str(fr["id"]) not in seen_v_ids:
                        vrows.append(fr)
        else:
            vrows = graph_db.conn.execute(
                f"""
                SELECT * FROM entities
                WHERE entity_type = 'vulnerability'
                ORDER BY {vuln_order}
                LIMIT 150
                """
            ).fetchall()
    else:
        vrows = []

    for row in vrows:
        cve_id = str(row["canonical_name"] or "").upper().strip()
        attrs = _safe_json_loads(row["attributes_json"], {})
        ts = (
            row["last_observed_at"]
            or row["first_observed_at"]
            or row["first_seen_at"]
            or row["last_seen_at"]
        )
        if cve_id not in cve_map and not _ts_is_recent(ts, cutoff_dt):
            continue
        obs_sources = [
            str(r["source_id"])
            for r in graph_db.conn.execute(
                "SELECT DISTINCT source_id FROM entity_observations WHERE entity_id = ?",
                (row["id"],),
            ).fetchall()
            if r["source_id"]
        ]
        l_ents, l_mitres, _ = _extract_linked_context_for_entity(graph_db, str(row["id"]))
        entry = cve_map.setdefault(
            cve_id,
            {
                "story_id": f"cve_{cve_id.lower().replace('-', '_')}",
                "item_key": f"cve:{cve_id}",
                "item_type": "cve",
                "category": "vulnerability",
                "title": f"{cve_id}: {attrs.get('cve_title') or attrs.get('vulnerability_name') or attrs.get('product') or row['description'] or cve_id}"[:160],
                "summary": str(attrs.get("full_description") or row["description"] or attrs.get("short_description") or "").strip(),
                "published_at": str(ts or ""),
                "vendor": str(attrs.get("vendor") or ""),
                "product": str(attrs.get("product") or ""),
                "required_action": str(attrs.get("kev_action") or attrs.get("required_action") or ""),
                "known_ransomware": str(attrs.get("known_ransomware") or "").lower() == "known",
                "sources": [],
                "source_urls": (
                    [
                        f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                        f"https://radar.cloudflare.com/zero-wire/cves/{cve_id}",
                    ]
                    if cve_id.startswith("CVE-")
                    else []
                ),
                "zero_wire_url": f"https://radar.cloudflare.com/zero-wire/cves/{cve_id}" if cve_id.startswith("CVE-") else None,
                "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}" if cve_id.startswith("CVE-") else None,
                "url_hashes": [],
                "cves": [cve_id] if cve_id.startswith("CVE-") else [],
                "mitre_techniques": [],
                "cloud_providers": [],
                "entities": [],
                "intel_domains": [],
                "item_keys": [f"cve:{cve_id}"],
                "snapshot_metrics": {},
            },
        )
        stored_doms = _extract_stored_domains(attrs)
        if stored_doms:
            ent_doms = entry.setdefault("intel_domains", [])
            for d in stored_doms:
                if d not in ent_doms:
                    ent_doms.append(d)
        for src in obs_sources:
            if src not in entry["sources"]:
                entry["sources"].append(src)
        for le in l_ents:
            if le not in entry["entities"]:
                entry["entities"].append(le)
        for lm in l_mitres:
            if lm not in entry["mitre_techniques"]:
                entry["mitre_techniques"].append(lm)

        # Merge enriched CVE metadata (NVD + CIRCL CVE Record v5 + OSV/Nuclei)
        for k in (
            "cvss_v3_score",
            "cvss_version",
            "cvss_vector",
            "cvss_traits",
            "epss_score",
            "epss_percentile",
            "severity",
            "in_cisa_kev",
            "kev_due_date",
            "poc_available",
            "nuclei_template_present",
            "osv_fixed_versions",
            "osv_affected_packages",
            "ghsa_ids",
            "cwe_ids",
            "cwe_details",
            "affected",
            "solutions",
            "workarounds",
            "ssvc",
            "references",
            "zero_wire_url",
            "nvd_url",
            "deterministic_briefing",
            "full_description",
            "assigner",
        ):
            if k in attrs and attrs[k] not in (None, "", [], {}):
                entry[k] = attrs[k]
        if entry.get("cvss_vector") and not entry.get("cvss_traits"):
            entry["cvss_traits"] = parse_cvss_vector(entry["cvss_vector"])
        if "cisa-kev" in entry["sources"]:
            entry["in_cisa_kev"] = True
        entry["snapshot_metrics"] = {
            "in_cisa_kev": bool(entry.get("in_cisa_kev")),
            "poc_available": bool(entry.get("poc_available")),
            "nuclei_template_present": bool(entry.get("nuclei_template_present")),
            "epss_score": float(entry.get("epss_score") or 0.0),
        }

    raw_candidates.extend(cve_map.values())

    # 4. AI Agentic Offensive Tool Feeds (ARTEX / Cyberstrike AI) updated within window
    if eff_scope in ("all", "intel"):
        mon = summarize_agentic_tool_monitoring(graph_db)
        overlaps = mon.get("cloud_and_network_overlaps") or []
        for tool_info in mon.get("tracked_tools") or []:
            tname = str(tool_info.get("canonical_name") or "").strip()
            ts = tool_info.get("last_feed_updated")
            if not tname or not _ts_is_recent(ts, cutoff_dt):
                continue
            t_overlaps = [ov for ov in overlaps if str(ov.get("tool") or "").lower() == tname.lower()]
            ip_cnt = int(tool_info.get("active_ip_count") or 0)
            ep_cnt = int(tool_info.get("endpoint_count") or 0)
            top_ports = ", ".join(f"{p['port']}({p['count']})" for p in (tool_info.get("top_ports") or [])[:5])
            summary = (
                f"ThreatBook tracks {ip_cnt} active IP(s) across {ep_cnt} endpoint(s) for "
                f"AI offensive agent '{tname}'. Top observed ports: {top_ports or 'N/A'}. "
                f"Local cloud/network telemetry overlaps: {len(t_overlaps)}."
            )
            raw_candidates.append(
                {
                    "story_id": f"tool_{tname.lower().replace(' ', '_')}",
                    "item_key": f"agentic_tool:{tname.lower()}",
                    "item_type": "agentic_tool",
                    "category": "agentic_tool",
                    "title": f"Autonomous Offensive AI Agent '{tname}': {ip_cnt} Active IPs Tracked",
                    "summary": summary,
                    "published_at": str(ts or ""),
                    "sources": [str(tool_info.get("feed_source") or "threatbook")],
                    "source_urls": [str(tool_info["feed_url"])] if tool_info.get("feed_url") else [],
                    "url_hashes": [],
                    "cves": [],
                    "mitre_techniques": ["T1190", "T1526"],
                    "cloud_providers": ["Multi-Cloud"],
                    "entities": [tname],
                    "top_ports": tool_info.get("top_ports") or [],
                    "sample_endpoints": (tool_info.get("sample_endpoints") or [])[:8],
                    "overlap_count": len(t_overlaps),
                    "item_keys": [f"agentic_tool:{tname.lower()}"],
                    "snapshot_metrics": {
                        "active_ip_count": ip_cnt,
                        "endpoint_count": ep_cnt,
                        "overlap_count": len(t_overlaps),
                    },
                }
            )

        # 5. Extended Cloud-to-Threat Telemetry Overlaps
        ext_ov = (mon.get("extended_cloud_threat_overlaps") or {}).get("overlaps") or []
        recent_ext_ov = [o for o in ext_ov if _ts_is_recent(o.get("last_observed_at"), cutoff_dt)]
        if recent_ext_ov:
            inds = sorted({str(o.get("indicator") or "") for o in recent_ext_ov if o.get("indicator")})
            cloud_ents = sorted({str(o.get("cloud_entity") or "") for o in recent_ext_ov if o.get("cloud_entity")})
            signals = sorted({s for o in recent_ext_ov for s in (o.get("threat_signals") or [])})
            raw_candidates.append(
                {
                    "story_id": "cloud_overlap_alert",
                    "item_key": f"cloud_overlap:{'|'.join(inds[:3])}",
                    "item_type": "cloud_overlap",
                    "category": "cloud_overlap",
                    "title": f"Cloud Telemetry Overlap: {len(inds)} Known Threat IP(s) Matched Cloud Identities",
                    "summary": (
                        f"Active runtime telemetry observed {len(cloud_ents)} cloud principal/resource(s) "
                        f"communicating with {len(inds)} threat indicators ({', '.join(signals[:5])})."
                    ),
                    "published_at": str(recent_ext_ov[0].get("last_observed_at") or _utc_now_iso()),
                    "sources": ["cloud-telemetry-correlation"],
                    "source_urls": [],
                    "url_hashes": [],
                    "cves": [],
                    "mitre_techniques": ["T1078.004", "T1526"],
                    "cloud_providers": ["Multi-Cloud"],
                    "entities": cloud_ents[:5] + inds[:5],
                    "item_keys": [f"cloud_overlap:{i}" for i in inds[:5]],
                    "snapshot_metrics": {"overlap_count": len(recent_ext_ov)},
                }
            )

    for cand in raw_candidates:
        cand["intel_domains"] = _compute_candidate_domains(cand)

    if domains:
        dom_set = {str(d).strip().lower() for d in domains if str(d).strip()}
        if dom_set:
            raw_candidates = [
                c
                for c in raw_candidates
                if set(c.get("intel_domains") or []) & dom_set
            ]

    return raw_candidates


def cluster_daily_candidates(raw_candidates: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Merge same-day duplicate/overlapping items (sharing primary CVE, URL hash, or high topic similarity)
    into single corroborated story clusters so two outlets covering the same flaw never split or repeat.
    """
    clusters: List[Dict[str, Any]] = []

    for raw in raw_candidates:
        cand = dict(raw)
        tokens = extract_topic_tokens(
            str(cand.get("title") or ""),
            extra_terms=(cand.get("cves") or []) + (cand.get("entities") or []) + [cand.get("vendor") or "", cand.get("product") or ""],
        )
        cand["topic_tokens"] = tokens

        matched_cluster: Optional[Dict[str, Any]] = None
        cand_cves = {c.upper() for c in (cand.get("cves") or []) if c}
        cand_urls = set(cand.get("url_hashes") or [])

        for cl in clusters:
            cl_cves = {c.upper() for c in (cl.get("cves") or []) if c}
            cl_urls = set(cl.get("url_hashes") or [])
            if (cand_urls and (cand_urls & cl_urls)):
                matched_cluster = cl
                break
            # Never merge two distinct vulnerabilities carrying disjoint explicit CVE IDs
            if cand_cves and cl_cves:
                if cand_cves & cl_cves and cand.get("category") != "agentic_tool" and cl.get("category") != "agentic_tool":
                    matched_cluster = cl
                    break
                continue
            # Semantic/topic overlap within compatible news types (e.g. two advisories without matching CVEs)
            if cand.get("category") != "agentic_tool" and cl.get("category") != "agentic_tool":
                if is_similar_topic(tokens, cl.get("topic_tokens") or []):
                    matched_cluster = cl
                    break

        if matched_cluster is None:
            clusters.append(cand)
            continue

        # Merge into matched_cluster, preserving richest title/metadata
        for list_field in ("sources", "source_urls", "url_hashes", "cves", "mitre_techniques", "cloud_providers", "entities", "item_keys", "intel_domains"):
            existing = matched_cluster.setdefault(list_field, [])
            for val in cand.get(list_field) or []:
                if val and val not in existing:
                    existing.append(val)

        # Keep union of topic tokens
        merged_toks = list(dict.fromkeys((matched_cluster.get("topic_tokens") or []) + tokens))
        matched_cluster["topic_tokens"] = merged_toks

        # Prefer advisory headline when merging raw CVE record + research blog, or preserve CVE details
        if matched_cluster.get("category") == "vulnerability" and cand.get("category") == "advisory":
            matched_cluster["summary"] = f"{cand.get('title')}. {cand.get('summary') or ''} {matched_cluster.get('summary') or ''}".strip()
            matched_cluster["category"] = "advisory"
        elif cand.get("summary") and len(str(cand["summary"])) > len(str(matched_cluster.get("summary") or "")):
            matched_cluster["summary"] = f"{matched_cluster.get('summary') or ''} | {cand['summary']}".strip(" |")

        # Merge vulnerability metrics if present on incoming record
        for scalar_field in (
            "vendor", "product", "required_action", "known_ransomware", "cvss_v3_score",
            "cvss_version", "cvss_vector", "cvss_traits", "epss_score", "epss_percentile",
            "severity", "in_cisa_kev", "kev_due_date", "poc_available", "nuclei_template_present",
            "osv_fixed_versions", "osv_affected_packages", "ghsa_ids", "cwe_ids", "cwe_details",
            "affected", "solutions", "workarounds", "ssvc", "references", "zero_wire_url",
            "nvd_url", "deterministic_briefing", "full_description", "assigner",
        ):
            if cand.get(scalar_field) and not matched_cluster.get(scalar_field):
                matched_cluster[scalar_field] = cand[scalar_field]
        if cand.get("snapshot_metrics"):
            sm = matched_cluster.setdefault("snapshot_metrics", {})
            sm.update({k: v for k, v in cand["snapshot_metrics"].items() if v})

    for cl in clusters:
        cl["editorial_score"] = _score_candidate(cl)

    clusters.sort(key=lambda c: (float(c.get("editorial_score") or 0.0), str(c.get("published_at") or "")), reverse=True)
    return clusters


def filter_against_published_history(
    conn: sqlite3.Connection,
    clusters: Sequence[Dict[str, Any]],
    *,
    dedup_days: int = 30,
) -> Dict[str, Any]:
    """
    Suppress clusters that match previously published stories by:
      1. Exact `item_key` (article URL hash, CVE key, report entity key, agentic tool key)
      2. Identical `url_hash` or already-covered `cve_id`
      3. Topic-token similarity (`is_similar_topic`: Jaccard >= 0.45 or Overlap >= 0.65 with >= 3 shared tokens)
    Re-qualifies a matching item ONLY if `check_material_delta` detects a real escalation.
    """
    ensure_news_tables(conn)
    cutoff_iso: Optional[str] = None
    if int(dedup_days) > 0:
        cutoff_iso = (_utc_now() - dt.timedelta(days=int(dedup_days))).strftime("%Y-%m-%dT%H:%M:%SZ")

    if cutoff_iso:
        hist_items = conn.execute(
            "SELECT * FROM published_story_items WHERE published_at >= ? ORDER BY id DESC",
            (cutoff_iso,),
        ).fetchall()
    else:
        hist_items = conn.execute(
            "SELECT * FROM published_story_items ORDER BY id DESC"
        ).fetchall()

    recent_editions = conn.execute(
        "SELECT headline, edition_date FROM published_news_editions ORDER BY id DESC LIMIT 20"
    ).fetchall()
    recent_headlines = [f"[{r['edition_date']}] {r['headline']}" for r in recent_editions]

    hist_by_key: Dict[str, Dict[str, Any]] = {}
    hist_by_url: Set[str] = set()
    hist_by_cve: Dict[str, Dict[str, Any]] = {}
    hist_topics: List[Tuple[str, List[str], str]] = []

    for row in hist_items:
        rd = dict(row)
        metrics = _safe_json_loads(rd.get("snapshot_metrics_json"), {})
        rd["_metrics"] = metrics
        toks = _safe_json_loads(rd.get("topic_tokens_json"), [])
        rd["_tokens"] = toks
        ikey = str(rd.get("item_key") or "")
        if ikey and ikey not in hist_by_key:
            hist_by_key[ikey] = rd
        uh = str(rd.get("url_hash") or "").strip()
        if uh:
            hist_by_url.add(uh)
        cid = str(rd.get("cve_id") or "").upper().strip()
        if cid and cid not in hist_by_cve:
            hist_by_cve[cid] = rd
        if toks:
            hist_topics.append((str(rd.get("title") or ikey), toks, cid))

    fresh_candidates: List[Dict[str, Any]] = []
    suppressed: List[Dict[str, Any]] = []

    for cl in clusters:
        matched_reason: Optional[str] = None
        matched_prev_metrics: Optional[Dict[str, Any]] = None

        # 1. URL hash match (exact repeat of same advisory URL)
        for uh in cl.get("url_hashes") or []:
            if uh in hist_by_url:
                matched_reason = "exact_url_already_published"
                break

        # 2. Exact item_key match
        if not matched_reason:
            for ikey in cl.get("item_keys") or [cl.get("item_key")]:
                if ikey in hist_by_key:
                    matched_reason = f"exact_key_already_published:{ikey}"
                    matched_prev_metrics = hist_by_key[ikey]["_metrics"]
                    break

        # 3. Primary CVE overlap
        if not matched_reason:
            for cid in cl.get("cves") or []:
                cu = str(cid).upper()
                if cu in hist_by_cve:
                    matched_reason = f"cve_already_published:{cu}"
                    matched_prev_metrics = hist_by_cve[cu]["_metrics"]
                    break

        # 4. Semantic/topic similarity overlap against past published headlines & items
        if not matched_reason and cl.get("category") != "agentic_tool":
            cl_toks = cl.get("topic_tokens") or []
            cl_cves = {str(c).upper() for c in (cl.get("cves") or []) if c}
            for h_title, h_toks, h_cve in hist_topics:
                if h_cve and cl_cves and h_cve not in cl_cves:
                    continue
                if is_similar_topic(cl_toks, h_toks):
                    matched_reason = f"similar_topic:{h_title[:70]}"
                    break

        if matched_reason:
            delta_reason = None
            if matched_prev_metrics is not None and cl.get("snapshot_metrics"):
                delta_reason = check_material_delta(matched_prev_metrics, cl["snapshot_metrics"])
            if delta_reason:
                cl["material_update_reason"] = delta_reason
                cl["editorial_score"] = _score_candidate(cl)
                fresh_candidates.append(cl)
            else:
                suppressed.append(
                    {
                        "story_id": cl.get("story_id"),
                        "title": cl.get("title"),
                        "reason": matched_reason,
                    }
                )
        else:
            fresh_candidates.append(cl)

    fresh_candidates.sort(
        key=lambda c: (float(c.get("editorial_score") or 0.0), str(c.get("published_at") or "")),
        reverse=True,
    )
    return {
        "candidates": fresh_candidates,
        "suppressed_duplicates": suppressed,
        "recent_headlines": recent_headlines,
    }


def collect_daily_news_candidates(
    graph_db: CTIGraphDB,
    *,
    days: int = 1,
    dedup_days: int = 30,
    scope: str = "all",
    domain: Optional[str] = None,
) -> Dict[str, Any]:
    """Collect, cross-source cluster, score, and deduplicate fresh threat news candidates."""
    dom_list = _resolve_domain_filter(domain)
    cutoff_dt = (_utc_now() - dt.timedelta(days=int(days))) if int(days) > 0 else None
    raw = _extract_raw_candidates(
        graph_db,
        cutoff_dt,
        scope=scope,
        domains=dom_list or None,
    )
    clusters = cluster_daily_candidates(raw)

    from cti.pir import evaluate_pir_match, load_org_profile

    org_profile = load_org_profile(graph_db.conn)
    if org_profile:
        for cl in clusters:
            pm = evaluate_pir_match(
                org_profile,
                text=" ".join(
                    [
                        str(cl.get("title") or ""),
                        str(cl.get("summary") or ""),
                        " ".join(str(x) for x in (cl.get("entities") or [])),
                    ]
                ),
                vendor=str(cl.get("vendor") or ""),
                product=str(cl.get("product") or ""),
                packages=cl.get("osv_affected_packages") or [],
                cloud_providers=cl.get("cloud_providers") or [],
            )
            if pm["matched"]:
                cl["pir_match"] = pm
                cl["impacts_org_stack"] = True
                cl["editorial_score"] = round(
                    float(cl.get("editorial_score") or 0.0) + float(pm["pir_boost"]),
                    2,
                )
        clusters.sort(
            key=lambda c: (float(c.get("editorial_score") or 0.0), str(c.get("published_at") or "")),
            reverse=True,
        )

    filtered = filter_against_published_history(graph_db.conn, clusters, dedup_days=dedup_days)
    filtered["total_clustered"] = len(clusters)
    filtered["domains"] = dom_list
    filtered["org_profile_active"] = org_profile is not None
    return filtered


def run_daily_enrichment(
    graph_db: CTIGraphDB,
    collector: Optional[MultiSourceCollector],
    *,
    days: int = 1,
    dedup_days: int = 30,
    max_enrich: int = 6,
    entity_types: Sequence[str] = ("vulnerability", "indicator"),
) -> List[str]:
    """
    Target daily on-demand enrichment (NVD v2, FIRST EPSS, OSV/GHSA, Nuclei/PoC, Shodan/RDAP/Radar/PDNS)
    exclusively at fresh, not-yet-published vulnerabilities and indicators whose enrichment is stale (>24h).
    """
    notes: List[str] = []
    if collector is None or int(max_enrich) <= 0:
        return notes

    ensure_news_tables(graph_db.conn)
    cutoff_dt = (_utc_now() - dt.timedelta(days=int(days))) if int(days) > 0 else None
    enrich_stale_cutoff = _utc_now() - dt.timedelta(hours=24)

    # Skip entities already published inside dedup window
    pub_cves = {
        str(r["cve_id"]).upper()
        for r in graph_db.conn.execute("SELECT DISTINCT cve_id FROM published_story_items WHERE cve_id != ''").fetchall()
    }
    pub_keys = {
        str(r["item_key"])
        for r in graph_db.conn.execute("SELECT DISTINCT item_key FROM published_story_items").fetchall()
    }

    eff_types = [t for t in (entity_types or ("vulnerability", "indicator")) if t in ("vulnerability", "indicator")]
    if not eff_types:
        eff_types = ["vulnerability", "indicator"]
    placeholders = ",".join("?" for _ in eff_types)

    rows = graph_db.conn.execute(
        f"""
        SELECT * FROM entities
        WHERE entity_type IN ({placeholders})
        ORDER BY
            CASE WHEN entity_type = 'vulnerability' THEN 0 ELSE 1 END,
            confidence_score DESC,
            COALESCE(NULLIF(last_observed_at,''), last_seen_at, first_seen_at) DESC
        LIMIT 80
        """,
        eff_types,
    ).fetchall()

    targets: List[Dict[str, Any]] = []
    for row in rows:
        if len(targets) >= int(max_enrich):
            break
        ent = dict(row)
        ts = ent.get("last_observed_at") or ent.get("first_observed_at") or ent.get("first_seen_at") or ent.get("last_seen_at")
        if not _ts_is_recent(ts, cutoff_dt):
            continue
        cname = str(ent.get("canonical_name") or "").strip()
        etype = str(ent.get("entity_type") or "")
        if etype == "vulnerability" and cname.upper() in pub_cves:
            continue
        if f"cve:{cname.upper()}" in pub_keys or f"indicator:{cname}" in pub_keys:
            continue

        attrs = _safe_json_loads(ent.get("attributes_json"), {})
        last_chk = (
            attrs.get("daily_enriched_at")
            or attrs.get("nvd_checked_at")
            or attrs.get("osv_checked_at")
            or attrs.get("last_enriched_at")
        )
        if last_chk and _ts_is_recent(last_chk, enrich_stale_cutoff):
            continue
        targets.append(ent)

    now_iso = _utc_now_iso()
    for ent in targets:
        cname = str(ent.get("canonical_name") or "")
        try:
            enr_notes = collector.enrich_entity_on_demand(ent)
            notes.extend(enr_notes)
            # Mark entity daily enrichment timestamp without inserting synthetic observations
            cur_row = graph_db.conn.execute(
                "SELECT attributes_json FROM entities WHERE id = ?",
                (ent["id"],),
            ).fetchone()
            if cur_row is not None:
                cur_attrs = _safe_json_loads(cur_row["attributes_json"], {})
                cur_attrs["daily_enriched_at"] = now_iso
                graph_db.conn.execute(
                    "UPDATE entities SET attributes_json = ? WHERE id = ?",
                    (json.dumps(cur_attrs), ent["id"]),
                )
                graph_db.conn.commit()
        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            notes.append(f"Daily enrichment skipped for {cname}: {exc}")

    return notes


def _render_deterministic_news_article(
    lead_story: Dict[str, Any],
    *,
    secondary_stories: Sequence[Dict[str, Any]] = (),
    edition_date: str = "",
) -> str:
    """Deterministic fallback Markdown article when running `--no-llm` / `--offline` without Ollama."""
    title = str(lead_story.get("title") or "Horus-Intel Threat Brief")
    cves = ", ".join(lead_story.get("cves") or []) or "None specified"
    sources = ", ".join(lead_story.get("sources") or []) or "Horus-Intel Local DB"
    mitres = ", ".join(lead_story.get("mitre_techniques") or []) or "N/A"
    clouds = ", ".join(lead_story.get("cloud_providers") or []) or "General"
    score = lead_story.get("editorial_score", 0)

    lines = [
        f"# {title}",
        f"*Automated deterministic CTI summary from verified local graph sources ({sources}).*",
        "",
        f"**Date:** {edition_date} | **Category:** {lead_story.get('category', 'threat-intel')} | **Priority Score:** {score}/100",
        "",
        "## What Happened",
        str(lead_story.get("summary") or "No narrative summary available in source record."),
        "",
        "## Technical Breakdown",
        f"- **CVEs:** {cves}",
        f"- **CVSS v3 / EPSS:** CVSS `{lead_story.get('cvss_v3_score', 'N/A')}` | EPSS `{lead_story.get('epss_score', 'N/A')}` | CISA KEV: `{bool(lead_story.get('in_cisa_kev'))}`",
        f"- **MITRE ATT&CK:** {mitres}",
        f"- **Cloud Scope:** {clouds}",
    ]
    if lead_story.get("material_update_reason"):
        lines.append(f"- **Material Update Trigger:** {lead_story['material_update_reason']}")

    lines.extend(["", "## Defender Actions & Remediation"])
    if lead_story.get("required_action"):
        lines.append(f"- **Vendor / CISA Action:** {lead_story['required_action']}")
    if lead_story.get("osv_fixed_versions"):
        lines.append(f"- **OSV Patched Versions:** {', '.join(str(v) for v in lead_story['osv_fixed_versions'][:6])}")
    if not lead_story.get("required_action") and not lead_story.get("osv_fixed_versions"):
        lines.append("- Review linked CVEs, monitor CloudTrail/Entra/Kubernetes audit telemetry, and apply vendor patches where applicable.")

    if secondary_stories:
        lines.extend(["", "## Also on the Radar"])
        for sec in secondary_stories[:2]:
            lines.append(f"- **{sec.get('title')}** — {str(sec.get('summary') or '')[:220]}")

    lines.extend(["", "## Verified Sources"])
    urls = lead_story.get("source_urls") or []
    if urls:
        for u in urls:
            lines.append(f"- {u}")
    else:
        lines.append(f"- Sources: {sources}")

    return "\n".join(lines)


def _render_deterministic_cve_article(
    cve_detail: Dict[str, Any],
    briefing: Dict[str, Any],
    *,
    secondary_cves: Sequence[Dict[str, Any]] = (),
    edition_date: str = "",
) -> str:
    """Render structured deterministic CVE briefing Markdown from CVE Record v5 & KEV data."""
    cve_id = str(cve_detail.get("id") or "CVE").upper()
    headline = str(briefing.get("headline") or cve_detail.get("title") or cve_id)
    sev = str(cve_detail.get("severity") or "unknown").upper()
    cvss = cve_detail.get("cvssScore")
    cvss_s = f"{float(cvss):.1f}" if isinstance(cvss, (int, float)) else "Pending"
    epss = cve_detail.get("epssScore")
    epss_s = f"{float(epss) * 100:.1f}%" if isinstance(epss, (int, float)) else "N/A"
    kev_s = "Yes (CISA KEV)" if cve_detail.get("kev") else "No"

    lines = [
        f"# {cve_id}: {headline}",
        f"*{briefing.get('verdictLabel', '')} — {briefing.get('verdictSummary', '')}*",
        "",
        f"**Date:** {edition_date} | **Severity:** {sev} | **CVSS:** {cvss_s} | **EPSS:** {epss_s} | **CISA KEV:** {kev_s}",
        "",
        "## What Happened",
        str(cve_detail.get("fullDescription") or cve_detail.get("description") or "Upstream CVE description pending."),
        "",
        "## Attack Surface & Technical Breakdown",
    ]
    for point in briefing.get("whyItMatters") or []:
        lines.append(f"- {point}")
    if cve_detail.get("cvssTraits"):
        traits_s = "; ".join(f"{t['label']}: {t['value']} ({t['code']})" for t in cve_detail["cvssTraits"])
        lines.append(f"- **CVSS Vector Profile (`{cve_detail.get('cvssVector')}`):** {traits_s}")

    lines.extend(["", "## Affected Software & Versions"])
    affected = cve_detail.get("affected") or []
    if affected:
        for aff in affected[:8]:
            tgt = " / ".join(x for x in (aff.get("vendor"), aff.get("product") or aff.get("packageName")) if x) or "Target"
            vers = ", ".join(aff.get("versions") or []) or "See advisory references"
            lines.append(f"- **{tgt}:** `{vers}`")
    else:
        lines.append("- Affected version ranges pending upstream CNA disclosure.")

    lines.extend(["", "## Remediation & Defender Actions"])
    for step in briefing.get("actionSteps") or []:
        lines.append(f"- {step}")
    if cve_detail.get("osv_fixed_versions"):
        lines.append(f"- **OSV Patched Versions:** {', '.join(str(v) for v in cve_detail['osv_fixed_versions'][:8])}")

    if secondary_cves:
        lines.extend(["", "## Also on CVE Watch"])
        for sec in secondary_cves[:2]:
            lines.append(f"- **{sec.get('title')}** — {str(sec.get('summary') or '')[:220]}")

    lines.extend(
        [
            "",
            "## Verified References",
            f"- NVD: {cve_detail.get('nvdUrl') or f'https://nvd.nist.gov/vuln/detail/{cve_id}'}",
            f"- Cloudflare Zero Wire: {cve_detail.get('zeroWireUrl') or f'https://radar.cloudflare.com/zero-wire/cves/{cve_id}'}",
        ]
    )
    for ref in (cve_detail.get("references") or [])[:5]:
        if isinstance(ref, dict) and ref.get("url"):
            lines.append(f"- {ref['url']}")
    return "\n".join(lines)


def list_published_history(conn: sqlite3.Connection, *, limit: int = 20) -> List[Dict[str, Any]]:
    """Return previously published news editions with item counts for `--history`."""
    ensure_news_tables(conn)
    rows = conn.execute(
        """
        SELECT
            e.id,
            e.edition_date,
            e.created_at,
            e.headline,
            e.lead_story_key,
            e.category,
            e.llm_provider,
            e.llm_model,
            e.local_private,
            (SELECT COUNT(*) FROM published_story_items i WHERE i.edition_id = e.id) AS tracked_items
        FROM published_news_editions e
        ORDER BY e.id DESC
        LIMIT ?
        """,
        (max(1, int(limit)),),
    ).fetchall()
    return [dict(r) for r in rows]


class DailyNewsPublisher:
    """Coordinates daily enrichment, anti-repetition filtering, local LLM curation, and persistence."""

    def __init__(
        self,
        graph_db: CTIGraphDB,
        *,
        collector: Optional[MultiSourceCollector] = None,
    ) -> None:
        self.db = graph_db
        self.collector = collector

    def _record_edition(
        self,
        *,
        edition_date: str,
        headline: str,
        lead_story: Dict[str, Any],
        secondary_stories: Sequence[Dict[str, Any]],
        selection: Dict[str, Any],
        draft: Dict[str, Any],
        markdown_body: str,
    ) -> int:
        now_iso = _utc_now_iso()
        conn = self.db.conn
        meta_json = json.dumps(
            {
                "lead_story_id": lead_story.get("story_id"),
                "secondary_story_ids": [s.get("story_id") for s in secondary_stories],
                "editorial_score": lead_story.get("editorial_score"),
                "selection_mode": selection.get("selection_mode"),
            }
        )
        cur = conn.execute(
            """
            INSERT INTO published_news_editions (
                edition_date, created_at, headline, lead_story_key, category,
                editorial_angle, selection_rationale, llm_provider, llm_model,
                local_private, markdown_body, story_metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                edition_date,
                now_iso,
                headline,
                str(lead_story.get("item_key") or lead_story.get("story_id") or ""),
                str(lead_story.get("category") or "threat-intel"),
                str(selection.get("editorial_angle") or ""),
                str(selection.get("selection_rationale") or ""),
                str(draft.get("provider") or selection.get("provider") or "deterministic"),
                str(draft.get("model") or selection.get("model") or "none"),
                1 if draft.get("local_private", True) else 0,
                markdown_body,
                meta_json,
            ),
        )
        edition_id = int(cur.lastrowid)

        stories_to_record: List[Tuple[str, Dict[str, Any]]] = [("lead", lead_story)] + [
            ("secondary", s) for s in secondary_stories[:2]
        ]
        for role, st in stories_to_record:
            toks_json = json.dumps(st.get("topic_tokens") or [])
            metrics_json = json.dumps(st.get("snapshot_metrics") or {})
            url_hashes = st.get("url_hashes") or [""]
            cves = st.get("cves") or [""]

            # Record primary canonical item_key plus all clustered aliases/CVEs/URL hashes
            seen_keys: Set[str] = set()
            all_keys = list(dict.fromkeys([str(st.get("item_key") or "")] + list(st.get("item_keys") or [])))
            for idx, ikey in enumerate(all_keys):
                if not ikey or ikey in seen_keys:
                    continue
                seen_keys.add(ikey)
                conn.execute(
                    """
                    INSERT INTO published_story_items (
                        edition_id, item_key, item_type, role, title,
                        url_hash, cve_id, topic_tokens_json, snapshot_metrics_json, published_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        edition_id,
                        ikey,
                        str(st.get("item_type") or "cluster_member"),
                        role,
                        str(st.get("title") or ""),
                        str(url_hashes[0]) if idx == 0 else "",
                        str(cves[0]).upper() if (idx == 0 and cves[0]) else "",
                        toks_json if idx == 0 else "[]",
                        metrics_json if idx == 0 else "{}",
                        now_iso,
                    ),
                )
            for extra_uh in url_hashes[1:]:
                if extra_uh:
                    conn.execute(
                        """
                        INSERT INTO published_story_items (
                            edition_id, item_key, item_type, role, title,
                            url_hash, cve_id, topic_tokens_json, snapshot_metrics_json, published_at
                        ) VALUES (?, ?, 'article_url', ?, ?, ?, '', '[]', '{}', ?)
                        """,
                        (edition_id, f"article:{extra_uh}", role, str(st.get("title") or ""), extra_uh, now_iso),
                    )
            for extra_cve in cves[1:]:
                if extra_cve:
                    cu = str(extra_cve).upper()
                    conn.execute(
                        """
                        INSERT INTO published_story_items (
                            edition_id, item_key, item_type, role, title,
                            url_hash, cve_id, topic_tokens_json, snapshot_metrics_json, published_at
                        ) VALUES (?, ?, 'cve', ?, ?, '', ?, '[]', ?, ?)
                        """,
                        (edition_id, f"cve:{cu}", role, str(st.get("title") or ""), cu, metrics_json, now_iso),
                    )

        conn.commit()
        return edition_id

    def run_daily_pipeline(
        self,
        *,
        days: int = 1,
        dedup_days: int = 30,
        max_candidates: int = 8,
        max_enrich: int = 6,
        use_llm: bool = True,
        llm_model: Optional[str] = None,
        llm_provider: str = "auto",
        dry_run: bool = False,
        enrich_candidates: bool = True,
        scope: str = "all",
        domain: Optional[str] = None,
    ) -> Dict[str, Any]:
        ensure_news_tables(self.db.conn)
        edition_date = _utc_now().strftime("%Y-%m-%d")
        dom_list = _resolve_domain_filter(domain)
        eff_scope = str(scope or "all").strip().lower()
        if eff_scope not in ("all", "cve", "intel"):
            eff_scope = "all"
        if dom_list == ["cve"] and eff_scope == "all":
            eff_scope = "cve"

        enrichment_notes: List[str] = []
        if enrich_candidates and self.collector is not None:
            enr_types = ("vulnerability",) if eff_scope == "cve" else ("vulnerability", "indicator")
            enrichment_notes = run_daily_enrichment(
                self.db,
                self.collector,
                days=days,
                dedup_days=dedup_days,
                max_enrich=max_enrich,
                entity_types=enr_types,
            )

        collected = collect_daily_news_candidates(
            self.db,
            days=days,
            dedup_days=dedup_days,
            scope=eff_scope,
            domain=",".join(dom_list) if dom_list else None,
        )
        candidates = collected["candidates"][: max(1, int(max_candidates))]
        suppressed = collected["suppressed_duplicates"]
        recent_headlines = collected["recent_headlines"]

        if not candidates:
            dom_msg = f", domain={','.join(dom_list)}" if dom_list else ""
            return {
                "status": "NO_NEW_STORIES",
                "edition_id": None,
                "edition_date": edition_date,
                "dry_run": bool(dry_run),
                "scope": eff_scope,
                "domains": dom_list,
                "headline": None,
                "markdown": None,
                "lead_story": None,
                "secondary_stories": [],
                "selection": None,
                "llm_metadata": None,
                "candidates_evaluated": 0,
                "suppressed_duplicates": suppressed,
                "enrichment_notes": enrichment_notes,
                "message": (
                    f"No new or materially updated threat stories found in the last {days} day(s) "
                    f"(scope={eff_scope}{dom_msg}; {len(suppressed)} previously covered item(s) suppressed to prevent repetition)."
                ),
            }

        cand_by_id = {str(c.get("story_id")): c for c in candidates if c.get("story_id")}

        def _prepare_cve_detail_and_briefing(lead: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
            primary_cve = str((lead.get("cves") or [""])[0]).upper()
            hydrated: Optional[Dict[str, Any]] = None
            if primary_cve and enrich_candidates and self.collector is not None:
                try:
                    hydrated = fetch_cve_detail_record(self.db, self.collector.http, primary_cve)
                except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError):
                    hydrated = None
            if not hydrated and primary_cve:
                hydrated = load_local_cve_detail(self.db, primary_cve)
            if hydrated:
                brief = hydrated.get("briefing") or build_cve_briefing(hydrated)
                return hydrated, brief
            fallback_brief = build_cve_briefing(lead)
            return lead, fallback_brief

        if use_llm:
            selection = select_news_story_with_llm(
                candidates,
                recent_headlines=recent_headlines,
                model=llm_model,
                provider=llm_provider,
            )
            lead_id = str(selection.get("lead_story_id") or candidates[0]["story_id"])
            lead_story = cand_by_id.get(lead_id, candidates[0])
            secondary_stories = [
                cand_by_id[sid]
                for sid in (selection.get("secondary_story_ids") or [])
                if sid in cand_by_id and sid != lead_story.get("story_id")
            ]

            if eff_scope == "cve":
                cve_det, cve_brief = _prepare_cve_detail_and_briefing(lead_story)
                draft = draft_cve_analysis_with_llm(
                    cve_det,
                    cve_brief,
                    edition_date=edition_date,
                    secondary_cves=secondary_stories,
                    model=llm_model,
                    provider=llm_provider,
                )
            else:
                draft = draft_news_article_with_llm(
                    lead_story,
                    secondary_stories=secondary_stories,
                    editorial_angle=str(selection.get("editorial_angle") or ""),
                    edition_date=edition_date,
                    model=llm_model,
                    provider=llm_provider,
                )
            if draft.get("status") != "OK" or not draft.get("markdown"):
                return {
                    "status": "LLM_ERROR",
                    "edition_id": None,
                    "edition_date": edition_date,
                    "dry_run": bool(dry_run),
                    "scope": eff_scope,
                    "domains": dom_list,
                    "headline": lead_story.get("title"),
                    "markdown": None,
                    "lead_story": lead_story,
                    "secondary_stories": secondary_stories,
                    "selection": selection,
                    "llm_metadata": {
                        "provider": draft.get("provider"),
                        "model": draft.get("model"),
                        "local_private": draft.get("local_private"),
                        "error": draft.get("error"),
                    },
                    "candidates_evaluated": len(candidates),
                    "suppressed_duplicates": suppressed,
                    "enrichment_notes": enrichment_notes,
                    "message": str(draft.get("error") or "Local LLM failed to draft news article."),
                }
            headline = str(draft["headline"])
            markdown_body = str(draft["markdown"])
        else:
            lead_story = candidates[0]
            secondary_stories = candidates[1:3]
            selection = {
                "status": "OK",
                "provider": "deterministic",
                "model": "none",
                "local_private": True,
                "selection_mode": "deterministic",
                "lead_story_id": lead_story.get("story_id"),
                "secondary_story_ids": [s.get("story_id") for s in secondary_stories],
                "selection_rationale": f"Selected top scored story ({lead_story.get('editorial_score')}/100) in non-LLM mode.",
                "editorial_angle": str(lead_story.get("material_update_reason") or lead_story.get("category") or "daily threat brief"),
                "skipped_reasons": {},
                "error": None,
            }
            if eff_scope == "cve":
                cve_det, cve_brief = _prepare_cve_detail_and_briefing(lead_story)
                cve_id = str(cve_det.get("id") or (lead_story.get("cves") or ["CVE"])[0]).upper()
                headline = f"{cve_id}: {cve_brief.get('headline') or lead_story.get('title')}"
                markdown_body = _render_deterministic_cve_article(
                    cve_det,
                    cve_brief,
                    secondary_cves=secondary_stories,
                    edition_date=edition_date,
                )
            else:
                headline = str(lead_story.get("title") or "Horus-Intel Threat Brief")
                if dom_list:
                    dom_tag = f"[{', '.join(d.upper() for d in dom_list)}] "
                    if not headline.startswith(dom_tag):
                        headline = f"{dom_tag}{headline}"
                markdown_body = _render_deterministic_news_article(
                    lead_story,
                    secondary_stories=secondary_stories,
                    edition_date=edition_date,
                )
            draft = {
                "status": "OK",
                "provider": "deterministic",
                "model": "none",
                "local_private": True,
                "headline": headline,
                "markdown": markdown_body,
                "error": None,
            }

        edition_id: Optional[int] = None
        if not dry_run:
            edition_id = self._record_edition(
                edition_date=edition_date,
                headline=headline,
                lead_story=lead_story,
                secondary_stories=secondary_stories,
                selection=selection,
                draft=draft,
                markdown_body=markdown_body,
            )

        return {
            "status": "DRY_RUN" if dry_run else "PUBLISHED",
            "edition_id": edition_id,
            "edition_date": edition_date,
            "dry_run": bool(dry_run),
            "scope": eff_scope,
            "domains": dom_list,
            "headline": headline,
            "markdown": markdown_body,
            "lead_story": lead_story,
            "secondary_stories": secondary_stories,
            "selection": selection,
            "llm_metadata": {
                "provider": draft.get("provider"),
                "model": draft.get("model"),
                "local_private": bool(draft.get("local_private", True)),
                "selection_mode": selection.get("selection_mode"),
            },
            "candidates_evaluated": len(candidates),
            "suppressed_duplicates": suppressed,
            "enrichment_notes": enrichment_notes,
        }
