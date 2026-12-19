"""
SQLite FTS5 Full-Text Search Index & Fallback Query Engine
=========================================================
Indexes canonical names, display names, aliases, descriptions, CVE summaries,
advisory bodies, packages, and attribute metadata inside `entities_fts` using
`unicode61` with cyber-observable tokenchars (`-`, `_`, `.`, `:`, `/`) for
sub-5ms full-text search across the workstation threat graph.
"""

from __future__ import annotations

import json
import re
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

_SEARCH_TOKEN_RE = re.compile(r"[A-Za-z0-9_.\-:/@]+")


def _extract_attributes_text(attributes_json: Optional[str]) -> str:
    if not attributes_json:
        return ""
    try:
        attrs = json.loads(attributes_json)
    except (json.JSONDecodeError, TypeError, ValueError):
        return str(attributes_json)[:1200]
    if not isinstance(attrs, dict):
        return ""
    parts: List[str] = []
    for key in (
        "cve_id",
        "ghsa_id",
        "osv_id",
        "vendor",
        "product",
        "ecosystem",
        "package_name",
        "c2_framework",
        "agentic_tool",
        "tlp",
        "primary_domain",
        "url",
    ):
        val = attrs.get(key)
        if val not in (None, "", [], {}):
            parts.append(str(val))
    for list_key in ("packages", "intel_domains", "aliases", "cwe_ids", "osv_fixed_versions"):
        val = attrs.get(list_key)
        if isinstance(val, list) and val:
            parts.extend(str(x) for x in val[:25] if x)
    return " ".join(parts)[:1500]


def has_fts5_index(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='entities_fts'"
    ).fetchone()
    return row is not None


def ensure_fts5_index(conn: sqlite3.Connection) -> bool:
    """Create the `entities_fts` virtual table if missing. Returns True if newly created."""
    existed = has_fts5_index(conn)
    with conn:
        conn.execute(
            """
            CREATE VIRTUAL TABLE IF NOT EXISTS entities_fts USING fts5(
                entity_id UNINDEXED,
                canonical_name,
                display_name,
                entity_type,
                description,
                aliases,
                attributes_text,
                tokenize="unicode61 tokenchars '-_.:/@'"
            )
            """
        )
    return not existed


def _is_expired_entity(attributes_json: Optional[str]) -> bool:
    """Return True if entity attributes mark a bulk ephemeral indicator as expired."""
    if not attributes_json:
        return False
    try:
        attrs = json.loads(attributes_json)
    except (json.JSONDecodeError, TypeError, ValueError):
        return False
    return isinstance(attrs, dict) and str(attrs.get("lifecycle_state") or "").lower() == "expired"


def _extract_display_name(attributes_json: Optional[str], original_value: Optional[str]) -> str:
    if attributes_json:
        try:
            attrs = json.loads(attributes_json)
            if isinstance(attrs, dict) and attrs.get("display_name"):
                return str(attrs["display_name"])
        except (json.JSONDecodeError, ValueError, TypeError, KeyError):
            pass
    return str(original_value or "")


def index_entity_in_fts5(conn: sqlite3.Connection, entity_id: str) -> None:
    """Synchronize a single active entity row (and its aliases) into `entities_fts`."""
    row = conn.execute(
        """
        SELECT id, canonical_name, original_value, entity_type, description, attributes_json
        FROM entities WHERE id = ?
        """,
        (entity_id,),
    ).fetchone()
    if not row:
        return
    if _is_expired_entity(row["attributes_json"]):
        with conn:
            conn.execute("DELETE FROM entities_fts WHERE entity_id = ?", (entity_id,))
        return
    alias_rows = conn.execute(
        "SELECT COALESCE(NULLIF(alias_display, ''), alias_norm) FROM entity_aliases WHERE entity_id = ?",
        (entity_id,),
    ).fetchall()
    alias_text = " ".join(str(r[0]) for r in alias_rows if r and r[0])
    display_name = _extract_display_name(row["attributes_json"], row["original_value"])
    attr_text = _extract_attributes_text(row["attributes_json"])

    with conn:
        conn.execute("DELETE FROM entities_fts WHERE entity_id = ?", (entity_id,))
        conn.execute(
            """
            INSERT INTO entities_fts (
                entity_id, canonical_name, display_name, entity_type,
                description, aliases, attributes_text
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(row["id"]),
                str(row["canonical_name"] or ""),
                display_name,
                str(row["entity_type"] or ""),
                str(row["description"] or "")[:2000],
                alias_text[:1000],
                attr_text,
            ),
        )


def rebuild_fts5_index(conn: sqlite3.Connection) -> int:
    """Build or completely rebuild `entities_fts` from `entities` and `entity_aliases`."""
    ensure_fts5_index(conn)
    alias_map: Dict[str, List[str]] = {}
    for arow in conn.execute(
        "SELECT entity_id, COALESCE(NULLIF(alias_display, ''), alias_norm) FROM entity_aliases"
    ).fetchall():
        alias_map.setdefault(str(arow[0]), []).append(str(arow[1]))

    ent_rows = conn.execute(
        "SELECT id, canonical_name, original_value, entity_type, description, attributes_json FROM entities"
    ).fetchall()

    payload = [
        (
            str(r["id"]),
            str(r["canonical_name"] or ""),
            _extract_display_name(r["attributes_json"], r["original_value"]),
            str(r["entity_type"] or ""),
            str(r["description"] or "")[:2000],
            " ".join(alias_map.get(str(r["id"]), []))[:1000],
            _extract_attributes_text(r["attributes_json"]),
        )
        for r in ent_rows
        if not _is_expired_entity(r["attributes_json"])
    ]

    with conn:
        conn.execute("DELETE FROM entities_fts")
        conn.executemany(
            """
            INSERT INTO entities_fts (
                entity_id, canonical_name, display_name, entity_type,
                description, aliases, attributes_text
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            payload,
        )
    return len(payload)


def _build_fts5_match_expr(raw_query: str) -> str:
    """Convert raw analyst input into a safe FTS5 prefix-quoted MATCH expression."""
    tokens = _SEARCH_TOKEN_RE.findall(str(raw_query or "").strip())
    if not tokens:
        return ""
    clauses: List[str] = []
    for tok in tokens[:8]:
        esc = tok.replace('"', '""')
        clauses.append(f'"{esc}"*')
    return " AND ".join(clauses)


def _escape_like(raw: str) -> str:
    return str(raw or "").replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def fts5_search_entities(
    conn: sqlite3.Connection,
    query: str,
    *,
    entity_type: Optional[str] = None,
    limit: int = 25,
) -> Tuple[List[Dict[str, Any]], str]:
    """
    Execute BM25-ranked full-text search via `entities_fts` when indexed,
    falling back safely to escaped `LIKE` queries across canonical names,
    descriptions, aliases, and attributes if `entities_fts` is absent or unindexed.
    """
    q_clean = str(query or "").strip()
    eff_limit = max(1, min(int(limit), 500))
    if not q_clean:
        return [], "empty"

    if has_fts5_index(conn):
        fts_expr = _build_fts5_match_expr(q_clean)
        if fts_expr:
            try:
                sql = """
                    SELECT e.*
                    FROM entities_fts f
                    JOIN entities e ON e.id = f.entity_id
                    WHERE entities_fts MATCH ?
                """
                params: List[Any] = [fts_expr]
                if entity_type:
                    sql += " AND e.entity_type = ?"
                    params.append(entity_type)
                sql += " ORDER BY bm25(entities_fts, 0.0, 10.0, 6.0, 2.0, 4.0, 8.0, 5.0), e.confidence_score DESC LIMIT ?"
                params.append(eff_limit)
                rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
                if rows:
                    return rows, "fts5"
            except sqlite3.OperationalError:
                pass

    like_term = f"%{_escape_like(q_clean.lower())}%"
    params_like: List[Any] = [like_term, like_term, like_term, like_term, like_term]
    type_clause = ""
    if entity_type:
        type_clause = " AND entity_type = ?"
        params_like.append(entity_type)
    params_like.append(eff_limit)

    rows_like = conn.execute(
        f"""
        SELECT * FROM entities
        WHERE COALESCE(json_extract(attributes_json, '$.lifecycle_state'), 'active') != 'expired'
          AND (
            LOWER(canonical_name) LIKE ? ESCAPE '\\'
            OR LOWER(COALESCE(original_value, '')) LIKE ? ESCAPE '\\'
            OR LOWER(COALESCE(description, '')) LIKE ? ESCAPE '\\'
            OR LOWER(COALESCE(attributes_json, '')) LIKE ? ESCAPE '\\'
            OR id IN (
                SELECT entity_id FROM entity_aliases
                WHERE alias_norm LIKE ? ESCAPE '\\'
            )
        ){type_clause}
        ORDER BY confidence_score DESC, last_seen_at DESC
        LIMIT ?
        """,
        params_like,
    ).fetchall()
    return [dict(r) for r in rows_like], "like"
