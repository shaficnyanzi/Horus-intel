"""
Local Analyst Case & Investigation Notebook Engine
===================================================
Provides zero-dependency persistent investigation notebooks inside SQLite:
  - Create & track cases (`OPEN`, `IN_PROGRESS`, `CONTAINED`, `CLOSED`)
  - Pin CTI entities, CVEs, cloud principals, or raw observables with context notes
  - Append timestamped analyst timeline notes
  - Export complete cases to Markdown briefings or STIX 2.1 JSON bundles
"""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
import uuid
from typing import Any, Dict, List, Optional

from cti.governance import normalize_tlp
from cti.models import export_stix21_bundle

VALID_CASE_STATUSES = ("OPEN", "IN_PROGRESS", "CONTAINED", "CLOSED")
VALID_CASE_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def has_case_tables(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='analyst_cases'"
    ).fetchone()
    return row is not None


def ensure_case_tables(conn: sqlite3.Connection) -> None:
    """Create `analyst_cases`, `case_items`, and `case_notes` tables lazily if absent."""
    with conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS analyst_cases (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'OPEN',
                severity TEXT NOT NULL DEFAULT 'MEDIUM',
                tlp TEXT NOT NULL DEFAULT 'TLP:AMBER',
                summary TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS case_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT NOT NULL,
                entity_id TEXT,
                entity_name TEXT NOT NULL,
                entity_type TEXT DEFAULT '',
                note TEXT DEFAULT '',
                pinned_at TEXT NOT NULL,
                FOREIGN KEY (case_id) REFERENCES analyst_cases(id) ON DELETE CASCADE
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS case_notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT NOT NULL,
                author TEXT NOT NULL DEFAULT 'analyst',
                content TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (case_id) REFERENCES analyst_cases(id) ON DELETE CASCADE
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_case_items_case_id ON case_items(case_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_case_notes_case_id ON case_notes(case_id)")


def create_case(
    conn: sqlite3.Connection,
    title: str,
    *,
    severity: str = "MEDIUM",
    tlp: str = "TLP:AMBER",
    summary: str = "",
) -> Dict[str, Any]:
    """Create and persist a new analyst investigation case."""
    clean_title = str(title or "").strip()
    if not clean_title:
        raise ValueError("Case title cannot be empty.")
    sev = str(severity or "MEDIUM").strip().upper()
    if sev not in VALID_CASE_SEVERITIES:
        raise ValueError(f"Invalid case severity '{severity}'. Expected one of {VALID_CASE_SEVERITIES}.")
    eff_tlp = normalize_tlp(tlp, default="TLP:AMBER")
    now_iso = _utc_now_iso()
    date_tag = now_iso[:10].replace("-", "")
    case_id = f"CASE-{date_tag}-{uuid.uuid4().hex[:6].upper()}"

    ensure_case_tables(conn)
    with conn:
        conn.execute(
            """
            INSERT INTO analyst_cases (id, title, status, severity, tlp, summary, created_at, updated_at)
            VALUES (?, ?, 'OPEN', ?, ?, ?, ?, ?)
            """,
            (case_id, clean_title, sev, eff_tlp, str(summary or "").strip(), now_iso, now_iso),
        )
    return {
        "id": case_id,
        "title": clean_title,
        "status": "OPEN",
        "severity": sev,
        "tlp": eff_tlp,
        "summary": str(summary or "").strip(),
        "created_at": now_iso,
        "updated_at": now_iso,
        "items": [],
        "notes": [],
    }


def list_cases(
    conn: sqlite3.Connection,
    *,
    status: Optional[str] = None,
    limit: int = 50,
) -> List[Dict[str, Any]]:
    """List persisted investigation cases with item and note counts."""
    if not has_case_tables(conn):
        return []
    params: List[Any] = []
    where_sql = ""
    if status:
        st_u = str(status).strip().upper()
        where_sql = "WHERE c.status = ?"
        params.append(st_u)
    params.append(max(1, min(int(limit), 500)))

    rows = conn.execute(
        f"""
        SELECT c.*,
               (SELECT COUNT(*) FROM case_items ci WHERE ci.case_id = c.id) AS item_count,
               (SELECT COUNT(*) FROM case_notes cn WHERE cn.case_id = c.id) AS note_count
        FROM analyst_cases c
        {where_sql}
        ORDER BY c.updated_at DESC, c.created_at DESC
        LIMIT ?
        """,
        params,
    ).fetchall()
    return [dict(r) for r in rows]


def _resolve_case_row(conn: sqlite3.Connection, case_id: str) -> Optional[Dict[str, Any]]:
    if not has_case_tables(conn):
        return None
    row = conn.execute(
        "SELECT * FROM analyst_cases WHERE LOWER(id) = LOWER(?)",
        (str(case_id or "").strip(),),
    ).fetchone()
    return dict(row) if row else None


def get_case(db: Any, case_id: str) -> Optional[Dict[str, Any]]:
    """Load full case details, hydrating pinned items against `CTIGraphDB` entities."""
    conn = db.conn
    case_row = _resolve_case_row(conn, case_id)
    if not case_row:
        return None

    raw_items = conn.execute(
        "SELECT * FROM case_items WHERE case_id = ? ORDER BY id ASC",
        (case_row["id"],),
    ).fetchall()
    hydrated_items: List[Dict[str, Any]] = []
    for r in raw_items:
        it = dict(r)
        ent = None
        if it.get("entity_id"):
            ent = conn.execute("SELECT * FROM entities WHERE id = ?", (it["entity_id"],)).fetchone()
        if ent is None and it.get("entity_name"):
            ent = conn.execute(
                "SELECT * FROM entities WHERE LOWER(canonical_name) = LOWER(?) LIMIT 1",
                (it["entity_name"],),
            ).fetchone()
        if ent is not None:
            rel_cnt = conn.execute(
                "SELECT COUNT(*) FROM relationships WHERE source_id = ? OR target_id = ?",
                (ent["id"], ent["id"]),
            ).fetchone()[0]
            try:
                attrs = json.loads(ent["attributes_json"] or "{}")
            except (json.JSONDecodeError, TypeError, ValueError):
                attrs = {}
            it["resolved_entity"] = {
                "id": ent["id"],
                "canonical_name": ent["canonical_name"],
                "entity_type": ent["entity_type"],
                "confidence_score": round(float(ent["confidence_score"] or 50.0), 1),
                "tlp": attrs.get("tlp") or "TLP:CLEAR",
                "relationship_count": int(rel_cnt),
                "description": ent["description"] or "",
            }
        else:
            it["resolved_entity"] = None
        hydrated_items.append(it)

    notes = [
        dict(n)
        for n in conn.execute(
            "SELECT * FROM case_notes WHERE case_id = ? ORDER BY id ASC",
            (case_row["id"],),
        ).fetchall()
    ]
    case_row["items"] = hydrated_items
    case_row["notes"] = notes
    return case_row


def pin_entity_to_case(
    db: Any,
    case_id: str,
    entity_query: str,
    *,
    note: str = "",
) -> Dict[str, Any]:
    """Pin an entity (resolved in `CTIGraphDB` if found, or raw observable) to a case."""
    conn = db.conn
    ensure_case_tables(conn)
    case_row = _resolve_case_row(conn, case_id)
    if not case_row:
        raise ValueError(f"Case '{case_id}' not found.")

    clean_q = str(entity_query or "").strip()
    if not clean_q:
        raise ValueError("Specify an entity name, CVE, or observable to pin.")

    ent = db.find_entity(clean_q) if hasattr(db, "find_entity") else None
    ent_id = str(ent["id"]) if ent else None
    ent_name = str(ent["canonical_name"]) if ent else clean_q
    ent_type = str(ent["entity_type"]) if ent else "observable"
    now_iso = _utc_now_iso()

    with conn:
        cur = conn.execute(
            """
            INSERT INTO case_items (case_id, entity_id, entity_name, entity_type, note, pinned_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (case_row["id"], ent_id, ent_name, ent_type, str(note or "").strip(), now_iso),
        )
        conn.execute(
            "UPDATE analyst_cases SET updated_at = ? WHERE id = ?",
            (now_iso, case_row["id"]),
        )
    return {
        "id": cur.lastrowid,
        "case_id": case_row["id"],
        "entity_id": ent_id,
        "entity_name": ent_name,
        "entity_type": ent_type,
        "note": str(note or "").strip(),
        "pinned_at": now_iso,
        "resolved_in_graph": ent is not None,
    }


def add_case_note(
    conn: sqlite3.Connection,
    case_id: str,
    content: str,
    *,
    author: str = "analyst",
) -> Dict[str, Any]:
    """Append a timestamped analyst note to a case."""
    ensure_case_tables(conn)
    case_row = _resolve_case_row(conn, case_id)
    if not case_row:
        raise ValueError(f"Case '{case_id}' not found.")
    clean_content = str(content or "").strip()
    if not clean_content:
        raise ValueError("Note content cannot be empty.")
    now_iso = _utc_now_iso()
    with conn:
        cur = conn.execute(
            """
            INSERT INTO case_notes (case_id, author, content, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (case_row["id"], str(author or "analyst").strip(), clean_content, now_iso),
        )
        conn.execute(
            "UPDATE analyst_cases SET updated_at = ? WHERE id = ?",
            (now_iso, case_row["id"]),
        )
    return {
        "id": cur.lastrowid,
        "case_id": case_row["id"],
        "author": str(author or "analyst").strip(),
        "content": clean_content,
        "created_at": now_iso,
    }


def update_case_status(
    conn: sqlite3.Connection,
    case_id: str,
    status: str,
) -> Dict[str, Any]:
    """Transition an analyst case status (`OPEN`, `IN_PROGRESS`, `CONTAINED`, `CLOSED`)."""
    ensure_case_tables(conn)
    case_row = _resolve_case_row(conn, case_id)
    if not case_row:
        raise ValueError(f"Case '{case_id}' not found.")
    new_status = str(status or "").strip().upper()
    if new_status not in VALID_CASE_STATUSES:
        raise ValueError(f"Invalid case status '{status}'. Expected one of {VALID_CASE_STATUSES}.")
    now_iso = _utc_now_iso()
    with conn:
        conn.execute(
            "UPDATE analyst_cases SET status = ?, updated_at = ? WHERE id = ?",
            (new_status, now_iso, case_row["id"]),
        )
    case_row["status"] = new_status
    case_row["updated_at"] = now_iso
    return case_row


def export_case_markdown(db: Any, case_id: str) -> str:
    """Export an investigation case, pinned observables, and timeline notes to Markdown."""
    case_data = get_case(db, case_id)
    if not case_data:
        raise ValueError(f"Case '{case_id}' not found.")

    lines: List[str] = [
        f"# Horus-Intel Case Briefing: {case_data['title']} (`{case_data['id']}`)",
        "",
        f"- **Status:** `{case_data['status']}` | **Severity:** `{case_data['severity']}` | **Handling:** `{case_data['tlp']}`",
        f"- **Created:** `{case_data['created_at']}` | **Updated:** `{case_data['updated_at']}`",
    ]
    if case_data.get("summary"):
        lines.extend(["", "## Summary", "", case_data["summary"]])

    lines.extend(["", "## Pinned Observables & Graph Entities", ""])
    items = case_data.get("items") or []
    if items:
        lines.append("| Entity / Observable | Type | Confidence | Relationships | Pinned Note |")
        lines.append("| :--- | :--- | ---: | ---: | :--- |")
        for it in items:
            res = it.get("resolved_entity") or {}
            conf = f"{res['confidence_score']}/100" if res else "Unmatched"
            rcnt = str(res.get("relationship_count", 0)) if res else "0"
            note_clean = str(it.get("note") or "").replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| `{it['entity_name']}` | `{it.get('entity_type') or 'observable'}` | {conf} | {rcnt} | {note_clean} |"
            )
    else:
        lines.append("- No entities pinned yet.")

    lines.extend(["", "## Analyst Investigation Timeline Notes", ""])
    notes = case_data.get("notes") or []
    if notes:
        for n in notes:
            lines.append(f"- **[{n['created_at']}] `{n['author']}`:** {n['content']}")
    else:
        lines.append("- No notes recorded yet.")

    return "\n".join(lines) + "\n"


def export_case_stix(db: Any, case_id: str) -> Dict[str, Any]:
    """Export resolved pinned entities and connecting graph relationships as a STIX 2.1 Bundle."""
    case_data = get_case(db, case_id)
    if not case_data:
        raise ValueError(f"Case '{case_id}' not found.")

    ent_ids = sorted(
        {
            str(it["resolved_entity"]["id"])
            for it in (case_data.get("items") or [])
            if isinstance(it.get("resolved_entity"), dict) and it["resolved_entity"].get("id")
        }
    )
    if not ent_ids:
        return {"type": "bundle", "id": f"bundle--case-{case_data['id'].lower()}", "objects": []}

    ph = ",".join("?" for _ in ent_ids)
    entities = [
        dict(r)
        for r in db.conn.execute(f"SELECT * FROM entities WHERE id IN ({ph})", ent_ids).fetchall()
    ]
    relationships = [
        dict(r)
        for r in db.conn.execute(
            f"SELECT * FROM relationships WHERE source_id IN ({ph}) AND target_id IN ({ph})",
            ent_ids + ent_ids,
        ).fetchall()
    ]
    for rel in relationships:
        rel["validity_intervals"] = db.get_relationship_validity_intervals(rel["id"])
        rel["evidence"] = [
            dict(ev)
            for ev in db.conn.execute(
                "SELECT * FROM relationship_evidence WHERE relationship_id = ?", (rel["id"],)
            ).fetchall()
        ]
    return export_stix21_bundle(entities, relationships)
