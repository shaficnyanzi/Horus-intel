"""
Versioned, Recoverable SQLite Database Migration & Backup Manager
=================================================================
Implements Phase 1 database safety requirements:
  1. Verified pre-migration SQLite backups with SHA-256 checksum & PRAGMA integrity_check.
  2. Versioned schema migrations tracked in `schema_migrations`.
  3. Non-destructive schema evolution preserving all historical records.
  4. Correction of unsupported legacy `T1580` fallback assignments while preserving
     legitimate evidence-backed ATT&CK mappings and retaining historical relationship rows.
  5. Deterministic rollback / recovery procedure verified by checksum and row counts.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import shutil
import sqlite3
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

MIGRATION_V1_VERSION = 1
MIGRATION_V1_NAME = "v1_phase1_foundation_and_provenance"

MIGRATION_V2_VERSION = 2
MIGRATION_V2_NAME = "v2_phase1_1_targeted_remediation"

DUPLICATE_SOURCE_MERGE_MAP: Dict[str, str] = {
    "abuse.ch-feodotracker": "abusech-feodo",
    "urlhaus": "abusech-urlhaus",
    "wiz-cloud-threat-research": "wiz-rss",
    "datadog-security-labs": "datadog-rss",
    "palo-alto-unit-42": "unit42-rss",
}

UNSUPPORTED_KB_T1580_ENTITIES: Tuple[str, ...] = (
    "Cobalt Strike",
    "QakBot",
    "Emotet",
    "BlackCat",
    "AsyncRAT",
    "Sliver",
    "Operation MidnightEclipse",
    "APT28",
    "Volt Typhoon",
    "Lazarus Group",
)

CORE_TABLES_TO_VERIFY: Tuple[str, ...] = (
    "articles",
    "cves",
    "indicators",
    "sync_runs",
    "sources",
    "entities",
    "entity_aliases",
    "entity_observations",
    "relationships",
    "relationship_evidence",
    "relationship_validity",
)


def now_utc_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_file_sha256(path: Path) -> str:
    """Compute the SHA-256 hex digest of a file on disk."""
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_sqlite_integrity(db_path: Path) -> Tuple[bool, str]:
    """Run SQLite `PRAGMA integrity_check;` on `db_path`."""
    if not db_path.exists():
        return False, f"Database file does not exist: {db_path}"
    conn = sqlite3.connect(str(db_path))
    try:
        row = conn.execute("PRAGMA integrity_check;").fetchone()
        status = str(row[0]) if row else "unknown"
        return status.lower() == "ok", status
    finally:
        conn.close()


def get_table_counts(conn: sqlite3.Connection) -> Dict[str, int]:
    """Return exact row counts for all existing tables in the SQLite database."""
    counts: Dict[str, int] = {}
    cur = conn.cursor()
    tables = [
        str(r[0])
        for r in cur.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    ]
    for tbl in sorted(tables):
        cnt = int(cur.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
        counts[tbl] = cnt
    return counts


def create_verified_backup(
    db_path: Path,
    backup_dir: Optional[Path] = None,
    label: str = "pre_migration",
    keep_last: int = 5,
) -> Dict[str, Any]:
    """
    Create a binary backup of `db_path`, verify its SHA-256 checksum matches
    the source database, run `PRAGMA integrity_check` on both files, and prune
    old `.db` backups in `backup_dir` beyond the newest `keep_last` (when > 0).
    """
    if not db_path.exists():
        raise FileNotFoundError(f"Cannot back up non-existent database: {db_path}")

    src_ok, src_msg = verify_sqlite_integrity(db_path)
    if not src_ok:
        raise RuntimeError(f"Source database failed integrity_check before backup: {src_msg}")

    target_dir = backup_dir or (db_path.parent / "backups")
    target_dir.mkdir(parents=True, exist_ok=True)
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_path = target_dir / f"{db_path.stem}_{label}_{ts}.db"
    if backup_path.exists():
        suffix = 1
        while (target_dir / f"{db_path.stem}_{label}_{ts}_{suffix}.db").exists():
            suffix += 1
        backup_path = target_dir / f"{db_path.stem}_{label}_{ts}_{suffix}.db"

    shutil.copy2(db_path, backup_path)

    src_sha256 = compute_file_sha256(db_path)
    bak_sha256 = compute_file_sha256(backup_path)
    if src_sha256 != bak_sha256:
        raise RuntimeError(
            f"Backup checksum mismatch! Source={src_sha256}, Backup={bak_sha256}"
        )

    bak_ok, bak_msg = verify_sqlite_integrity(backup_path)
    if not bak_ok:
        raise RuntimeError(f"Backup database failed integrity_check: {bak_msg}")

    pruned_backups: List[str] = []
    if keep_last is not None and int(keep_last) > 0:
        retention = int(keep_last)
        candidates = sorted(
            (p for p in target_dir.glob("*.db") if p.is_file()),
            key=lambda p: (p.stat().st_mtime_ns, p.name),
            reverse=True,
        )
        # Always retain the newly created backup even if filesystem mtime granularity ties
        ordered = [backup_path] + [p for p in candidates if p != backup_path]
        for old_bak in ordered[retention:]:
            try:
                old_bak.unlink()
                pruned_backups.append(str(old_bak))
                for sidecar in (Path(f"{old_bak}-wal"), Path(f"{old_bak}-shm")):
                    if sidecar.exists():
                        sidecar.unlink()
            except OSError:
                pass

    return {
        "source_path": str(db_path),
        "backup_path": str(backup_path),
        "sha256": bak_sha256,
        "integrity_check": bak_msg,
        "created_at": now_utc_iso(),
        "pruned_backups": pruned_backups,
    }


def rollback_database_from_backup(
    db_path: Path,
    backup_path: Path,
    expected_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Recover `db_path` from `backup_path` after verifying the backup's SHA-256
    digest and SQLite integrity.
    """
    if not backup_path.exists():
        raise FileNotFoundError(f"Backup file not found: {backup_path}")

    actual_sha256 = compute_file_sha256(backup_path)
    if expected_sha256 and actual_sha256.lower() != expected_sha256.lower():
        raise RuntimeError(
            f"Rollback aborted: backup SHA-256 mismatch (expected {expected_sha256}, got {actual_sha256})"
        )

    bak_ok, bak_msg = verify_sqlite_integrity(backup_path)
    if not bak_ok:
        raise RuntimeError(f"Rollback aborted: backup failed integrity_check ({bak_msg})")

    shutil.copy2(backup_path, db_path)
    restored_sha256 = compute_file_sha256(db_path)
    if restored_sha256 != actual_sha256:
        raise RuntimeError("Rollback verification failed: restored SHA-256 does not match backup")

    restored_ok, restored_msg = verify_sqlite_integrity(db_path)
    if not restored_ok:
        raise RuntimeError(f"Restored database failed integrity_check: {restored_msg}")

    conn = sqlite3.connect(str(db_path))
    try:
        counts = get_table_counts(conn)
    finally:
        conn.close()

    return {
        "restored_path": str(db_path),
        "backup_path": str(backup_path),
        "sha256": restored_sha256,
        "integrity_check": restored_msg,
        "table_counts": counts,
    }


def _get_existing_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    return {str(r[1]) for r in rows}


def _add_column_if_missing(
    conn: sqlite3.Connection, table_name: str, column_name: str, column_def: str
) -> bool:
    existing = _get_existing_columns(conn, table_name)
    if column_name in existing:
        return False
    conn.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_def}")
    return True


def run_phase1_migration(
    db_path: Path,
    evidence_classifier: Callable[[str], Tuple[List[str], List[str]]],
    backup_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Execute Version 1 Database Foundation & Provenance Migration safely:
      1. Create verified backup if migration v1 is not yet applied.
      2. Add `schema_migrations` and `observation_history` tables.
      3. Add Phase 1 provenance, original_value, separate timestamp, and Admiralty
         credibility columns to `sources`, `indicators`, `entities`, `entity_observations`,
         `relationships`, and `relationship_evidence`.
      4. Backfill `observation_history` from existing `indicators` and `entity_observations`.
      5. Correct unsupported `T1580` fallback assignments in `cves`, `articles`, and
         `indicators`, and mark unsupported `T1580` `USES_TECHNIQUE` relationships
         as `UNVERIFIED` (`needs_review = 1`) without deleting any historical rows.
      6. Verify all historical record counts before and after migration.
    """
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY NOT NULL,
                    name TEXT NOT NULL,
                    applied_at TEXT NOT NULL,
                    backup_path TEXT,
                    backup_sha256 TEXT,
                    pre_counts_json TEXT NOT NULL,
                    post_counts_json TEXT NOT NULL,
                    notes TEXT
                )
                """
            )

        already_applied = conn.execute(
            "SELECT * FROM schema_migrations WHERE version = ?",
            (MIGRATION_V1_VERSION,),
        ).fetchone()
        if already_applied:
            return {
                "status": "already_applied",
                "version": MIGRATION_V1_VERSION,
                "name": MIGRATION_V1_NAME,
                "backup_path": already_applied["backup_path"],
                "backup_sha256": already_applied["backup_sha256"],
                "pre_counts": json.loads(already_applied["pre_counts_json"]),
                "post_counts": json.loads(already_applied["post_counts_json"]),
                "notes": json.loads(already_applied["notes"] or "{}"),
            }

        pre_counts = get_table_counts(conn)
    finally:
        conn.close()

    # Step 1: Create verified backup before modifying schema or records
    backup_info = create_verified_backup(
        db_path=db_path, backup_dir=backup_dir, label="pre_v1_migration"
    )

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        existing_tables = set(get_table_counts(conn).keys())
        added_columns: List[str] = []

        with conn:
            # 1. Create append-only `observation_history` table
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS observation_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    entity_id TEXT,
                    indicator_hash TEXT,
                    source_id TEXT NOT NULL,
                    source_name TEXT NOT NULL,
                    original_value TEXT NOT NULL,
                    normalized_value TEXT NOT NULL,
                    indicator_type TEXT DEFAULT '',
                    threat_type TEXT DEFAULT '',
                    tags_json TEXT DEFAULT '[]',
                    attributes_json TEXT DEFAULT '{}',
                    source_reliability TEXT DEFAULT 'UNKNOWN',
                    information_credibility TEXT DEFAULT 'UNKNOWN',
                    source_claim_status TEXT DEFAULT 'REPORTED',
                    is_benign_claim INTEGER DEFAULT 0,
                    published_at TEXT,
                    first_observed_at TEXT,
                    last_observed_at TEXT,
                    collected_at TEXT NOT NULL,
                    source_reference TEXT DEFAULT '',
                    evidence_snippet TEXT DEFAULT ''
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_obs_hist_entity ON observation_history(entity_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_obs_hist_norm ON observation_history(normalized_value)"
            )

            # 2. Evolve `sources` table (Two-dimensional Admiralty: reliability A-F + credibility 1-6)
            if "sources" in existing_tables:
                for col, cdef in [
                    ("information_credibility", "TEXT NOT NULL DEFAULT 'UNKNOWN'"),
                    ("credibility_note", "TEXT DEFAULT ''"),
                ]:
                    if _add_column_if_missing(conn, "sources", col, cdef):
                        added_columns.append(f"sources.{col}")

            # 3. Evolve `indicators` table (preserve original_value, all sources, and separate timestamps)
            if "indicators" in existing_tables:
                for col, cdef in [
                    ("original_value", "TEXT"),
                    ("sources_json", "TEXT DEFAULT '[]'"),
                    ("first_observed_at", "TEXT"),
                    ("last_observed_at", "TEXT"),
                    ("last_collected_at", "TEXT"),
                ]:
                    if _add_column_if_missing(conn, "indicators", col, cdef):
                        added_columns.append(f"indicators.{col}")

                conn.execute(
                    """
                    UPDATE indicators
                    SET original_value = COALESCE(original_value, indicator_value),
                        sources_json = CASE
                            WHEN sources_json IS NULL OR sources_json = '[]'
                            THEN json_array(source)
                            ELSE sources_json
                        END,
                        last_collected_at = COALESCE(last_collected_at, last_seen_at)
                    """
                )

            # 4. Evolve `entities` table
            if "entities" in existing_tables:
                for col, cdef in [
                    ("original_value", "TEXT"),
                    ("first_reported_at", "TEXT"),
                    ("last_reported_at", "TEXT"),
                    ("first_observed_at", "TEXT"),
                    ("last_observed_at", "TEXT"),
                    ("last_collected_at", "TEXT"),
                    ("source_reliability", "TEXT DEFAULT 'UNKNOWN'"),
                    ("information_credibility", "TEXT DEFAULT 'UNKNOWN'"),
                    ("evidence_credibility_score", "REAL"),
                    ("operational_relevance_score", "REAL"),
                ]:
                    if _add_column_if_missing(conn, "entities", col, cdef):
                        added_columns.append(f"entities.{col}")

                conn.execute(
                    """
                    UPDATE entities
                    SET original_value = COALESCE(original_value, canonical_name),
                        last_collected_at = COALESCE(last_collected_at, last_seen_at)
                    """
                )

            # 5. Evolve `entity_observations` table
            if "entity_observations" in existing_tables:
                for col, cdef in [
                    ("original_value", "TEXT"),
                    ("published_at", "TEXT"),
                    ("collected_at", "TEXT"),
                    ("source_reliability", "TEXT DEFAULT 'UNKNOWN'"),
                    ("information_credibility", "TEXT DEFAULT 'UNKNOWN'"),
                    ("source_claim_status", "TEXT DEFAULT 'REPORTED'"),
                    ("evidence_reference", "TEXT DEFAULT ''"),
                ]:
                    if _add_column_if_missing(conn, "entity_observations", col, cdef):
                        added_columns.append(f"entity_observations.{col}")

                conn.execute(
                    """
                    UPDATE entity_observations
                    SET original_value = COALESCE(original_value, observed_value),
                        collected_at = COALESCE(collected_at, last_observed_at)
                    """
                )

                eo_info = {
                    str(r[1]): int(r[3])
                    for r in conn.execute("PRAGMA table_info(entity_observations)").fetchall()
                }
                if eo_info.get("first_observed_at", 0) == 1 or eo_info.get("last_observed_at", 0) == 1:
                    conn.executescript(
                        """
                        CREATE TABLE entity_observations_v1_tmp (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            entity_id TEXT NOT NULL,
                            source_id TEXT NOT NULL,
                            observed_value TEXT,
                            original_value TEXT,
                            tags_json TEXT DEFAULT '[]',
                            attributes_json TEXT DEFAULT '{}',
                            source_reliability TEXT DEFAULT 'UNKNOWN',
                            information_credibility TEXT DEFAULT 'UNKNOWN',
                            source_claim_status TEXT DEFAULT 'REPORTED',
                            is_benign_claim INTEGER DEFAULT 0,
                            published_at TEXT,
                            first_observed_at TEXT,
                            last_observed_at TEXT,
                            collected_at TEXT,
                            evidence_reference TEXT DEFAULT '',
                            UNIQUE(entity_id, source_id),
                            FOREIGN KEY(entity_id) REFERENCES entities(id),
                            FOREIGN KEY(source_id) REFERENCES sources(id)
                        );
                        INSERT INTO entity_observations_v1_tmp (
                            id, entity_id, source_id, observed_value, original_value,
                            tags_json, attributes_json, source_reliability, information_credibility,
                            source_claim_status, is_benign_claim, published_at,
                            first_observed_at, last_observed_at, collected_at, evidence_reference
                        )
                        SELECT
                            id, entity_id, source_id, observed_value,
                            COALESCE(original_value, observed_value),
                            tags_json, attributes_json,
                            COALESCE(source_reliability, 'UNKNOWN'),
                            COALESCE(information_credibility, 'UNKNOWN'),
                            COALESCE(source_claim_status, 'REPORTED'),
                            is_benign_claim, published_at,
                            first_observed_at, last_observed_at,
                            COALESCE(collected_at, last_observed_at),
                            COALESCE(evidence_reference, '')
                        FROM entity_observations;
                        DROP TABLE entity_observations;
                        ALTER TABLE entity_observations_v1_tmp RENAME TO entity_observations;
                        """
                    )

            # 6. Evolve `relationships` table (Separate `source_status` from CloudSentinel `epistemic_status`)
            if "relationships" in existing_tables:
                for col, cdef in [
                    ("source_status", "TEXT DEFAULT 'REPORTED'"),
                    ("first_observed_at", "TEXT"),
                    ("last_observed_at", "TEXT"),
                    ("first_reported_at", "TEXT"),
                    ("last_reported_at", "TEXT"),
                    ("created_at", "TEXT"),
                    ("analytical_notes", "TEXT DEFAULT ''"),
                    ("needs_review", "INTEGER DEFAULT 0"),
                    ("attribution_confidence_score", "REAL"),
                ]:
                    if _add_column_if_missing(conn, "relationships", col, cdef):
                        added_columns.append(f"relationships.{col}")

                conn.execute(
                    """
                    UPDATE relationships
                    SET source_status = COALESCE(source_status, epistemic_status),
                        created_at = COALESCE(created_at, first_seen_at)
                    """
                )

            # 7. Evolve `relationship_evidence` table
            if "relationship_evidence" in existing_tables:
                for col, cdef in [
                    ("source_reference", "TEXT DEFAULT ''"),
                    ("published_at", "TEXT"),
                    ("first_observed_at", "TEXT"),
                    ("last_observed_at", "TEXT"),
                    ("collected_at", "TEXT"),
                    ("source_reliability", "TEXT DEFAULT 'UNKNOWN'"),
                    ("information_credibility", "TEXT DEFAULT 'UNKNOWN'"),
                    ("analyst_interpretation", "TEXT DEFAULT ''"),
                ]:
                    if _add_column_if_missing(conn, "relationship_evidence", col, cdef):
                        added_columns.append(f"relationship_evidence.{col}")

                conn.execute(
                    """
                    UPDATE relationship_evidence
                    SET collected_at = COALESCE(collected_at, observed_at)
                    """
                )

            # 8. Backfill append-only `observation_history` from existing `entity_observations` and `indicators`
            existing_hist_cnt = int(
                conn.execute("SELECT COUNT(*) FROM observation_history").fetchone()[0]
            )
            if existing_hist_cnt == 0 and "entity_observations" in existing_tables:
                obs_rows = conn.execute(
                    """
                    SELECT eo.*, e.canonical_name, e.sub_type, e.attributes_json AS ent_attrs,
                           s.name AS src_name, s.admiralty_reliability, s.information_credibility AS src_cred
                    FROM entity_observations eo
                    LEFT JOIN entities e ON eo.entity_id = e.id
                    LEFT JOIN sources s ON eo.source_id = s.id
                    """
                ).fetchall()
                for r in obs_rows:
                    ent_attrs = json.loads(r["ent_attrs"] or "{}")
                    orig_val = ent_attrs.get("original_display") or r["original_value"] or r["observed_value"] or r["canonical_name"] or ""
                    norm_val = r["canonical_name"] or r["observed_value"] or ""
                    conn.execute(
                        """
                        INSERT INTO observation_history (
                            entity_id, source_id, source_name, original_value, normalized_value,
                            indicator_type, threat_type, tags_json, attributes_json,
                            source_reliability, information_credibility, source_claim_status,
                            is_benign_claim, published_at, first_observed_at, last_observed_at,
                            collected_at, source_reference, evidence_snippet
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            r["entity_id"],
                            r["source_id"],
                            r["src_name"] or r["source_id"],
                            orig_val,
                            norm_val,
                            r["sub_type"] or "",
                            ent_attrs.get("threat_type", ""),
                            r["tags_json"] or "[]",
                            r["attributes_json"] or "{}",
                            r["admiralty_reliability"] or "UNKNOWN",
                            r["src_cred"] or "UNKNOWN",
                            "REPORTED",
                            int(r["is_benign_claim"] or 0),
                            ent_attrs.get("published_at") or ent_attrs.get("date_added"),
                            None,
                            None,
                            r["last_observed_at"] or now_utc_iso(),
                            ent_attrs.get("url") or "",
                            f"Migrated historical observation from {r['src_name'] or r['source_id']}",
                        ),
                    )

            # 9. Correct unsupported `T1580` fallback assignments across `cves`, `articles`, `indicators`, and `relationships`
            t1580_cleanup_stats = _cleanup_unsupported_t1580_fallbacks(
                conn, evidence_classifier, existing_tables
            )

            post_counts = get_table_counts(conn)

            # 10. Verify zero historical record loss across all core tables
            for tbl in CORE_TABLES_TO_VERIFY:
                if tbl in pre_counts:
                    if post_counts.get(tbl, 0) < pre_counts[tbl]:
                        raise RuntimeError(
                            f"Migration safety check failed: Table '{tbl}' count dropped from {pre_counts[tbl]} to {post_counts.get(tbl, 0)}"
                        )

            migration_notes = {
                "added_columns": added_columns,
                "t1580_cleanup": t1580_cleanup_stats,
            }
            conn.execute(
                """
                INSERT INTO schema_migrations (
                    version, name, applied_at, backup_path, backup_sha256,
                    pre_counts_json, post_counts_json, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    MIGRATION_V1_VERSION,
                    MIGRATION_V1_NAME,
                    now_utc_iso(),
                    backup_info["backup_path"],
                    backup_info["sha256"],
                    json.dumps(pre_counts),
                    json.dumps(post_counts),
                    json.dumps(migration_notes),
                ),
            )

        return {
            "status": "applied",
            "version": MIGRATION_V1_VERSION,
            "name": MIGRATION_V1_NAME,
            "backup_path": backup_info["backup_path"],
            "backup_sha256": backup_info["sha256"],
            "pre_counts": pre_counts,
            "post_counts": post_counts,
            "notes": migration_notes,
        }
    except Exception:
        conn.close()
        # Automatic recovery from verified backup on any failure
        rollback_database_from_backup(
            db_path=db_path,
            backup_path=Path(backup_info["backup_path"]),
            expected_sha256=backup_info["sha256"],
        )
        raise
    finally:
        conn.close()


def _cleanup_unsupported_t1580_fallbacks(
    conn: sqlite3.Connection,
    evidence_classifier: Callable[[str], Tuple[List[str], List[str]]],
    existing_tables: set[str],
) -> Dict[str, int]:
    """
    Re-evaluate records that were assigned `T1580` by the legacy default fallback.
    - Updates `cves.mitre_techniques`, `articles.mitre_techniques`, and `indicators.mitre_techniques`
      so only genuine, evidence-backed techniques remain.
    - Marks unsupported `USES_TECHNIQUE -> T1580` graph relationships as `UNVERIFIED`
      with `needs_review = 1` and explanatory `analytical_notes` (without deleting any rows).
    """
    stats = {
        "cves_corrected": 0,
        "articles_corrected": 0,
        "indicators_corrected": 0,
        "relationships_flagged_unverified": 0,
        "cooccurrence_edges_downgraded": 0,
    }

    legitimate_t1580_names: set[str] = set()

    # 1. Re-evaluate `cves`
    if "cves" in existing_tables:
        for row in conn.execute("SELECT * FROM cves").fetchall():
            old_mitre = json.loads(row["mitre_techniques"] or "[]")
            combined = f"{row['vendor']} {row['product']} {row['vulnerability_name']} {row['short_description']}"
            new_mitre, _ = evidence_classifier(combined)
            if "T1580" in new_mitre:
                legitimate_t1580_names.add(str(row["cve_id"]).strip().upper())
            if old_mitre != new_mitre:
                conn.execute(
                    "UPDATE cves SET mitre_techniques = ? WHERE cve_id = ?",
                    (json.dumps(new_mitre), row["cve_id"]),
                )
                stats["cves_corrected"] += 1

    # 2. Re-evaluate `articles`
    if "articles" in existing_tables:
        for row in conn.execute("SELECT * FROM articles").fetchall():
            old_mitre = json.loads(row["mitre_techniques"] or "[]")
            combined = f"{row['title']} {row['summary']}"
            new_mitre, _ = evidence_classifier(combined)
            if "T1580" in new_mitre:
                legitimate_t1580_names.add(str(row["title"]).strip())
            if old_mitre != new_mitre:
                conn.execute(
                    "UPDATE articles SET mitre_techniques = ? WHERE id = ?",
                    (json.dumps(new_mitre), row["id"]),
                )
                stats["articles_corrected"] += 1

    # 3. Re-evaluate `indicators`
    if "indicators" in existing_tables:
        for row in conn.execute("SELECT * FROM indicators").fetchall():
            old_mitre = json.loads(row["mitre_techniques"] or "[]")
            tags_list = json.loads(row["tags"] or "[]")
            combined = f"{row['indicator_value']} {row['threat_type']} {' '.join(str(t) for t in tags_list)}"
            new_mitre, _ = evidence_classifier(combined)
            raw_val = str(row["indicator_value"]).strip()
            clean_val = raw_val.split(" (", 1)[0] if " (" in raw_val else raw_val
            if "T1580" in new_mitre:
                legitimate_t1580_names.add(raw_val)
                legitimate_t1580_names.add(clean_val)
            if old_mitre != new_mitre:
                conn.execute(
                    "UPDATE indicators SET mitre_techniques = ? WHERE indicator_hash = ?",
                    (json.dumps(new_mitre), row["indicator_hash"]),
                )
                stats["indicators_corrected"] += 1

    # 4. Flag unsupported `USES_TECHNIQUE -> T1580` edges in `relationships` without deleting them
    if "relationships" in existing_tables and "entities" in existing_tables:
        t1580_ent = conn.execute(
            "SELECT id FROM entities WHERE entity_type = 'attack-pattern' AND canonical_name LIKE 'T1580%'"
        ).fetchone()
        if t1580_ent:
            t1580_id = str(t1580_ent["id"])
            rel_rows = conn.execute(
                """
                SELECT r.id, r.source_id, e.entity_type, e.canonical_name, e.description
                FROM relationships r
                JOIN entities e ON r.source_id = e.id
                WHERE r.target_id = ? AND r.relationship_type = 'USES_TECHNIQUE'
                  AND e.entity_type IN ('vulnerability', 'indicator', 'report')
                """,
                (t1580_id,),
            ).fetchall()

            for rel in rel_rows:
                cname = str(rel["canonical_name"]).strip()
                desc = str(rel["description"] or "")
                rechecked_mitre, _ = evidence_classifier(f"{cname} {desc}")
                is_legit = (
                    cname in legitimate_t1580_names
                    or cname.upper() in legitimate_t1580_names
                    or "T1580" in rechecked_mitre
                )
                if not is_legit:
                    conn.execute(
                        """
                        UPDATE relationships
                        SET epistemic_status = 'UNVERIFIED',
                            source_status = CASE
                                WHEN source_status IS NULL OR source_status = 'UNSUPPORTED_FALLBACK'
                                THEN CASE WHEN ? = 'vulnerability' THEN 'ASSESSED' ELSE 'REPORTED' END
                                ELSE source_status
                            END,
                            confidence_score = 15.0,
                            needs_review = 1,
                            analytical_notes = 'Legacy default T1580 fallback assignment lacked explicit T1580 evidence; downgraded to UNVERIFIED for analyst review while preserving original source claim.'
                        WHERE id = ?
                        """,
                        (rel["entity_type"], rel["id"]),
                    )
                    conn.execute(
                        """
                        UPDATE relationship_evidence
                        SET analyst_interpretation = 'Downgraded during Phase 1 migration: legacy T1580 default fallback removed; original epistemic_claim preserved.'
                        WHERE relationship_id = ?
                        """,
                        (rel["id"],),
                    )
                    stats["relationships_flagged_unverified"] += 1

        # 5. Downgrade any co-occurrence Actor->CVE or Actor->Malware edges that were marked REPORTED solely from text co-occurrence
        cooccur_rows = conn.execute(
            """
            SELECT r.id
            FROM relationships r
            JOIN relationship_evidence re ON r.id = re.relationship_id
            WHERE re.evidence_snippet LIKE 'Co-referenced in report%'
              AND r.epistemic_status != 'UNVERIFIED'
            """
        ).fetchall()
        for crow in cooccur_rows:
            conn.execute(
                """
                UPDATE relationships
                SET epistemic_status = 'UNVERIFIED',
                    confidence_score = 25.0,
                    needs_review = 1,
                    analytical_notes = 'Simple text co-occurrence in report; marked UNVERIFIED pending explicit relational evidence.'
                WHERE id = ?
                """,
                (crow["id"],),
            )
            stats["cooccurrence_edges_downgraded"] += 1

    return stats


def run_phase1_1_migration(
    db_path: Path,
    backup_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Execute Version 2 Phase 1.1 Targeted Remediation Migration safely:
      1. Create a verified backup before modifying schema or records.
      2. Task 1 (Admiralty Credibility): Remove default-generated numeric
         `information_credibility` ratings where `credibility_note` is empty;
         preserve `admiralty_reliability` independently with documented
         `reliability_rationale`.
      3. Task 2 (Duplicate Source Consolidation): Consolidate the 5 duplicate
         source pairs into canonical source records (29 -> 24), remapping all
         foreign keys across `entity_observations`, `observation_history`,
         `relationship_evidence`, and `entity_aliases` and preserving legacy IDs
         in `sources.historical_ids_json`.
      4. Task 3 (Observation History Immutability & Linkage): Move synthetic
         migration backfill notes out of `evidence_snippet` into `migration_note`
         (`is_backfill = 1`), populate `indicator_hash` and `entity_id` across
         all indicator observations, and install `BEFORE UPDATE` and `BEFORE DELETE`
         immutability triggers on `observation_history`.
      5. Task 4 (Restore Original T1580 Claims): Restore original `source_status`
         and `relationship_evidence.epistemic_claim` (`ASSESSED` on the 48 CVEs,
         `REPORTED` on the 5 FeodoTracker indicators) while keeping
         `relationships.epistemic_status = 'UNVERIFIED'` and `needs_review = 1`.
      6. Task 5 (Complete KB T1580 Remediation): Downgrade the 10 unsupported KB
         `USES_TECHNIQUE -> T1580` relationships (`Cobalt Strike`, `QakBot`,
         `Emotet`, `BlackCat`, `AsyncRAT`, `Sliver`, `Operation MidnightEclipse`,
         `APT28`, `Volt Typhoon`, `Lazarus Group`) to `epistemic_status = 'UNVERIFIED'`
         (`needs_review = 1`) while preserving their original claims and preserving
         the 6 genuine `T1580` mappings.
      7. Recompute entity and relationship confidence scores and verify zero
         historical entity, relationship, evidence, or observation loss.
    """
    from cti.database import CTIGraphDB
    from cti.models import make_entity_id
    from cti.normalizer import canonicalize_observable

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY NOT NULL,
                    name TEXT NOT NULL,
                    applied_at TEXT NOT NULL,
                    backup_path TEXT,
                    backup_sha256 TEXT,
                    pre_counts_json TEXT NOT NULL,
                    post_counts_json TEXT NOT NULL,
                    notes TEXT
                )
                """
            )

        already_applied = conn.execute(
            "SELECT * FROM schema_migrations WHERE version = ?",
            (MIGRATION_V2_VERSION,),
        ).fetchone()
        if already_applied:
            return {
                "status": "already_applied",
                "version": MIGRATION_V2_VERSION,
                "name": MIGRATION_V2_NAME,
                "backup_path": already_applied["backup_path"],
                "backup_sha256": already_applied["backup_sha256"],
                "pre_counts": json.loads(already_applied["pre_counts_json"]),
                "post_counts": json.loads(already_applied["post_counts_json"]),
                "notes": json.loads(already_applied["notes"] or "{}"),
            }

        pre_counts = get_table_counts(conn)
    finally:
        conn.close()

    backup_info = create_verified_backup(
        db_path=db_path, backup_dir=backup_dir, label="pre_v2_phase1_1_migration"
    )

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        existing_tables = set(get_table_counts(conn).keys())
        added_columns: List[str] = []
        consolidated_sources: List[Dict[str, Any]] = []
        credibility_reset_counts: Dict[str, int] = {}
        backfill_rows_separated = 0
        indicator_hashes_populated = 0
        indicator_entities_linked = 0
        t1580_claims_restored = {"vulnerability_assessed": 0, "indicator_reported": 0}
        kb_t1580_downgraded: List[str] = []

        with conn:
            # Drop immutability triggers temporarily while migrating historical backfill rows
            conn.executescript(
                """
                DROP TRIGGER IF EXISTS trg_observation_history_no_update;
                DROP TRIGGER IF EXISTS trg_observation_history_no_delete;
                """
            )

            # 1. Add Phase 1.1 columns
            if "sources" in existing_tables:
                for col, cdef in [
                    ("reliability_rationale", "TEXT DEFAULT ''"),
                    ("historical_ids_json", "TEXT DEFAULT '[]'"),
                    ("credibility_note", "TEXT DEFAULT ''"),
                ]:
                    if _add_column_if_missing(conn, "sources", col, cdef):
                        added_columns.append(f"sources.{col}")

            if "entity_observations" in existing_tables:
                if _add_column_if_missing(conn, "entity_observations", "credibility_note", "TEXT DEFAULT ''"):
                    added_columns.append("entity_observations.credibility_note")

            if "observation_history" in existing_tables:
                for col, cdef in [
                    ("credibility_note", "TEXT DEFAULT ''"),
                    ("is_backfill", "INTEGER DEFAULT 0"),
                    ("migration_note", "TEXT DEFAULT ''"),
                ]:
                    if _add_column_if_missing(conn, "observation_history", col, cdef):
                        added_columns.append(f"observation_history.{col}")

            if "relationship_evidence" in existing_tables:
                if _add_column_if_missing(conn, "relationship_evidence", "credibility_note", "TEXT DEFAULT ''"):
                    added_columns.append("relationship_evidence.credibility_note")

            # 2. Task 2: Consolidate duplicate source records (29 -> 24)
            if "sources" in existing_tables:
                for dup_id, canon_id in DUPLICATE_SOURCE_MERGE_MAP.items():
                    dup_row = conn.execute(
                        "SELECT * FROM sources WHERE id = ?", (dup_id,)
                    ).fetchone()
                    canon_row = conn.execute(
                        "SELECT * FROM sources WHERE id = ?", (canon_id,)
                    ).fetchone()
                    if not dup_row or not canon_row:
                        continue

                    remapped_eo = 0
                    remapped_oh = 0
                    remapped_re = 0
                    remapped_ea = 0

                    if "entity_observations" in existing_tables:
                        eo_dups = conn.execute(
                            "SELECT * FROM entity_observations WHERE source_id = ?",
                            (dup_id,),
                        ).fetchall()
                        for eo in eo_dups:
                            existing_canon_eo = conn.execute(
                                "SELECT id FROM entity_observations WHERE entity_id = ? AND source_id = ?",
                                (eo["entity_id"], canon_id),
                            ).fetchone()
                            if existing_canon_eo:
                                conn.execute(
                                    "DELETE FROM entity_observations WHERE id = ?",
                                    (eo["id"],),
                                )
                            else:
                                conn.execute(
                                    "UPDATE entity_observations SET source_id = ? WHERE id = ?",
                                    (canon_id, eo["id"]),
                                )
                            remapped_eo += 1

                    if "observation_history" in existing_tables:
                        cur_oh = conn.execute(
                            "UPDATE observation_history SET source_id = ? WHERE source_id = ?",
                            (canon_id, dup_id),
                        )
                        remapped_oh = cur_oh.rowcount

                    if "relationship_evidence" in existing_tables:
                        re_dups = conn.execute(
                            "SELECT * FROM relationship_evidence WHERE source_id = ?",
                            (dup_id,),
                        ).fetchall()
                        for re_row in re_dups:
                            existing_canon_re = conn.execute(
                                """
                                SELECT id FROM relationship_evidence
                                WHERE relationship_id = ? AND source_id = ?
                                  AND epistemic_claim = ? AND evidence_snippet = ?
                                """,
                                (
                                    re_row["relationship_id"],
                                    canon_id,
                                    re_row["epistemic_claim"],
                                    re_row["evidence_snippet"],
                                ),
                            ).fetchone()
                            if existing_canon_re:
                                conn.execute(
                                    "DELETE FROM relationship_evidence WHERE id = ?",
                                    (re_row["id"],),
                                )
                            else:
                                conn.execute(
                                    "UPDATE relationship_evidence SET source_id = ? WHERE id = ?",
                                    (canon_id, re_row["id"]),
                                )
                            remapped_re += 1

                    if "entity_aliases" in existing_tables:
                        cur_ea = conn.execute(
                            "UPDATE entity_aliases SET source_id = ? WHERE source_id = ?",
                            (canon_id, dup_id),
                        )
                        remapped_ea = cur_ea.rowcount

                    existing_hist_ids = json.loads(canon_row["historical_ids_json"] or "[]")
                    if dup_id not in existing_hist_ids:
                        existing_hist_ids.append(dup_id)
                    conn.execute(
                        "UPDATE sources SET historical_ids_json = ? WHERE id = ?",
                        (json.dumps(existing_hist_ids), canon_id),
                    )
                    conn.execute("DELETE FROM sources WHERE id = ?", (dup_id,))
                    consolidated_sources.append(
                        {
                            "duplicate_id": dup_id,
                            "canonical_id": canon_id,
                            "remapped_entity_observations": remapped_eo,
                            "remapped_observation_history": remapped_oh,
                            "remapped_relationship_evidence": remapped_re,
                            "remapped_entity_aliases": remapped_ea,
                        }
                    )

            # 3. Task 1: Reset unjustified default-generated information_credibility ratings to UNKNOWN
            for tbl in ("sources", "entity_observations", "observation_history", "relationship_evidence"):
                if tbl in existing_tables:
                    cur_c = conn.execute(
                        f"""
                        UPDATE {tbl}
                        SET information_credibility = 'UNKNOWN'
                        WHERE information_credibility != 'UNKNOWN'
                          AND COALESCE(TRIM(credibility_note), '') = ''
                        """
                    )
                    credibility_reset_counts[tbl] = cur_c.rowcount

            if "entities" in existing_tables:
                cur_ent_c = conn.execute(
                    """
                    UPDATE entities
                    SET information_credibility = 'UNKNOWN'
                    WHERE information_credibility != 'UNKNOWN'
                    """
                )
                credibility_reset_counts["entities"] = cur_ent_c.rowcount

            # 4. Task 3: Separate synthetic backfill notes in observation_history & link indicator entities/hashes
            if "observation_history" in existing_tables:
                cur_bf = conn.execute(
                    """
                    UPDATE observation_history
                    SET is_backfill = 1,
                        migration_note = evidence_snippet,
                        evidence_snippet = ''
                    WHERE evidence_snippet LIKE 'Migrated historical observation from %'
                    """
                )
                backfill_rows_separated = cur_bf.rowcount

                # Populate indicator_hash on indicator rows in observation_history where missing
                if "entities" in existing_tables:
                    ind_oh_rows = conn.execute(
                        """
                        SELECT oh.id, oh.normalized_value, oh.indicator_type, e.canonical_name, e.sub_type
                        FROM observation_history oh
                        JOIN entities e ON oh.entity_id = e.id
                        WHERE e.entity_type = 'indicator' AND oh.indicator_hash IS NULL
                        """
                    ).fetchall()
                    for r in ind_oh_rows:
                        itype = str(r["indicator_type"] or r["sub_type"] or "")
                        nval = str(r["normalized_value"] or r["canonical_name"] or "").strip()
                        # Check if a matching row in `indicators` exists to use its exact indicator_hash
                        matched_hash = None
                        if "indicators" in existing_tables:
                            ind_match = conn.execute(
                                "SELECT indicator_hash FROM indicators WHERE indicator_value = ? OR indicator_value LIKE ?",
                                (nval, f"{nval} (%"),
                            ).fetchone()
                            if ind_match:
                                matched_hash = str(ind_match["indicator_hash"])
                        if not matched_hash:
                            matched_hash = hashlib.sha256(f"{itype}:{nval}".lower().encode("utf-8")).hexdigest()
                        conn.execute(
                            "UPDATE observation_history SET indicator_hash = ? WHERE id = ?",
                            (matched_hash, r["id"]),
                        )
                        indicator_hashes_populated += 1

                    # Ensure any observation_history row with entity_id IS NULL is linked to a canonical indicator entity
                    unlinked_oh = conn.execute(
                        "SELECT * FROM observation_history WHERE entity_id IS NULL"
                    ).fetchall()
                    for r in unlinked_oh:
                        raw_v = str(r["normalized_value"] or r["original_value"] or "").strip()
                        clean_v = raw_v.split(" (", 1)[0].strip() if " (" in raw_v and raw_v.endswith(")") else raw_v
                        itype = str(r["indicator_type"] or "")
                        canon_v, inf_sub = canonicalize_observable(clean_v, itype)
                        eid = make_entity_id("indicator", canon_v)
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO entities (
                                id, entity_type, canonical_name, original_value, sub_type,
                                description, first_seen_at, last_seen_at, last_collected_at,
                                source_reliability, information_credibility
                            ) VALUES (?, 'indicator', ?, ?, ?, ?, ?, ?, ?, 'UNKNOWN', 'UNKNOWN')
                            """,
                            (
                                eid,
                                canon_v,
                                r["original_value"],
                                itype or inf_sub,
                                f"{r['threat_type']} observed via {r['source_name']}",
                                r["collected_at"],
                                r["collected_at"],
                                r["collected_at"],
                            ),
                        )
                        conn.execute(
                            "UPDATE observation_history SET entity_id = ?, normalized_value = ? WHERE id = ?",
                            (eid, canon_v, r["id"]),
                        )
                        indicator_entities_linked += 1

            # 5. Task 4: Restore original source_status & epistemic_claim on the 53 downgraded T1580 relationships
            if "relationships" in existing_tables and "entities" in existing_tables:
                t1580_ent = conn.execute(
                    "SELECT id FROM entities WHERE entity_type = 'attack-pattern' AND canonical_name LIKE 'T1580%'"
                ).fetchone()
                if t1580_ent:
                    t1580_id = str(t1580_ent["id"])
                    downgraded_rows = conn.execute(
                        """
                        SELECT r.id, e.entity_type, e.canonical_name
                        FROM relationships r
                        JOIN entities e ON r.source_id = e.id
                        WHERE r.target_id = ?
                          AND r.relationship_type = 'USES_TECHNIQUE'
                          AND r.epistemic_status = 'UNVERIFIED'
                          AND r.needs_review = 1
                          AND e.entity_type IN ('vulnerability', 'indicator')
                        """,
                        (t1580_id,),
                    ).fetchall()
                    for drow in downgraded_rows:
                        rid = str(drow["id"])
                        etype = str(drow["entity_type"])
                        orig_claim = "ASSESSED" if etype == "vulnerability" else "REPORTED"
                        conn.execute(
                            """
                            UPDATE relationships
                            SET source_status = ?,
                                epistemic_status = 'UNVERIFIED',
                                needs_review = 1,
                                analytical_notes = 'Legacy default T1580 fallback assignment lacked explicit T1580 evidence; analytical conclusion downgraded to UNVERIFIED (needs_review=1) while preserving original source_status (' || ? || ').'
                            WHERE id = ?
                            """,
                            (orig_claim, orig_claim, rid),
                        )
                        conn.execute(
                            """
                            UPDATE relationship_evidence
                            SET epistemic_claim = ?,
                                analyst_interpretation = 'Phase 1/1.1 audit: original source claim (' || ? || ') preserved; analytical conclusion downgraded to UNVERIFIED because legacy default T1580 fallback lacked cloud discovery evidence.'
                            WHERE relationship_id = ?
                            """,
                            (orig_claim, orig_claim, rid),
                        )
                        if etype == "vulnerability":
                            t1580_claims_restored["vulnerability_assessed"] += 1
                        else:
                            t1580_claims_restored["indicator_reported"] += 1

                    # 6. Task 5: Downgrade the 10 unsupported KB T1580 relationships
                    placeholders = ",".join("?" for _ in UNSUPPORTED_KB_T1580_ENTITIES)
                    kb_rows = conn.execute(
                        f"""
                        SELECT r.id, r.source_status, e.canonical_name
                        FROM relationships r
                        JOIN entities e ON r.source_id = e.id
                        WHERE r.target_id = ?
                          AND r.relationship_type = 'USES_TECHNIQUE'
                          AND e.canonical_name IN ({placeholders})
                        """,
                        (t1580_id, *UNSUPPORTED_KB_T1580_ENTITIES),
                    ).fetchall()
                    for krow in kb_rows:
                        rid = str(krow["id"])
                        cname = str(krow["canonical_name"])
                        preserved_src_status = str(krow["source_status"] or "REPORTED")
                        if preserved_src_status in ("UNVERIFIED", "UNSUPPORTED_FALLBACK"):
                            preserved_src_status = "REPORTED"
                        conn.execute(
                            """
                            UPDATE relationships
                            SET source_status = ?,
                                epistemic_status = 'UNVERIFIED',
                                confidence_score = 35.0,
                                needs_review = 1,
                                analytical_notes = 'Phase 1.1 KB remediation: generic baseline T1580 mapping lacked cloud-specific discovery evidence for ' || ? || '; downgraded to UNVERIFIED (needs_review=1) while preserving original source claim.'
                            WHERE id = ?
                            """,
                            (preserved_src_status, cname, rid),
                        )
                        conn.execute(
                            """
                            UPDATE relationship_evidence
                            SET analyst_interpretation = 'Phase 1.1 KB remediation: original claim preserved; analytical status downgraded to UNVERIFIED (needs_review=1) pending cloud-specific T1580 evidence.'
                            WHERE relationship_id = ?
                            """,
                            (rid,),
                        )
                        kb_t1580_downgraded.append(cname)

        # 7. Instantiate CTIGraphDB to seed reliability_rationale, install triggers, and recompute all entity/relationship scores
        graph_db = CTIGraphDB(conn)
        for ent_row in conn.execute("SELECT id FROM entities").fetchall():
            graph_db._recompute_entity_score(str(ent_row["id"]))
        for rel_row in conn.execute("SELECT id, needs_review, epistemic_status FROM relationships").fetchall():
            rid = str(rel_row["id"])
            graph_db._recompute_relationship_score(rid)
            if rel_row["needs_review"] and rel_row["epistemic_status"] == "UNVERIFIED":
                with conn:
                    conn.execute(
                        "UPDATE relationships SET confidence_score = MIN(confidence_score, 35.0) WHERE id = ?",
                        (rid,),
                    )

        with conn:
            post_counts = get_table_counts(conn)

            # Verify zero historical record loss (except `sources`, where 5 duplicates were consolidated into 24 canonical sources)
            for tbl in CORE_TABLES_TO_VERIFY:
                if tbl == "sources":
                    continue
                if tbl in pre_counts:
                    if post_counts.get(tbl, 0) < pre_counts[tbl]:
                        raise RuntimeError(
                            f"Phase 1.1 migration safety check failed: Table '{tbl}' count dropped from {pre_counts[tbl]} to {post_counts.get(tbl, 0)}"
                        )

            migration_notes = {
                "added_columns": added_columns,
                "consolidated_sources": consolidated_sources,
                "credibility_reset_counts": credibility_reset_counts,
                "backfill_rows_separated": backfill_rows_separated,
                "indicator_hashes_populated": indicator_hashes_populated,
                "indicator_entities_linked": indicator_entities_linked,
                "t1580_claims_restored": t1580_claims_restored,
                "kb_t1580_downgraded": kb_t1580_downgraded,
            }
            conn.execute(
                """
                INSERT INTO schema_migrations (
                    version, name, applied_at, backup_path, backup_sha256,
                    pre_counts_json, post_counts_json, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    MIGRATION_V2_VERSION,
                    MIGRATION_V2_NAME,
                    now_utc_iso(),
                    backup_info["backup_path"],
                    backup_info["sha256"],
                    json.dumps(pre_counts),
                    json.dumps(post_counts),
                    json.dumps(migration_notes),
                ),
            )

        return {
            "status": "applied",
            "version": MIGRATION_V2_VERSION,
            "name": MIGRATION_V2_NAME,
            "backup_path": backup_info["backup_path"],
            "backup_sha256": backup_info["sha256"],
            "pre_counts": pre_counts,
            "post_counts": post_counts,
            "notes": migration_notes,
        }
    except Exception:
        conn.close()
        rollback_database_from_backup(
            db_path=db_path,
            backup_path=Path(backup_info["backup_path"]),
            expected_sha256=backup_info["sha256"],
        )
        raise
    finally:
        conn.close()
