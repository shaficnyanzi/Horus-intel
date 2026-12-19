"""
Versioned Schema Migrations (v3-v10) for Horus-Intel CTI Graph
===============================================================
Extracted from `cti/database.py` for clean modularization while retaining
full backward-compatible re-exports on `cti.database`.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional


MIGRATION_V6_VERSION = 6
MIGRATION_V6_NAME = "v6_phase4b1_2_persistent_attribution_guardrails"


def run_phase4b1_2_migration(
    db_path: Path,
    backup_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Execute Version 6 (Phase 4B.1.2: Persistent Attribution Guardrails & STIX Integrity)
    migration as a tracked, atomic transaction:
      1. Create a verified SHA-256 backup and verify SQLite integrity before migration.
      2. Non-destructively evolve `relationships` table by adding column:
         `via_commodity_tool INTEGER DEFAULT 0`.
      3. Create performance and query index on `relationships(via_commodity_tool)`.
      4. Verify PRAGMA foreign_key_check and PRAGMA integrity_check after migration.
      5. Verify zero historical row loss across all existing database tables.
      6. Record migration in `schema_migrations`.
    """
    from cti.migrations import (
        CORE_TABLES_TO_VERIFY,
        create_verified_backup,
        get_table_counts,
        now_utc_iso,
        rollback_database_from_backup,
        verify_sqlite_integrity,
    )

    pre_ok, pre_msg = verify_sqlite_integrity(db_path)
    if not pre_ok:
        raise RuntimeError(f"Database failed pre-migration integrity_check: {pre_msg}")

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
        already = conn.execute(
            "SELECT * FROM schema_migrations WHERE version = ?",
            (MIGRATION_V6_VERSION,),
        ).fetchone()
        if already:
            return {
                "status": "already_applied",
                "version": MIGRATION_V6_VERSION,
                "name": MIGRATION_V6_NAME,
                "backup_path": already["backup_path"],
                "backup_sha256": already["backup_sha256"],
                "pre_counts": json.loads(already["pre_counts_json"]),
                "post_counts": json.loads(already["post_counts_json"]),
                "notes": json.loads(already["notes"] or "{}"),
            }
        pre_counts = get_table_counts(conn)
    finally:
        conn.close()

    backup_info = create_verified_backup(
        db_path=db_path, backup_dir=backup_dir, label="pre_v6_phase4b1_2_migration"
    )

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        added_columns: List[str] = []
        with conn:
            rel_cols = {
                r[1] for r in conn.execute("PRAGMA table_info(relationships)").fetchall()
            }
            if "via_commodity_tool" not in rel_cols:
                conn.execute(
                    "ALTER TABLE relationships ADD COLUMN via_commodity_tool INTEGER DEFAULT 0"
                )
                added_columns.append("relationships.via_commodity_tool")

            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_rel_via_commodity ON relationships(via_commodity_tool)"
            )

            post_counts = get_table_counts(conn)
            for tbl in CORE_TABLES_TO_VERIFY:
                if tbl in pre_counts:
                    if post_counts.get(tbl, 0) < pre_counts[tbl]:
                        raise RuntimeError(
                            f"Phase 4B.1.2 migration safety check failed: Table '{tbl}' dropped from {pre_counts[tbl]} to {post_counts.get(tbl, 0)}"
                        )

            fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            if fk_violations:
                raise RuntimeError(
                    f"Foreign key check failed after Phase 4B.1.2 migration: {fk_violations}"
                )

            migration_notes = {
                "added_columns": added_columns,
                "indexes_created": ["idx_rel_via_commodity"],
            }
            conn.execute(
                """
                INSERT INTO schema_migrations (
                    version, name, applied_at, backup_path, backup_sha256,
                    pre_counts_json, post_counts_json, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    MIGRATION_V6_VERSION,
                    MIGRATION_V6_NAME,
                    now_utc_iso(),
                    backup_info["backup_path"],
                    backup_info["sha256"],
                    json.dumps(pre_counts),
                    json.dumps(post_counts),
                    json.dumps(migration_notes),
                ),
            )
            post_counts = get_table_counts(conn)
            conn.execute(
                "UPDATE schema_migrations SET post_counts_json = ? WHERE version = ?",
                (json.dumps(post_counts), MIGRATION_V6_VERSION),
            )

        post_ok, post_msg = verify_sqlite_integrity(db_path)
        if not post_ok:
            raise RuntimeError(f"Database failed post-migration integrity_check: {post_msg}")

        return {
            "status": "applied",
            "version": MIGRATION_V6_VERSION,
            "name": MIGRATION_V6_NAME,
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


def rollback_phase4b1_2_migration(
    db_path: Path,
    backup_path: Optional[Path] = None,
    expected_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Deterministically roll back Migration v6 (`v6_phase4b1_2_persistent_attribution_guardrails`)
    to the verified pre-v6 backup state, verifying SHA-256 checksum, foreign keys,
    and SQLite integrity.
    """
    from cti.migrations import rollback_database_from_backup

    resolved_backup = backup_path
    resolved_sha = expected_sha256
    if resolved_backup is None or resolved_sha is None:
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        try:
            row = conn.execute(
                "SELECT backup_path, backup_sha256 FROM schema_migrations WHERE version = ?",
                (MIGRATION_V6_VERSION,),
            ).fetchone()
            if not row:
                raise RuntimeError(
                    "Cannot locate Migration v6 record in schema_migrations for rollback."
                )
            if resolved_backup is None:
                resolved_backup = Path(str(row["backup_path"]))
            if resolved_sha is None:
                resolved_sha = str(row["backup_sha256"])
        finally:
            conn.close()

    rb_res = rollback_database_from_backup(
        db_path=db_path,
        backup_path=resolved_backup,
        expected_sha256=resolved_sha,
    )
    rb_res["status"] = "restored"
    return rb_res






MIGRATION_V7_VERSION = 7
MIGRATION_V7_NAME = "v7_phase4b2_1_temporal_data_model"


def run_phase4b2_1_migration(
    db_path: Path,
    backup_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Execute Version 7 (Phase 4B.2.1: Temporal Data Model, Validity Intervals, and Timestamp Provenance)
    migration as a tracked, atomic transaction:
      1. Create a verified SHA-256 backup and verify SQLite integrity before migration.
      2. Non-destructively evolve `relationship_evidence` table so `observed_at` is nullable
         (TEXT DEFAULT NULL), preserving all existing evidence IDs, records, and columns.
      3. Create `relationship_validity` table with deterministic interval IDs, temporal status check,
         bounds check (`valid_from <= valid_until`), and foreign keys.
      4. Create query indexes on `relationship_validity(relationship_id)`,
         `relationship_validity(temporal_status)`, `relationship_validity(valid_from, valid_until)`,
         and `relationship_validity(evidence_id)`.
      5. Seed initial UNKNOWN validity intervals for all existing relationships to guarantee
         that missing dates remain explicitly unknown rather than manufacturing certainty.
      6. Verify PRAGMA foreign_key_check and PRAGMA integrity_check after migration.
      7. Verify zero historical row loss across all existing database tables.
      8. Record migration in `schema_migrations`.
    """
    from cti.migrations import (
        CORE_TABLES_TO_VERIFY,
        create_verified_backup,
        get_table_counts,
        now_utc_iso,
        rollback_database_from_backup,
        verify_sqlite_integrity,
    )
    from cti.models import make_validity_interval_id

    pre_ok, pre_msg = verify_sqlite_integrity(db_path)
    if not pre_ok:
        raise RuntimeError(f"Database failed pre-migration integrity_check: {pre_msg}")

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
        already = conn.execute(
            "SELECT * FROM schema_migrations WHERE version = ?",
            (MIGRATION_V7_VERSION,),
        ).fetchone()
        if already:
            return {
                "status": "already_applied",
                "version": MIGRATION_V7_VERSION,
                "name": MIGRATION_V7_NAME,
                "backup_path": already["backup_path"],
                "backup_sha256": already["backup_sha256"],
                "pre_counts": json.loads(already["pre_counts_json"]),
                "post_counts": json.loads(already["post_counts_json"]),
                "notes": json.loads(already["notes"] or "{}"),
            }
        pre_counts = get_table_counts(conn)
    finally:
        conn.close()

    backup_info = create_verified_backup(
        db_path=db_path, backup_dir=backup_dir, label="pre_v7_phase4b2_1_migration"
    )

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            # 1. Evolve relationship_evidence to make observed_at nullable if currently NOT NULL
            re_info = {
                str(r[1]): int(r[3])
                for r in conn.execute("PRAGMA table_info(relationship_evidence)").fetchall()
            }
            evidence_table_evolved = False
            if re_info.get("observed_at", 0) == 1:
                conn.executescript(
                    """
                    CREATE TABLE relationship_evidence_v7_tmp (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        relationship_id TEXT NOT NULL,
                        source_id TEXT NOT NULL,
                        report_entity_id TEXT,
                        source_reference TEXT DEFAULT '',
                        epistemic_claim TEXT NOT NULL DEFAULT 'REPORTED',
                        evidence_snippet TEXT NOT NULL,
                        evidence_grade INTEGER DEFAULT 3,
                        source_reliability TEXT DEFAULT 'UNKNOWN',
                        information_credibility TEXT DEFAULT 'UNKNOWN',
                        credibility_note TEXT DEFAULT '',
                        analyst_interpretation TEXT DEFAULT '',
                        is_contradiction INTEGER DEFAULT 0,
                        published_at TEXT,
                        first_observed_at TEXT,
                        last_observed_at TEXT,
                        observed_at TEXT DEFAULT NULL,
                        collected_at TEXT,
                        UNIQUE(relationship_id, source_id, epistemic_claim, evidence_snippet),
                        FOREIGN KEY(relationship_id) REFERENCES relationships(id),
                        FOREIGN KEY(source_id) REFERENCES sources(id)
                    );
                    INSERT INTO relationship_evidence_v7_tmp (
                        id, relationship_id, source_id, report_entity_id, source_reference,
                        epistemic_claim, evidence_snippet, evidence_grade, source_reliability,
                        information_credibility, credibility_note, analyst_interpretation,
                        is_contradiction, published_at, first_observed_at, last_observed_at,
                        observed_at, collected_at
                    )
                    SELECT
                        id, relationship_id, source_id, report_entity_id, source_reference,
                        epistemic_claim, evidence_snippet, evidence_grade, source_reliability,
                        information_credibility, credibility_note, analyst_interpretation,
                        is_contradiction, published_at, first_observed_at, last_observed_at,
                        observed_at, collected_at
                    FROM relationship_evidence;
                    DROP TABLE relationship_evidence;
                    ALTER TABLE relationship_evidence_v7_tmp RENAME TO relationship_evidence;
                    CREATE INDEX IF NOT EXISTS idx_ev_rel ON relationship_evidence(relationship_id);
                    """
                )
                evidence_table_evolved = True

            # 2. Create relationship_validity table and indexes
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS relationship_validity (
                    id TEXT PRIMARY KEY NOT NULL,
                    relationship_id TEXT NOT NULL,
                    valid_from TEXT,
                    valid_until TEXT,
                    temporal_status TEXT NOT NULL DEFAULT 'UNKNOWN',
                    evidence_id INTEGER,
                    source_id TEXT,
                    evidence_snippet TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    CHECK (temporal_status IN ('CURRENT', 'HISTORICAL', 'UNKNOWN')),
                    CHECK (valid_from IS NULL OR valid_until IS NULL OR valid_from <= valid_until),
                    FOREIGN KEY(relationship_id) REFERENCES relationships(id) ON DELETE CASCADE,
                    FOREIGN KEY(evidence_id) REFERENCES relationship_evidence(id),
                    FOREIGN KEY(source_id) REFERENCES sources(id)
                );
                CREATE INDEX IF NOT EXISTS idx_rel_val_rel_id ON relationship_validity(relationship_id);
                CREATE INDEX IF NOT EXISTS idx_rel_val_status ON relationship_validity(temporal_status);
                CREATE INDEX IF NOT EXISTS idx_rel_val_bounds ON relationship_validity(valid_from, valid_until);
                CREATE INDEX IF NOT EXISTS idx_rel_val_ev_id ON relationship_validity(evidence_id);
                """
            )

            # 3. Seed initial baseline UNKNOWN validity intervals for existing relationships
            now_ts = now_utc_iso()
            existing_rels = conn.execute(
                "SELECT id, first_observed_at, last_observed_at FROM relationships"
            ).fetchall()
            seeded_intervals = 0
            for r in existing_rels:
                rel_id = str(r["id"])
                has_int = conn.execute(
                    "SELECT 1 FROM relationship_validity WHERE relationship_id = ?", (rel_id,)
                ).fetchone()
                if not has_int:
                    int_id = make_validity_interval_id(
                        rel_id, r["first_observed_at"], r["last_observed_at"], sequence=1
                    )
                    conn.execute(
                        """
                        INSERT INTO relationship_validity (
                            id, relationship_id, valid_from, valid_until, temporal_status,
                            evidence_id, source_id, evidence_snippet, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            int_id,
                            rel_id,
                            r["first_observed_at"],
                            r["last_observed_at"],
                            "UNKNOWN",
                            None,
                            None,
                            "Phase 4B.2.1 migration baseline interval",
                            now_ts,
                            now_ts,
                        ),
                    )
                    seeded_intervals += 1

            post_counts = get_table_counts(conn)
            for tbl in CORE_TABLES_TO_VERIFY:
                if tbl in pre_counts:
                    if post_counts.get(tbl, 0) < pre_counts[tbl]:
                        raise RuntimeError(
                            f"Phase 4B.2.1 migration safety check failed: Table '{tbl}' dropped from {pre_counts[tbl]} to {post_counts.get(tbl, 0)}"
                        )

            fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            if fk_violations:
                raise RuntimeError(
                    f"Foreign key check failed after Phase 4B.2.1 migration: {fk_violations}"
                )

            migration_notes = {
                "evidence_table_evolved": evidence_table_evolved,
                "relationship_validity_created": True,
                "seeded_baseline_intervals": seeded_intervals,
                "indexes_created": [
                    "idx_rel_val_rel_id",
                    "idx_rel_val_status",
                    "idx_rel_val_bounds",
                    "idx_rel_val_ev_id",
                ],
            }
            conn.execute(
                """
                INSERT INTO schema_migrations (
                    version, name, applied_at, backup_path, backup_sha256,
                    pre_counts_json, post_counts_json, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    MIGRATION_V7_VERSION,
                    MIGRATION_V7_NAME,
                    now_utc_iso(),
                    backup_info["backup_path"],
                    backup_info["sha256"],
                    json.dumps(pre_counts),
                    json.dumps(post_counts),
                    json.dumps(migration_notes),
                ),
            )
            post_counts = get_table_counts(conn)
            conn.execute(
                "UPDATE schema_migrations SET post_counts_json = ? WHERE version = ?",
                (json.dumps(post_counts), MIGRATION_V7_VERSION),
            )

        post_ok, post_msg = verify_sqlite_integrity(db_path)
        if not post_ok:
            raise RuntimeError(f"Database failed post-migration integrity_check: {post_msg}")

        return {
            "status": "applied",
            "version": MIGRATION_V7_VERSION,
            "name": MIGRATION_V7_NAME,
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


def rollback_phase4b2_1_migration(
    db_path: Path,
    backup_path: Optional[Path] = None,
    expected_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Deterministically roll back Migration v7 (`v7_phase4b2_1_temporal_data_model`)
    to the verified pre-v7 backup state, verifying SHA-256 checksum, foreign keys,
    and SQLite integrity.
    """
    from cti.migrations import rollback_database_from_backup

    resolved_backup = backup_path
    resolved_sha = expected_sha256
    if resolved_backup is None or resolved_sha is None:
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        try:
            row = conn.execute(
                "SELECT backup_path, backup_sha256 FROM schema_migrations WHERE version = ?",
                (MIGRATION_V7_VERSION,),
            ).fetchone()
            if not row:
                raise RuntimeError(
                    "Cannot locate Migration v7 record in schema_migrations for rollback."
                )
            if resolved_backup is None:
                resolved_backup = Path(str(row["backup_path"]))
            if resolved_sha is None:
                resolved_sha = str(row["backup_sha256"])
        finally:
            conn.close()

    rb_res = rollback_database_from_backup(
        db_path=db_path,
        backup_path=resolved_backup,
        expected_sha256=resolved_sha,
    )
    rb_res["status"] = "restored"
    return rb_res



# =============================================================================
# Version 8: Phase 4B.2.2.1 Migration & Rollback
# Database Lifecycle, Read-Only Hardening & Analyst Assertion Provenance
# =============================================================================

MIGRATION_V8_VERSION = 8
MIGRATION_V8_NAME = "v8_phase4b2_2_analyst_provenance_and_readonly"


def run_phase4b2_2_migration(
    db_path: Path,
    backup_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Execute Version 8 (Phase 4B.2.2.1: Analyst Assertion Provenance, Source Registration & Read-Only Hardening)
    migration as a tracked, atomic transaction:
      1. Verify SQLite integrity before migration.
      2. Check idempotency: return if Version 8 is already applied.
      3. Create verified SHA-256 backup before migration.
      4. Register canonical 'analyst' assertion source in `sources` table.
      5. Create query index on `relationship_validity(source_id)`.
      6. Verify PRAGMA foreign_key_check (0 violations) and PRAGMA integrity_check.
      7. Verify zero historical row loss across all existing database tables.
      8. Record migration in `schema_migrations`.
    """
    from cti.migrations import (
        CORE_TABLES_TO_VERIFY,
        create_verified_backup,
        get_table_counts,
        now_utc_iso,
        rollback_database_from_backup,
        verify_sqlite_integrity,
    )

    pre_ok, pre_msg = verify_sqlite_integrity(db_path)
    if not pre_ok:
        raise RuntimeError(f"Database failed pre-migration integrity_check: {pre_msg}")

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
        already = conn.execute(
            "SELECT * FROM schema_migrations WHERE version = ?",
            (MIGRATION_V8_VERSION,),
        ).fetchone()
        if already:
            return {
                "status": "already_applied",
                "version": MIGRATION_V8_VERSION,
                "name": MIGRATION_V8_NAME,
                "backup_path": already["backup_path"],
                "backup_sha256": already["backup_sha256"],
                "pre_counts": json.loads(already["pre_counts_json"]),
                "post_counts": json.loads(already["post_counts_json"]),
                "notes": json.loads(already["notes"] or "{}"),
            }
        pre_counts = get_table_counts(conn)
    finally:
        conn.close()

    backup_info = create_verified_backup(
        db_path=db_path, backup_dir=backup_dir, label="pre_v8_phase4b2_2_migration"
    )

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            # 1. Register canonical 'analyst' source in sources table
            conn.execute(
                """
                INSERT OR IGNORE INTO sources (
                    id, name, admiralty_reliability, information_credibility,
                    credibility_note, reliability_rationale, historical_ids_json,
                    reliability_weight, source_type, url
                ) VALUES (?, ?, ?, 'UNKNOWN', '', ?, ?, ?, ?, ?)
                """,
                (
                    "analyst",
                    "Threat Intelligence Analyst Assertion",
                    "B",
                    "Explicit human threat intelligence analyst assessment and operational verification.",
                    "[]",
                    0.85,
                    "analyst-assertion",
                    "local://analyst",
                ),
            )

            # 2. Add query index on relationship_validity(source_id)
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_rel_val_source_id ON relationship_validity(source_id)"
            )

            post_counts = get_table_counts(conn)
            for tbl in CORE_TABLES_TO_VERIFY:
                if tbl in pre_counts:
                    if post_counts.get(tbl, 0) < pre_counts[tbl]:
                        raise RuntimeError(
                            f"Phase 4B.2.2.1 migration safety check failed: Table '{tbl}' dropped from {pre_counts[tbl]} to {post_counts.get(tbl, 0)}"
                        )

            fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            if fk_violations:
                raise RuntimeError(
                    f"Foreign key check failed after Phase 4B.2.2.1 migration: {fk_violations}"
                )

            migration_notes = {
                "analyst_source_registered": True,
                "index_created": "idx_rel_val_source_id",
            }
            conn.execute(
                """
                INSERT INTO schema_migrations (
                    version, name, applied_at, backup_path, backup_sha256,
                    pre_counts_json, post_counts_json, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    MIGRATION_V8_VERSION,
                    MIGRATION_V8_NAME,
                    now_utc_iso(),
                    backup_info["backup_path"],
                    backup_info["sha256"],
                    json.dumps(pre_counts),
                    json.dumps(post_counts),
                    json.dumps(migration_notes),
                ),
            )

        post_ok, post_msg = verify_sqlite_integrity(db_path)
        if not post_ok:
            raise RuntimeError(f"Database failed post-migration integrity_check: {post_msg}")

        return {
            "status": "applied",
            "version": MIGRATION_V8_VERSION,
            "name": MIGRATION_V8_NAME,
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


def rollback_phase4b2_2_migration(
    db_path: Path,
    backup_path: Optional[Path] = None,
    expected_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Deterministically roll back Migration v8 (`v8_phase4b2_2_analyst_provenance_and_readonly`)
    to the verified pre-v8 backup state.
    """
    from cti.migrations import rollback_database_from_backup

    resolved_backup = backup_path
    resolved_sha = expected_sha256
    if resolved_backup is None or resolved_sha is None:
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        try:
            row = conn.execute(
                "SELECT backup_path, backup_sha256 FROM schema_migrations WHERE version = ?",
                (MIGRATION_V8_VERSION,),
            ).fetchone()
            if not row:
                raise RuntimeError(
                    "Cannot locate Migration v8 record in schema_migrations for rollback."
                )
            if resolved_backup is None:
                resolved_backup = Path(str(row["backup_path"]))
            if resolved_sha is None:
                resolved_sha = str(row["backup_sha256"])
        finally:
            conn.close()

    rb_res = rollback_database_from_backup(
        db_path=db_path,
        backup_path=resolved_backup,
        expected_sha256=resolved_sha,
    )
    rb_res["status"] = "restored"
    return rb_res


# =============================================================================
# Version 9: Phase 4B.3.2 Migration & Rollback
# Cloud Core Ontology & Schema Foundations
# =============================================================================

MIGRATION_V9_VERSION = 9
MIGRATION_V9_NAME = "v9_phase4b3_2_cloud_ontology"


def run_phase4b3_2_migration(
    db_path: Path,
    backup_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Execute Version 9 (Phase 4B.3.2: Cloud Core Ontology & Schema Foundations)
    migration as a tracked, atomic transaction:
      1. Verify SQLite integrity before migration.
      2. Check idempotency: return if Version 9 is already applied.
      3. Create verified SHA-256 backup before migration.
      4. Add canonical cloud context columns to `entities` table if not present.
      5. Create dedicated `cloud_metadata` table.
      6. Create unique and lookup indexes on `entities` and `cloud_metadata`.
      7. Register canonical cloud audit log and posture assessment sources in `sources`.
      8. Verify zero historical row loss across all existing database tables.
      9. Verify PRAGMA foreign_key_check (0 violations) and PRAGMA integrity_check.
      10. Record migration in `schema_migrations`.
    """
    from cti.migrations import (
        CORE_TABLES_TO_VERIFY,
        create_verified_backup,
        get_table_counts,
        now_utc_iso,
        rollback_database_from_backup,
        verify_sqlite_integrity,
    )

    pre_ok, pre_msg = verify_sqlite_integrity(db_path)
    if not pre_ok:
        raise RuntimeError(f"Database failed pre-migration integrity_check: {pre_msg}")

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
        already = conn.execute(
            "SELECT * FROM schema_migrations WHERE version = ?",
            (MIGRATION_V9_VERSION,),
        ).fetchone()
        if already:
            return {
                "status": "already_applied",
                "version": MIGRATION_V9_VERSION,
                "name": MIGRATION_V9_NAME,
                "backup_path": already["backup_path"],
                "backup_sha256": already["backup_sha256"],
                "pre_counts": json.loads(already["pre_counts_json"]),
                "post_counts": json.loads(already["post_counts_json"]),
                "notes": json.loads(already["notes"] or "{}"),
            }
        pre_counts = get_table_counts(conn)
    finally:
        conn.close()

    backup_info = create_verified_backup(
        db_path=db_path, backup_dir=backup_dir, label="pre_v9_phase4b3_2_migration"
    )

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            # 1. Add canonical cloud context columns to `entities` table if not present
            existing_cols = {col[1] for col in conn.execute("PRAGMA table_info(entities)").fetchall()}
            cloud_cols = [
                ("provider", "TEXT DEFAULT NULL"),
                ("tenant_id", "TEXT DEFAULT NULL"),
                ("account_scope_id", "TEXT DEFAULT NULL"),
                ("entity_subtype", "TEXT DEFAULT NULL"),
                ("native_id", "TEXT DEFAULT NULL"),
                ("raw_native_id", "TEXT DEFAULT NULL"),
                ("display_name", "TEXT DEFAULT NULL"),
                ("region", "TEXT DEFAULT NULL"),
            ]
            for col_name, col_def in cloud_cols:
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE entities ADD COLUMN {col_name} {col_def}")

            # 2. Create dedicated `cloud_metadata` table
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cloud_metadata (
                    entity_id TEXT PRIMARY KEY,
                    entity_type TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    tenant_id TEXT NOT NULL DEFAULT 'UNSCOPED',
                    account_scope_id TEXT NOT NULL DEFAULT 'UNSCOPED',
                    entity_subtype TEXT NOT NULL,
                    native_id TEXT NOT NULL,
                    raw_native_id TEXT NOT NULL,
                    display_name TEXT,
                    region TEXT,
                    attributes_json TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (entity_id) REFERENCES entities(id) ON DELETE CASCADE,
                    UNIQUE (entity_type, provider, tenant_id, account_scope_id, native_id)
                )
                """
            )

            # 3. Create indexes
            conn.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS uq_entities_cloud_identity
                ON entities(entity_type, provider, tenant_id, account_scope_id, native_id)
                WHERE provider IS NOT NULL
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_entities_cloud_lookup ON entities(provider, account_scope_id, native_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_entities_cloud_display ON entities(display_name)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_cloud_metadata_native ON cloud_metadata(provider, native_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_cloud_metadata_scope ON cloud_metadata(provider, tenant_id, account_scope_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_cloud_metadata_raw ON cloud_metadata(provider, raw_native_id)"
            )

            # 4. Register canonical cloud sources in `sources` table
            cloud_sources = [
                ("aws-cloudtrail", "AWS CloudTrail", "B", 0.80, "AWS CloudTrail audit and control-plane event telemetry.", "aws-cloudtrail-event", "https://aws.amazon.com/cloudtrail/"),
                ("azure-activity", "Azure Activity Log", "B", 0.80, "Microsoft Azure Activity Log subscription-level audit telemetry.", "azure-activity-log", "https://learn.microsoft.com/azure/azure-monitor/essentials/activity-log"),
                ("gcp-audit", "Google Cloud Audit Logs", "B", 0.80, "Google Cloud Platform Cloud Audit Logs administrative activity.", "gcp-cloud-audit", "https://cloud.google.com/logging/docs/audit"),
                ("k8s-audit", "Kubernetes Audit Log", "B", 0.80, "Kubernetes API server audit logging and admission control telemetry.", "k8s-api-audit", "https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/"),
                ("cloud-posture", "Cloud Security Posture Management / IAM Policy Export", "A", 0.95, "Authoritative configuration export of cloud IAM policies and resource states.", "cspm-policy-export", "local://cloud-posture"),
            ]
            for s_id, s_name, s_rel, s_wt, s_rat, s_hist, s_url in cloud_sources:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO sources (
                        id, name, admiralty_reliability, information_credibility,
                        credibility_note, reliability_rationale, historical_ids_json,
                        reliability_weight, source_type, url
                    ) VALUES (?, ?, ?, 'CONFIRMED', '', ?, ?, ?, 'cloud_telemetry', ?)
                    """,
                    (s_id, s_name, s_rel, s_rat, json.dumps([s_hist]), s_wt, s_url),
                )

            # 5. Verify no row loss on pre-existing tables
            post_counts = get_table_counts(conn)
            for tbl in CORE_TABLES_TO_VERIFY:
                if tbl in pre_counts:
                    if post_counts.get(tbl, 0) < pre_counts[tbl]:
                        raise RuntimeError(
                            f"Phase 4B.3.2 migration safety check failed: Table '{tbl}' dropped from {pre_counts[tbl]} to {post_counts.get(tbl, 0)}"
                        )

            # 6. Verify foreign keys
            fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            if fk_violations:
                raise RuntimeError(
                    f"Foreign key check failed after Phase 4B.3.2 migration: {fk_violations}"
                )

            migration_notes = {
                "columns_added_to_entities": [c[0] for c in cloud_cols],
                "cloud_metadata_table_created": True,
                "indexes_created": [
                    "uq_entities_cloud_identity",
                    "idx_entities_cloud_lookup",
                    "idx_entities_cloud_display",
                    "idx_cloud_metadata_native",
                    "idx_cloud_metadata_scope",
                    "idx_cloud_metadata_raw",
                ],
                "sources_registered": [s[0] for s in cloud_sources],
            }

            conn.execute(
                """
                INSERT INTO schema_migrations (
                    version, name, applied_at, backup_path, backup_sha256,
                    pre_counts_json, post_counts_json, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    MIGRATION_V9_VERSION,
                    MIGRATION_V9_NAME,
                    now_utc_iso(),
                    backup_info["backup_path"],
                    backup_info["sha256"],
                    json.dumps(pre_counts),
                    json.dumps(post_counts),
                    json.dumps(migration_notes),
                ),
            )

        post_ok, post_msg = verify_sqlite_integrity(db_path)
        if not post_ok:
            raise RuntimeError(f"Database failed post-migration integrity_check: {post_msg}")

        return {
            "status": "applied",
            "version": MIGRATION_V9_VERSION,
            "name": MIGRATION_V9_NAME,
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


def rollback_phase4b3_2_migration(
    db_path: Path,
    backup_path: Optional[Path] = None,
    expected_sha256: Optional[str] = None,
    force: bool = False,
) -> Dict[str, Any]:
    """
    Deterministically roll back Migration v9 (`v9_phase4b3_2_cloud_ontology`)
    to the verified pre-v9 backup state.
    Refuses destructive rollback if cloud-specific records exist unless force=True.
    """
    from cti.migrations import rollback_database_from_backup

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        cloud_records = 0
        if "cloud_metadata" in tables:
            cloud_records += conn.execute("SELECT COUNT(*) FROM cloud_metadata").fetchone()[0]
        if "entities" in tables:
            cols = [r[1] for r in conn.execute("PRAGMA table_info(entities)").fetchall()]
            if "provider" in cols:
                cloud_records += conn.execute("SELECT COUNT(*) FROM entities WHERE provider IS NOT NULL").fetchone()[0]
        if "relationships" in tables:
            rel_cols = [r[1] for r in conn.execute("PRAGMA table_info(relationships)").fetchall()]
            if "cross_account" in rel_cols:
                cloud_records += conn.execute(
                    "SELECT COUNT(*) FROM relationships WHERE relationship_type IN ('ATTACHED_TO', 'GRANTS_PERMISSION_ON', 'CAN_ASSUME', 'BELONGS_TO_SCOPE', 'ASSUMED_IDENTITY', 'INVOKED_CONTROL_PLANE', 'ACCESSED_RESOURCE')"
                ).fetchone()[0]

        if cloud_records > 0 and not force:
            raise RuntimeError(
                f"Rollback refused: database contains {cloud_records} cloud entity/metadata/relationship record(s) that would be permanently lost. Pass force=True to override."
            )

        resolved_backup = backup_path
        resolved_sha = expected_sha256
        if resolved_backup is None or resolved_sha is None:
            row = conn.execute(
                "SELECT backup_path, backup_sha256 FROM schema_migrations WHERE version = ?",
                (MIGRATION_V9_VERSION,),
            ).fetchone()
            if not row:
                raise RuntimeError(
                    "Cannot locate Migration v9 record in schema_migrations for rollback."
                )
            if resolved_backup is None:
                resolved_backup = Path(str(row["backup_path"]))
            if resolved_sha is None:
                resolved_sha = str(row["backup_sha256"])
    finally:
        conn.close()

    rb_res = rollback_database_from_backup(
        db_path=db_path,
        backup_path=resolved_backup,
        expected_sha256=resolved_sha,
    )
    rb_res["status"] = "restored"
    return rb_res


# =============================================================================
# Version 10: Phase 4B.3.4C Migration & Rollback
# Microsoft Entra OAuth Permission & Consent Intelligence Engine
# =============================================================================

MIGRATION_V10_VERSION = 10
MIGRATION_V10_NAME = "v10_phase4b3_4_entra_oauth"


def run_phase4b3_4_migration(
    db_path: Path,
    backup_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Execute Version 10 (Phase 4B.3.4C: Microsoft Entra OAuth Permission & Consent Intelligence)
    migration as a tracked, atomic transaction:
      1. Verify SQLite integrity before migration.
      2. Check idempotency: return if Version 10 is already applied.
      3. Create verified SHA-256 backup before migration.
      4. Create `oauth_permission_grants` table.
      5. Create `app_role_assignments` table.
      6. Create `federated_identity_credentials` table.
      7. Create dedicated performance and lookup indexes.
      8. Register Entra audit, sign-in, and OAuth configuration sources in `sources`.
      9. Verify zero historical row loss across all existing database tables.
      10. Verify PRAGMA foreign_key_check (0 violations) and PRAGMA integrity_check.
      11. Record migration in `schema_migrations`.
    """
    from cti.migrations import (
        CORE_TABLES_TO_VERIFY,
        create_verified_backup,
        get_table_counts,
        now_utc_iso,
        rollback_database_from_backup,
        verify_sqlite_integrity,
    )

    pre_ok, pre_msg = verify_sqlite_integrity(db_path)
    if not pre_ok:
        raise RuntimeError(f"Database failed pre-migration integrity_check: {pre_msg}")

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
        already = conn.execute(
            "SELECT * FROM schema_migrations WHERE version = ?",
            (MIGRATION_V10_VERSION,),
        ).fetchone()
        if already:
            return {
                "status": "already_applied",
                "version": MIGRATION_V10_VERSION,
                "name": MIGRATION_V10_NAME,
                "backup_path": already["backup_path"],
                "backup_sha256": already["backup_sha256"],
                "pre_counts": json.loads(already["pre_counts_json"]),
                "post_counts": json.loads(already["post_counts_json"]),
                "notes": json.loads(already["notes"] or "{}"),
            }
        pre_counts = get_table_counts(conn)
    finally:
        conn.close()

    backup_info = create_verified_backup(
        db_path=db_path, backup_dir=backup_dir, label="pre_v10_phase4b3_4_migration"
    )

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            # 1. Create oauth_permission_grants table
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS oauth_permission_grants (
                    id TEXT PRIMARY KEY,
                    grant_native_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    client_sp_id TEXT NOT NULL,
                    resource_sp_id TEXT NOT NULL,
                    consent_type TEXT NOT NULL,
                    principal_id TEXT,
                    scope_string TEXT NOT NULL,
                    is_high_privilege INTEGER NOT NULL DEFAULT 0,
                    source_reference TEXT,
                    observed_at TEXT,
                    collected_at TEXT NOT NULL,
                    attributes_json TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (client_sp_id) REFERENCES entities(id) ON DELETE CASCADE,
                    FOREIGN KEY (resource_sp_id) REFERENCES entities(id) ON DELETE CASCADE,
                    FOREIGN KEY (principal_id) REFERENCES entities(id) ON DELETE CASCADE,
                    UNIQUE (tenant_id, grant_native_id)
                )
                """
            )

            # 2. Create app_role_assignments table
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS app_role_assignments (
                    id TEXT PRIMARY KEY,
                    assignment_native_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    resource_sp_id TEXT NOT NULL,
                    app_role_id TEXT NOT NULL,
                    role_name TEXT,
                    principal_type TEXT,
                    is_high_privilege INTEGER NOT NULL DEFAULT 0,
                    source_reference TEXT,
                    observed_at TEXT,
                    collected_at TEXT NOT NULL,
                    attributes_json TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (principal_id) REFERENCES entities(id) ON DELETE CASCADE,
                    FOREIGN KEY (resource_sp_id) REFERENCES entities(id) ON DELETE CASCADE,
                    UNIQUE (tenant_id, assignment_native_id)
                )
                """
            )

            # 3. Create federated_identity_credentials table
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS federated_identity_credentials (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    app_object_id TEXT NOT NULL,
                    credential_name TEXT NOT NULL,
                    issuer TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    audiences_json TEXT NOT NULL,
                    source_reference TEXT,
                    observed_at TEXT,
                    collected_at TEXT NOT NULL,
                    attributes_json TEXT,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (app_object_id) REFERENCES entities(id) ON DELETE CASCADE,
                    UNIQUE (app_object_id, credential_name)
                )
                """
            )

            # 4. Create performance and lookup indexes
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_oauth_grants_client ON oauth_permission_grants(client_sp_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_oauth_grants_resource ON oauth_permission_grants(resource_sp_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_oauth_grants_principal ON oauth_permission_grants(principal_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_oauth_grants_tenant ON oauth_permission_grants(tenant_id)"
            )

            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_app_role_principal ON app_role_assignments(principal_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_app_role_resource ON app_role_assignments(resource_sp_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_app_role_tenant ON app_role_assignments(tenant_id)"
            )

            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_fed_cred_app ON federated_identity_credentials(app_object_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_fed_cred_issuer ON federated_identity_credentials(issuer)"
            )

            # 5. Register canonical Entra sources in sources table
            entra_sources = [
                ("entra-audit", "Microsoft Entra Audit Log", "B", 0.80, "Microsoft Entra directory audit and control-plane event telemetry.", "entra-audit-log", "https://learn.microsoft.com/entra/identity/monitoring-health/concept-audit-logs"),
                ("entra-signin", "Microsoft Entra Sign-in Log", "B", 0.80, "Microsoft Entra sign-in and token issuance telemetry.", "entra-signin-log", "https://learn.microsoft.com/entra/identity/monitoring-health/concept-sign-in-logs"),
                ("entra-oauth", "Microsoft Entra OAuth Consent & App Role Export", "A", 0.95, "Authoritative configuration export of Microsoft Entra OAuth permission grants and app role assignments.", "entra-oauth-export", "https://learn.microsoft.com/graph/api/resources/oauth2permissiongrant"),
            ]
            for s_id, s_name, s_rel, s_wt, s_rat, s_hist, s_url in entra_sources:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO sources (
                        id, name, admiralty_reliability, information_credibility,
                        credibility_note, reliability_rationale, historical_ids_json,
                        reliability_weight, source_type, url
                    ) VALUES (?, ?, ?, 'CONFIRMED', '', ?, ?, ?, 'cloud_telemetry', ?)
                    """,
                    (s_id, s_name, s_rel, s_rat, json.dumps([s_hist]), s_wt, s_url),
                )

            # 6. Verify zero row loss across all existing database tables
            post_counts = get_table_counts(conn)
            for tbl in list(pre_counts.keys()) + list(CORE_TABLES_TO_VERIFY):
                if tbl in pre_counts:
                    if post_counts.get(tbl, 0) < pre_counts[tbl]:
                        raise RuntimeError(
                            f"Phase 4B.3.4C migration safety check failed: Table '{tbl}' dropped from {pre_counts[tbl]} to {post_counts.get(tbl, 0)}"
                        )

            # 7. Verify foreign keys
            fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            if fk_violations:
                raise RuntimeError(
                    f"Foreign key check failed after Phase 4B.3.4C migration: {fk_violations}"
                )

            migration_notes = {
                "tables_created": [
                    "oauth_permission_grants",
                    "app_role_assignments",
                    "federated_identity_credentials",
                ],
                "indexes_created": [
                    "idx_oauth_grants_client",
                    "idx_oauth_grants_resource",
                    "idx_oauth_grants_principal",
                    "idx_oauth_grants_tenant",
                    "idx_app_role_principal",
                    "idx_app_role_resource",
                    "idx_app_role_tenant",
                    "idx_fed_cred_app",
                    "idx_fed_cred_issuer",
                ],
                "sources_registered": [s[0] for s in entra_sources],
            }

            conn.execute(
                """
                INSERT INTO schema_migrations (
                    version, name, applied_at, backup_path, backup_sha256,
                    pre_counts_json, post_counts_json, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    MIGRATION_V10_VERSION,
                    MIGRATION_V10_NAME,
                    now_utc_iso(),
                    backup_info["backup_path"],
                    backup_info["sha256"],
                    json.dumps(pre_counts),
                    json.dumps(post_counts),
                    json.dumps(migration_notes),
                ),
            )

        post_ok, post_msg = verify_sqlite_integrity(db_path)
        if not post_ok:
            raise RuntimeError(f"Database failed post-migration integrity_check: {post_msg}")

        return {
            "status": "applied",
            "version": MIGRATION_V10_VERSION,
            "name": MIGRATION_V10_NAME,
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


def rollback_phase4b3_4_migration(
    db_path: Path,
    backup_path: Optional[Path] = None,
    expected_sha256: Optional[str] = None,
    force: bool = False,
) -> Dict[str, Any]:
    """
    Deterministically roll back Migration v10 (`v10_phase4b3_4_entra_oauth`)
    to the verified pre-v10 backup state.
    Refuses destructive rollback if OAuth/Entra records exist unless force=True.
    """
    from cti.migrations import rollback_database_from_backup

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        oauth_records = 0
        if "oauth_permission_grants" in tables:
            oauth_records += conn.execute("SELECT COUNT(*) FROM oauth_permission_grants").fetchone()[0]
        if "app_role_assignments" in tables:
            oauth_records += conn.execute("SELECT COUNT(*) FROM app_role_assignments").fetchone()[0]
        if "federated_identity_credentials" in tables:
            oauth_records += conn.execute("SELECT COUNT(*) FROM federated_identity_credentials").fetchone()[0]

        if oauth_records > 0 and not force:
            raise RuntimeError(
                f"Rollback refused: database contains {oauth_records} Entra OAuth/app-role/federated credential record(s) that would be permanently lost. Pass force=True to override."
            )

        resolved_backup = backup_path
        resolved_sha = expected_sha256
        if resolved_backup is None or resolved_sha is None:
            row = conn.execute(
                "SELECT backup_path, backup_sha256 FROM schema_migrations WHERE version = ?",
                (MIGRATION_V10_VERSION,),
            ).fetchone()
            if not row:
                raise RuntimeError(
                    "Cannot locate Migration v10 record in schema_migrations for rollback."
                )
            if resolved_backup is None:
                resolved_backup = Path(str(row["backup_path"]))
            if resolved_sha is None:
                resolved_sha = str(row["backup_sha256"])
    finally:
        conn.close()

    rb_res = rollback_database_from_backup(
        db_path=db_path,
        backup_path=resolved_backup,
        expected_sha256=resolved_sha,
    )
    rb_res["status"] = "restored"
    return rb_res


