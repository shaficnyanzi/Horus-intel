"""
Canonical SQLite Property Graph & Provenance Database Engine (Facade)
=====================================================================
Clean facade composing the modular `cti.db` persistence mixins and constants
while preserving 100% backward-compatible imports across `cti.database`.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Optional

from cti.db import (
    SHARED_PROVIDER_HANDLE_PATTERNS,
    SOURCE_ID_ALIASES,
    VERIFIED_SHARED_PROVIDER_ASNS,
    _CloudOpsMixin,
    _MutationMixin,
    _QueryMixin,
    _SchemaMixin,
    can_merge_provider_entities,
    classify_hosting_provider_asn,
    is_shared_cloud_or_hosting_provider,
    normalize_source_id,
    validate_information_credibility,
)
from cti.migrations import (
    MIGRATION_V3_NAME,
    MIGRATION_V3_VERSION,
    MIGRATION_V4_NAME,
    MIGRATION_V4_VERSION,
    MIGRATION_V5_NAME,
    MIGRATION_V5_VERSION,
    MIGRATION_V6_NAME,
    MIGRATION_V6_VERSION,
    MIGRATION_V7_NAME,
    MIGRATION_V7_VERSION,
    MIGRATION_V8_NAME,
    MIGRATION_V8_VERSION,
    MIGRATION_V9_NAME,
    MIGRATION_V9_VERSION,
    MIGRATION_V10_NAME,
    MIGRATION_V10_VERSION,
    rollback_phase2b1_migration,
    rollback_phase2b3_migration,
    rollback_phase3_1_2_migration,
    rollback_phase4b1_2_migration,
    rollback_phase4b2_1_migration,
    rollback_phase4b2_2_migration,
    rollback_phase4b3_2_migration,
    rollback_phase4b3_4_migration,
    run_phase2b1_migration,
    run_phase2b3_migration,
    run_phase3_1_2_migration,
    run_phase4b1_2_migration,
    run_phase4b2_1_migration,
    run_phase4b2_2_migration,
    run_phase4b3_2_migration,
    run_phase4b3_4_migration,
)
from cti.search_index import ensure_fts5_index, rebuild_fts5_index


class CTIGraphDB(_SchemaMixin, _MutationMixin, _QueryMixin, _CloudOpsMixin):
    """SQLite graph persistence layer with provenance, alias resolution, and confidence scoring."""

    def __init__(self, conn: sqlite3.Connection, read_only: bool = False) -> None:
        self.conn = conn
        self.read_only = bool(read_only)
        self.conn.row_factory = sqlite3.Row
        self._fts5_ready: Optional[bool] = None
        if self.read_only:
            self._verify_read_only_schema()
        else:
            self._init_graph_schema()
            self._seed_default_sources()
            ensure_fts5_index(self.conn)
            has_ent = self.conn.execute("SELECT EXISTS(SELECT 1 FROM entities)").fetchone()[0]
            has_fts = self.conn.execute("SELECT EXISTS(SELECT 1 FROM entities_fts)").fetchone()[0]
            if has_ent and not has_fts:
                rebuild_fts5_index(self.conn)
            self._fts5_ready = True

    @classmethod
    def open_readonly(cls, db_path: Path | str) -> CTIGraphDB:
        """
        Open a strictly read-only CTIGraphDB connection via SQLite URI mode=ro.
        Performs ZERO DDL, ZERO source seeding, and ZERO write transactions.
        """
        p = Path(db_path).resolve()
        conn = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
        try:
            return cls(conn, read_only=True)
        except Exception:
            conn.close()
            raise


__all__ = [
    "CTIGraphDB",
    "SHARED_PROVIDER_HANDLE_PATTERNS",
    "SOURCE_ID_ALIASES",
    "VERIFIED_SHARED_PROVIDER_ASNS",
    "can_merge_provider_entities",
    "classify_hosting_provider_asn",
    "is_shared_cloud_or_hosting_provider",
    "normalize_source_id",
    "validate_information_credibility",
    "MIGRATION_V3_NAME", "MIGRATION_V3_VERSION",
    "MIGRATION_V4_NAME", "MIGRATION_V4_VERSION",
    "MIGRATION_V5_NAME", "MIGRATION_V5_VERSION",
    "MIGRATION_V6_NAME", "MIGRATION_V6_VERSION",
    "MIGRATION_V7_NAME", "MIGRATION_V7_VERSION",
    "MIGRATION_V8_NAME", "MIGRATION_V8_VERSION",
    "MIGRATION_V9_NAME", "MIGRATION_V9_VERSION",
    "MIGRATION_V10_NAME", "MIGRATION_V10_VERSION",
    "run_phase2b1_migration", "rollback_phase2b1_migration",
    "run_phase2b3_migration", "rollback_phase2b3_migration",
    "run_phase3_1_2_migration", "rollback_phase3_1_2_migration",
    "run_phase4b1_2_migration", "rollback_phase4b1_2_migration",
    "run_phase4b2_1_migration", "rollback_phase4b2_1_migration",
    "run_phase4b2_2_migration", "rollback_phase4b2_2_migration",
    "run_phase4b3_2_migration", "rollback_phase4b3_2_migration",
    "run_phase4b3_4_migration", "rollback_phase4b3_4_migration",
]
