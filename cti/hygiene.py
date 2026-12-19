"""
CloudSentinel — Database Hygiene, Foreign-Key Repair & Scalable Ingestion Worker
=================================================================================
Addresses operational database hygiene and enterprise telemetry scale without
sacrificing single-binary SQLite portability:

1. `audit_database_hygiene(db_path)`:
   Non-destructive inspection of `PRAGMA integrity_check`, `PRAGMA foreign_key_check`,
   WAL/journal telemetry, orphan parent diagnostics, and table row statistics.

2. `repair_database_hygiene(db_path, ...)`:
   Backup-protected repair (`create_verified_backup` + SHA-256 verification) that
   registers missing source metadata (such as legacy `cloud-knowledge-base` FK gaps),
   applies WAL/index optimizations, runs `ANALYZE`, and re-verifies zero FK violations
   while preserving 100% of existing ThreatBook / CTI entities.

3. `NDJSONArchiveSink` & `CloudSentinelIngestionWorker`:
   Micro-batched WAL-tuned telemetry ingestion worker with pluggable external
   SIEM / object-storage NDJSON log offloading so raw high-volume telemetry streams
   can scale externally while canonical identity/indicator intelligence stays fast.
"""

from __future__ import annotations

import datetime as dt
import json
import requests
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from cti.migrations import compute_file_sha256, create_verified_backup, verify_sqlite_integrity
from cti.models import now_utc_iso


KNOWN_INTERNAL_SOURCES: Dict[str, Dict[str, str]] = {
    "cloud-knowledge-base": {
        "name": "CloudSentinel Doctrinal Knowledge Base",
        "admiralty_reliability": "A",
        "source_type": "curated-kb",
        "url": "internal://cloud-knowledge-base",
        "reliability_rationale": "Curated AWS/Azure/GCP/SaaS cloud platform baseline inventory.",
    },
    "gcp-audit": {
        "name": "Google Cloud Audit Logs",
        "admiralty_reliability": "B",
        "source_type": "cloud-telemetry",
        "url": "https://cloud.google.com/logging/docs/audit",
        "reliability_rationale": "First-party GCP control-plane and data-access audit logs.",
    },
    "k8s-audit": {
        "name": "Kubernetes Security & Audit Telemetry",
        "admiralty_reliability": "B",
        "source_type": "cloud-telemetry",
        "url": "https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/",
        "reliability_rationale": "Kubernetes RBAC manifests and API server audit logs.",
    },
}

SAFE_INDEX_DDL: Tuple[str, ...] = (
    "CREATE INDEX IF NOT EXISTS idx_rel_ev_source_ref ON relationship_evidence(source_reference);",
    "CREATE INDEX IF NOT EXISTS idx_obs_hist_source_ref ON observation_history(source_reference);",
    "CREATE INDEX IF NOT EXISTS idx_obs_hist_entity_source ON observation_history(entity_id, source_id);",
    "CREATE INDEX IF NOT EXISTS idx_entities_provider_native ON entities(provider, native_id);",
    "CREATE INDEX IF NOT EXISTS idx_entities_type_sub ON entities(entity_type, sub_type);",
    "CREATE INDEX IF NOT EXISTS idx_entities_primary_domain ON entities(json_extract(attributes_json, '$.primary_domain'));",
)


def audit_database_hygiene(db_path: Union[str, Path]) -> Dict[str, Any]:
    """Run a non-destructive integrity, foreign-key, WAL, and index audit on a SQLite DB."""
    path = Path(db_path).resolve()
    if not path.exists():
        raise FileNotFoundError(f"Database not found: {path}")

    integrity_ok, integrity_msg = verify_sqlite_integrity(path)
    wal_path = Path(f"{path}-wal")
    shm_path = Path(f"{path}-shm")

    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        journal_mode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0])
        page_count = int(conn.execute("PRAGMA page_count;").fetchone()[0])
        freelist_count = int(conn.execute("PRAGMA freelist_count;").fetchone()[0])

        fk_rows = conn.execute("PRAGMA foreign_key_check;").fetchall()
        fk_violations: List[Dict[str, Any]] = []
        missing_source_ids: set[str] = set()
        for row in fk_rows:
            tbl, rowid, parent, fkid = row[0], row[1], row[2], row[3]
            detail: Dict[str, Any] = {
                "table": tbl,
                "rowid": rowid,
                "parent_table": parent,
                "fkid": fkid,
            }
            if parent == "sources":
                try:
                    srow = conn.execute(f"SELECT source_id FROM {tbl} WHERE rowid = ?", (rowid,)).fetchone()
                    if srow and srow["source_id"]:
                        detail["missing_source_id"] = srow["source_id"]
                        missing_source_ids.add(str(srow["source_id"]))
                except sqlite3.Error:
                    pass
            fk_violations.append(detail)

        table_counts: Dict[str, int] = {}
        for tbl in ("entities", "relationships", "sources", "entity_observations", "observation_history"):
            exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                (tbl,),
            ).fetchone()
            if exists:
                table_counts[tbl] = int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])

        recommendations: List[str] = []
        if fk_violations:
            recommendations.append(
                f"Found {len(fk_violations)} foreign-key violation(s) "
                f"(missing parent sources: {sorted(missing_source_ids) or 'check parent entities'}). Run `db-hygiene --repair`."
            )
        if journal_mode.lower() != "wal":
            recommendations.append("Enable WAL journal_mode for concurrent reader/writer throughput.")
        if freelist_count > max(100, int(page_count * 0.25)):
            recommendations.append("High freelist ratio detected; consider running VACUUM/checkpoint.")
    finally:
        conn.close()

    return {
        "db_path": str(path),
        "db_sha256": compute_file_sha256(path),
        "db_size_bytes": path.stat().st_size,
        "wal_size_bytes": wal_path.stat().st_size if wal_path.exists() else 0,
        "shm_present": shm_path.exists(),
        "integrity_ok": integrity_ok,
        "integrity_message": integrity_msg,
        "journal_mode": journal_mode,
        "page_count": page_count,
        "freelist_count": freelist_count,
        "fk_violation_count": len(fk_violations),
        "fk_violations": fk_violations,
        "missing_source_ids": sorted(missing_source_ids),
        "table_counts": table_counts,
        "healthy": bool(integrity_ok and len(fk_violations) == 0),
        "recommendations": recommendations,
    }


def deduplicate_legacy_source_aliases(conn: sqlite3.Connection) -> Dict[str, Any]:
    """
    Merge duplicate legacy/slugified `sources` rows (defined in `SOURCE_ID_ALIASES`)
    into their canonical `source_id` across mutable operational tables (`entity_observations`,
    `relationship_evidence`, `relationship_validity`, `entity_aliases`, `http_cache`) while
    preserving append-only `observation_history` rows intact and recording merged alias IDs
    in `sources.historical_ids_json`.
    """
    from cti.database import SOURCE_ID_ALIASES

    merged_aliases: List[Dict[str, str]] = []
    rows_reassigned = 0
    duplicate_rows_pruned = 0

    existing_tables = {
        row[0]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }
    table_cols: Dict[str, set[str]] = {}
    # Note: `observation_history` is intentionally excluded because it is an immutable
    # append-only provenance ledger protected by UPDATE/DELETE triggers (and has no FK
    # referencing `sources`). `relationships.source_id` references `entities(id)`, not `sources(id)`.
    for tbl in (
        "sources",
        "entity_observations",
        "relationship_evidence",
        "relationship_validity",
        "entity_aliases",
        "http_cache",
    ):
        if tbl in existing_tables:
            table_cols[tbl] = {c[1] for c in conn.execute(f"PRAGMA table_info({tbl})").fetchall()}

    seen_pairs: set[Tuple[str, str]] = set()
    for alias_id, canonical_id in SOURCE_ID_ALIASES.items():
        if not alias_id or not canonical_id or alias_id == canonical_id:
            continue
        pair = (alias_id, canonical_id)
        if pair in seen_pairs:
            continue
        seen_pairs.add(pair)

        alias_row = conn.execute("SELECT * FROM sources WHERE id = ?", (alias_id,)).fetchone()
        if not alias_row:
            continue

        canon_exists = conn.execute("SELECT 1 FROM sources WHERE id = ?", (canonical_id,)).fetchone()
        if not canon_exists:
            cols = [c[1] for c in conn.execute("PRAGMA table_info(sources)").fetchall()]
            vals = [canonical_id if col == "id" else alias_row[col] for col in cols]
            placeholders = ",".join("?" for _ in cols)
            conn.execute(
                f"INSERT OR IGNORE INTO sources ({', '.join(cols)}) VALUES ({placeholders})",
                vals,
            )

        if "historical_ids_json" in table_cols.get("sources", set()):
            canon_hist_row = conn.execute(
                "SELECT historical_ids_json FROM sources WHERE id = ?",
                (canonical_id,),
            ).fetchone()
            historical_ids: List[str] = []
            for raw_hist in (
                canon_hist_row["historical_ids_json"] if canon_hist_row else "[]",
                alias_row["historical_ids_json"] if "historical_ids_json" in alias_row.keys() else "[]",
            ):
                if not raw_hist:
                    continue
                try:
                    parsed = json.loads(raw_hist)
                except (json.JSONDecodeError, TypeError, ValueError):
                    parsed = []
                if isinstance(parsed, list):
                    for item in parsed:
                        if isinstance(item, str) and item and item not in historical_ids:
                            historical_ids.append(item)
            if alias_id not in historical_ids:
                historical_ids.append(alias_id)
            conn.execute(
                "UPDATE sources SET historical_ids_json = ? WHERE id = ?",
                (json.dumps(historical_ids), canonical_id),
            )

        if "source_id" in table_cols.get("entity_observations", set()):
            del_cur = conn.execute(
                """
                DELETE FROM entity_observations
                WHERE source_id = ?
                  AND entity_id IN (SELECT entity_id FROM entity_observations WHERE source_id = ?)
                """,
                (alias_id, canonical_id),
            )
            duplicate_rows_pruned += max(0, int(del_cur.rowcount or 0))
            upd_cur = conn.execute(
                "UPDATE entity_observations SET source_id = ? WHERE source_id = ?",
                (canonical_id, alias_id),
            )
            rows_reassigned += max(0, int(upd_cur.rowcount or 0))

        if "source_id" in table_cols.get("relationship_evidence", set()):
            if "evidence_id" in table_cols.get("relationship_validity", set()):
                conn.execute(
                    """
                    UPDATE relationship_validity
                    SET evidence_id = (
                        SELECT c.id
                        FROM relationship_evidence AS a
                        JOIN relationship_evidence AS c
                          ON c.source_id = ?
                         AND c.relationship_id = a.relationship_id
                         AND c.epistemic_claim = a.epistemic_claim
                         AND c.evidence_snippet = a.evidence_snippet
                        WHERE a.id = relationship_validity.evidence_id
                        LIMIT 1
                    )
                    WHERE evidence_id IN (
                        SELECT a.id
                        FROM relationship_evidence AS a
                        JOIN relationship_evidence AS c
                          ON c.source_id = ?
                         AND c.relationship_id = a.relationship_id
                         AND c.epistemic_claim = a.epistemic_claim
                         AND c.evidence_snippet = a.evidence_snippet
                        WHERE a.source_id = ?
                    )
                    """,
                    (canonical_id, canonical_id, alias_id),
                )
            del_ev = conn.execute(
                """
                DELETE FROM relationship_evidence
                WHERE source_id = ?
                  AND EXISTS (
                      SELECT 1 FROM relationship_evidence AS c
                      WHERE c.source_id = ?
                        AND c.relationship_id = relationship_evidence.relationship_id
                        AND c.epistemic_claim = relationship_evidence.epistemic_claim
                        AND c.evidence_snippet = relationship_evidence.evidence_snippet
                  )
                """,
                (alias_id, canonical_id),
            )
            duplicate_rows_pruned += max(0, int(del_ev.rowcount or 0))
            upd_ev = conn.execute(
                "UPDATE relationship_evidence SET source_id = ? WHERE source_id = ?",
                (canonical_id, alias_id),
            )
            rows_reassigned += max(0, int(upd_ev.rowcount or 0))

        for tbl in ("relationship_validity", "entity_aliases", "http_cache"):
            if "source_id" in table_cols.get(tbl, set()):
                upd = conn.execute(
                    f"UPDATE {tbl} SET source_id = ? WHERE source_id = ?",
                    (canonical_id, alias_id),
                )
                rows_reassigned += max(0, int(upd.rowcount or 0))

        conn.execute("DELETE FROM sources WHERE id = ?", (alias_id,))
        merged_aliases.append({"alias_id": alias_id, "canonical_id": canonical_id})

    return {
        "merged_aliases": merged_aliases,
        "rows_reassigned": rows_reassigned,
        "duplicate_rows_pruned": duplicate_rows_pruned,
    }


def repair_database_hygiene(
    db_path: Union[str, Path],
    *,
    backup_dir: Optional[Union[str, Path]] = None,
    prune_unrecoverable_orphans: bool = False,
    compact: bool = False,
) -> Dict[str, Any]:
    """
    Create a verified SHA-256 backup and repair safe foreign-key / index / WAL hygiene issues:
    1. Registers any missing `sources` referenced by legacy `entity_observations` / `observation_history`
       / `relationships` rows (e.g., `cloud-knowledge-base`) without deleting valid entities.
    2. Applies safe query/dedup indexes (`SAFE_INDEX_DDL`).
    3. Optionally deletes truly unrecoverable orphaned child rows only if
       `prune_unrecoverable_orphans=True`.
    4. Runs `PRAGMA wal_checkpoint(TRUNCATE)` and `ANALYZE`, then re-audits FK integrity.
    """
    path = Path(db_path).resolve()
    pre_audit = audit_database_hygiene(path)

    bkp_target = Path(backup_dir) if backup_dir else (path.parent / "backups")
    backup_info = create_verified_backup(path, backup_dir=bkp_target, label="pre_hygiene_repair")

    registered_sources: List[str] = []
    pruned_rows: List[Dict[str, Any]] = []

    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = OFF;")
        conn.execute("PRAGMA busy_timeout = 10000;")

        # 1. Register missing source rows cleanly so zero observations or entities are lost
        from cti.models import ADMIRALTY_WEIGHTS

        for missing_sid in pre_audit["missing_source_ids"]:
            exists = conn.execute("SELECT 1 FROM sources WHERE id = ?", (missing_sid,)).fetchone()
            if exists:
                continue
            meta = KNOWN_INTERNAL_SOURCES.get(missing_sid, {
                "name": f"Recovered Source ({missing_sid})",
                "admiralty_reliability": "C",
                "source_type": "recovered-legacy",
                "url": f"internal://{missing_sid}",
                "reliability_rationale": "Auto-registered during CloudSentinel database hygiene repair.",
            })
            rating = meta.get("admiralty_reliability", "C")
            weight = ADMIRALTY_WEIGHTS.get(rating, 0.55)
            conn.execute(
                """
                INSERT OR IGNORE INTO sources (
                    id, name, admiralty_reliability, information_credibility,
                    credibility_note, reliability_rationale, historical_ids_json,
                    reliability_weight, source_type, url
                ) VALUES (?, ?, ?, '2', 'Hygiene auto-registration', ?, '[]', ?, ?, ?)
                """,
                (
                    missing_sid,
                    meta["name"],
                    rating,
                    meta["reliability_rationale"],
                    weight,
                    meta["source_type"],
                    meta["url"],
                ),
            )
            registered_sources.append(missing_sid)

        # 1b. Merge redundant legacy / display-slug source aliases into canonical IDs
        dedup_info = deduplicate_legacy_source_aliases(conn)

        # 1c. Backfill `intel_domains` / `primary_domain` attributes & `domain:*` tags idempotently
        from cti.domains import backfill_entity_domains

        domain_backfill_info = backfill_entity_domains(conn)

        # 2. Check remaining FK violations (e.g., pointing to deleted entities/reports)
        if prune_unrecoverable_orphans:
            rem_fks = conn.execute("PRAGMA foreign_key_check;").fetchall()
            for row in rem_fks:
                tbl, rowid = row[0], row[1]
                conn.execute(f"DELETE FROM {tbl} WHERE rowid = ?", (rowid,))
                pruned_rows.append({"table": tbl, "rowid": rowid, "parent_table": row[2]})

        # 3. Apply scalability indexes & WAL optimization
        for ddl in SAFE_INDEX_DDL:
            try:
                conn.execute(ddl)
            except sqlite3.Error:
                pass
        # Commit pending writes before changing journal_mode; SQLite ignores WAL transitions mid-transaction.
        conn.commit()
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("ANALYZE;")
        conn.commit()
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        except sqlite3.Error:
            pass
    finally:
        conn.close()

    compaction_info: Optional[Dict[str, Any]] = None
    if compact:
        compaction_info = compact_database_hygiene(path)

    post_audit = audit_database_hygiene(path)
    result: Dict[str, Any] = {
        "status": "REPAIRED" if post_audit["healthy"] else "PARTIAL_REPAIR",
        "backup": backup_info,
        "registered_sources": registered_sources,
        "deduplicated_sources": dedup_info,
        "backfilled_domains": domain_backfill_info,
        "pruned_rows": pruned_rows,
        "pre_fk_violations": pre_audit["fk_violation_count"],
        "post_fk_violations": post_audit["fk_violation_count"],
        "post_audit": post_audit,
    }
    if compaction_info is not None:
        result["compaction"] = compaction_info
    return result


def compact_database_hygiene(
    db_path: Union[str, Path],
    *,
    max_cache_age_days: int = 7,
    vacuum: bool = True,
) -> Dict[str, Any]:
    """
    Reclaim SQLite storage safely without touching append-only `observation_history`:
    1. Purges expired `http_cache` entries (`expires_at < now`, or older than `max_cache_age_days`).
    2. Applies missing scalability indexes (`SAFE_INDEX_DDL`).
    3. Runs `PRAGMA wal_checkpoint(TRUNCATE)`, `VACUUM` (when `vacuum=True`), and `ANALYZE`,
       returning before/after byte sizes and post-compaction FK/integrity audit results.
    """
    path = Path(db_path).resolve()
    if not path.exists():
        raise FileNotFoundError(f"Database not found: {path}")

    wal_path = Path(f"{path}-wal")
    bytes_before = int(path.stat().st_size)
    wal_bytes_before = int(wal_path.stat().st_size) if wal_path.exists() else 0

    now = dt.datetime.now(dt.timezone.utc)
    now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    http_cache_rows_pruned = 0

    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 15000;")

        has_cache = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='http_cache'"
        ).fetchone()
        if has_cache:
            if max_cache_age_days is not None and max_cache_age_days > 0:
                cutoff = (now - dt.timedelta(days=max_cache_age_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
                cur = conn.execute(
                    "DELETE FROM http_cache WHERE expires_at < ? OR fetched_at < ?",
                    (now_iso, cutoff),
                )
            else:
                cur = conn.execute("DELETE FROM http_cache WHERE expires_at < ?", (now_iso,))
            http_cache_rows_pruned = max(0, int(cur.rowcount or 0))

        for ddl in SAFE_INDEX_DDL:
            try:
                conn.execute(ddl)
            except sqlite3.Error:
                pass

        conn.commit()
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        except sqlite3.Error:
            pass

        if vacuum:
            conn.execute("VACUUM;")
            conn.execute("ANALYZE;")
            conn.commit()
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except sqlite3.Error:
                pass
    finally:
        conn.close()

    bytes_after = int(path.stat().st_size)
    wal_bytes_after = int(wal_path.stat().st_size) if wal_path.exists() else 0
    post_audit = audit_database_hygiene(path)
    total_before = bytes_before + wal_bytes_before
    total_after = bytes_after + wal_bytes_after
    return {
        "status": "COMPACTED" if post_audit["healthy"] else "PARTIAL_COMPACT",
        "db_path": str(path),
        "http_cache_rows_pruned": http_cache_rows_pruned,
        "vacuum_ran": bool(vacuum),
        "bytes_before": bytes_before,
        "bytes_after": bytes_after,
        "wal_bytes_before": wal_bytes_before,
        "wal_bytes_after": wal_bytes_after,
        "bytes_reclaimed": total_before - total_after,
        "post_fk_violations": post_audit["fk_violation_count"],
        "post_audit": post_audit,
    }


class NDJSONArchiveSink:
    """
    Append-only NDJSON telemetry offload sink for SIEM / data-lake pipelines
    (Splunk HEC / BigQuery / S3 Parquet staging).
    """

    def __init__(self, archive_path: Union[str, Path]):
        self.archive_path = Path(archive_path)
        self.archive_path.parent.mkdir(parents=True, exist_ok=True)
        self.written_records = 0

    def write_batch(self, events: Sequence[Dict[str, Any]]) -> int:
        if not events:
            return 0
        with self.archive_path.open("a", encoding="utf-8") as fh:
            for ev in events:
                fh.write(json.dumps(ev, default=str) + "\n")
                self.written_records += 1
        return len(events)


class CloudSentinelIngestionWorker:
    """
    Micro-batched WAL-tuned telemetry ingestion worker with optional external SIEM/NDJSON
    log archiving. Tuned for high-volume AWS CloudTrail, Entra ID, GCP Audit, Kubernetes
    Audit, and STIX IOC streams.
    """

    def __init__(
        self,
        graph_db: Any,
        *,
        batch_size: int = 250,
        archive_sink: Optional[NDJSONArchiveSink] = None,
    ):
        self.graph_db = graph_db
        self.batch_size = max(1, int(batch_size))
        self.archive_sink = archive_sink
        self._configure_sqlite_for_streaming()

    def _configure_sqlite_for_streaming(self) -> None:
        conn = getattr(self.graph_db, "conn", None)
        if conn is None or getattr(self.graph_db, "read_only", False):
            return
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("PRAGMA busy_timeout = 15000;")
            conn.execute("PRAGMA temp_store = MEMORY;")
            conn.execute("PRAGMA cache_size = -32000;")
        except sqlite3.Error:
            pass

    def process_stream(
        self,
        records: Iterable[Dict[str, Any]],
        *,
        format_hint: str = "auto",
        cluster_name: str = "default-cluster",
        source_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Process a stream/iterator of telemetry events in micro-batches while preserving
        deterministic deduplication, provenance, and source-IP correlation.
        """
        from cti.cloudtrail import ingest_cloudtrail_record
        from cti.ecosystem import _ensure_ecosystem_source, detect_payload_format
        from cti.entra_telemetry import ingest_entra_audit_log, ingest_entra_signin_log
        from cti.gcp_audit import ingest_gcp_audit_log
        from cti.kubernetes import ingest_k8s_audit_event

        ensured_sources: set[str] = set()

        def _sid(default_sid: str) -> str:
            chosen = source_id or default_sid
            if chosen not in ensured_sources:
                _ensure_ecosystem_source(self.graph_db, chosen)
                ensured_sources.add(chosen)
            return chosen

        t0 = time.perf_counter()
        stats: Dict[str, Any] = {
            "batch_size": self.batch_size,
            "batches_committed": 0,
            "total_records": 0,
            "ingested": 0,
            "duplicates": 0,
            "failed_operations": 0,
            "linked_source_ips": 0,
            "errors": 0,
            "archived_records": 0,
            "formats_seen": {},
        }

        conn = self.graph_db.conn
        batch: List[Dict[str, Any]] = []

        def _flush_batch(items: List[Dict[str, Any]]) -> None:
            if not items:
                return
            archive_rows: List[Dict[str, Any]] = []
            for rec in items:
                stats["total_records"] += 1
                fmt = format_hint if format_hint != "auto" else detect_payload_format(rec)
                stats["formats_seen"][fmt] = stats["formats_seen"].get(fmt, 0) + 1
                try:
                    if fmt in ("cloudtrail", "aws-cloudtrail"):
                        res = ingest_cloudtrail_record(self.graph_db, rec, source_id=_sid("aws-cloudtrail"))
                    elif fmt in ("entra_signin", "entra-signin-logs"):
                        res = ingest_entra_signin_log(self.graph_db, rec, source_id=_sid("entra-signin"))
                    elif fmt in ("entra_audit", "entra-audit-logs"):
                        res = ingest_entra_audit_log(self.graph_db, rec, source_id=_sid("entra-audit"))
                    elif fmt in ("gcp_audit", "gcp-audit-logs"):
                        res = ingest_gcp_audit_log(self.graph_db, rec, source_id=_sid("gcp-audit"))
                    elif fmt in ("k8s_audit", "k8s-audit-logs"):
                        res = ingest_k8s_audit_event(
                            self.graph_db,
                            rec,
                            cluster_name=cluster_name,
                            source_id=_sid("k8s-audit"),
                        )
                    else:
                        raise ValueError(f"Unsupported stream record format: {fmt}")

                    st = res.get("status", "")
                    if st == "DUPLICATE_EVENT":
                        stats["duplicates"] += 1
                    elif st == "FAILED_OPERATION":
                        stats["failed_operations"] += 1
                    elif res.get("relationship_created"):
                        stats["ingested"] += 1
                    if res.get("source_ip_indicator_id"):
                        stats["linked_source_ips"] += 1
                    if res.get("linked_ip_ids"):
                        stats["linked_source_ips"] += len(res["linked_ip_ids"])

                    if self.archive_sink is not None:
                        archive_rows.append({
                            "ingested_at": now_utc_iso(),
                            "format": fmt,
                            "result_status": st,
                            "raw": rec,
                        })
                except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError):
                    stats["errors"] += 1
            conn.commit()
            stats["batches_committed"] += 1

            if self.archive_sink is not None and archive_rows:
                stats["archived_records"] += self.archive_sink.write_batch(archive_rows)

        for rec in records:
            if not isinstance(rec, dict):
                continue
            batch.append(rec)
            if len(batch) >= self.batch_size:
                _flush_batch(batch)
                batch = []
        if batch:
            _flush_batch(batch)

        elapsed = max(0.0001, time.perf_counter() - t0)
        stats["elapsed_seconds"] = round(elapsed, 4)
        stats["records_per_second"] = round(stats["total_records"] / elapsed, 2)
        return stats
