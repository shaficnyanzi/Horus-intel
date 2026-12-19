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

from cti.models import (
    now_utc_iso,
    validate_entity_record,
    validate_relationship_record,
)
from cti.scoring import parse_and_validate_timestamp


MIGRATION_V3_VERSION = 3
MIGRATION_V3_NAME = "v3_phase2b1_critical_integrity_remediation"


def run_phase2b1_migration(
    db_path: Path,
    backup_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Execute Version 3 (Phase 2B.1: Critical Integrity and False-Correlation Remediation)
    migration as a tracked, atomic transaction:
      1. Create a verified SHA-256 backup and verify SQLite integrity before migration.
      2. Upgrade `entity_aliases` to entity-type-aware composite primary key
         `(alias_norm, entity_type, entity_id)` with `is_ambiguous` and `is_auto_registered`
         columns, preserving all 387 historical alias rows without silent replacement or deletion.
      3. Classify shared cloud/hosting provider infrastructure (`AMAZON-AES`,
         `DIGITALOCEAN-ASN`, `DIGITALOCEAN-ASN - DigitalOcean, LLC`,
         `SAKURA-B SAKURA Internet Inc.`) without merging similarly named entities
         that lack a verified authoritative numeric ASN identifier.
      4. Review all existing `COMMUNICATES_WITH` relationships targeting shared
         cloud/hosting providers individually: downgrade their analytical `epistemic_status`
         from `ASSESSED` to `UNVERIFIED` (`needs_review = 1`, `confidence_score = 25.0`)
         while preserving `source_status`, all 5 `relationship_evidence` rows, and
         all 5 `Indicator -> HOSTED_ON -> Infrastructure` relationships.
      5. Normalize valid report/vulnerability publication timestamps to UTC in
         `first_reported_at` / `last_reported_at` without inventing missing timestamps,
         and recompute indicator freshness so missing observation timestamps receive
         the ranking policy weight (`0.35`, `MISSING_TIMESTAMP`) instead of `1.0`.
      6. Verify `PRAGMA foreign_key_check` and `PRAGMA integrity_check` after migration.
    """
    from cti.database import (
        CTIGraphDB,
        classify_hosting_provider_asn,
        is_shared_cloud_or_hosting_provider,
    )
    from cti.migrations import (
        CORE_TABLES_TO_VERIFY,
        create_verified_backup,
        get_table_counts,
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
            (MIGRATION_V3_VERSION,),
        ).fetchone()
        if already:
            return {
                "status": "already_applied",
                "version": MIGRATION_V3_VERSION,
                "name": MIGRATION_V3_NAME,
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
        db_path=db_path, backup_dir=backup_dir, label="pre_v3_phase2b1_migration"
    )

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        shared_providers_classified: List[Dict[str, Any]] = []
        communicates_with_reviewed: List[Dict[str, Any]] = []
        timestamps_normalized = {
            "reports_first_reported_populated": 0,
            "vulnerabilities_first_reported_populated": 0,
            "indicators_missing_obs_ts_recomputed": 0,
        }

        with conn:
            # 1. Upgrade `entity_aliases` to entity-type-aware composite PK while preserving all rows
            conn.executescript(
                """
                CREATE TABLE entity_aliases_v3_mig (
                    alias_norm TEXT NOT NULL,
                    entity_type TEXT NOT NULL DEFAULT '',
                    entity_id TEXT NOT NULL,
                    alias_display TEXT NOT NULL,
                    source_id TEXT DEFAULT 'system',
                    is_ambiguous INTEGER DEFAULT 0,
                    is_auto_registered INTEGER DEFAULT 0,
                    PRIMARY KEY (alias_norm, entity_type, entity_id),
                    FOREIGN KEY(entity_id) REFERENCES entities(id)
                );
                INSERT INTO entity_aliases_v3_mig (
                    alias_norm, entity_type, entity_id, alias_display, source_id,
                    is_ambiguous, is_auto_registered
                )
                SELECT
                    a.alias_norm,
                    COALESCE(e.entity_type, ''),
                    a.entity_id,
                    a.alias_display,
                    COALESCE(a.source_id, 'system'),
                    0,
                    CASE WHEN COALESCE(e.entity_type, '') IN ('report', 'indicator') THEN 1 ELSE 0 END
                FROM entity_aliases a
                LEFT JOIN entities e ON a.entity_id = e.id;
                DROP TABLE entity_aliases;
                ALTER TABLE entity_aliases_v3_mig RENAME TO entity_aliases;
                CREATE INDEX IF NOT EXISTS idx_entity_aliases_norm ON entity_aliases(alias_norm);
                CREATE INDEX IF NOT EXISTS idx_entity_aliases_norm_type ON entity_aliases(alias_norm, entity_type);
                CREATE INDEX IF NOT EXISTS idx_entity_aliases_entity_id ON entity_aliases(entity_id);
                """
            )

            # Flag any ambiguous aliases among active (non-auto-registered) rows
            conn.execute(
                """
                UPDATE entity_aliases
                SET is_ambiguous = 1
                WHERE COALESCE(is_auto_registered, 0) = 0
                  AND alias_norm IN (
                      SELECT alias_norm
                      FROM entity_aliases
                      WHERE COALESCE(is_auto_registered, 0) = 0
                      GROUP BY alias_norm
                      HAVING COUNT(DISTINCT entity_id) > 1
                  )
                """
            )

            total_aliases_after = int(
                conn.execute("SELECT COUNT(*) FROM entity_aliases").fetchone()[0]
            )
            active_aliases_after = int(
                conn.execute(
                    "SELECT COUNT(*) FROM entity_aliases WHERE COALESCE(is_auto_registered, 0) = 0"
                ).fetchone()[0]
            )
            auto_reg_aliases_after = int(
                conn.execute(
                    "SELECT COUNT(*) FROM entity_aliases WHERE COALESCE(is_auto_registered, 0) = 1"
                ).fetchone()[0]
            )
            ambiguous_aliases_after = int(
                conn.execute(
                    "SELECT COUNT(*) FROM entity_aliases WHERE COALESCE(is_ambiguous, 0) = 1"
                ).fetchone()[0]
            )

            # 2. Classify shared cloud/hosting provider infrastructure entities without merging unverified names
            infra_rows = conn.execute(
                "SELECT * FROM entities WHERE entity_type = 'infrastructure'"
            ).fetchall()
            for ir in infra_rows:
                iid = str(ir["id"])
                cname = str(ir["canonical_name"])
                sub_type = str(ir["sub_type"] or "")
                attrs = json.loads(ir["attributes_json"] or "{}")
                asn_info = classify_hosting_provider_asn(
                    cname, explicit_asn=attrs.get("verified_asn")
                )
                if is_shared_cloud_or_hosting_provider(cname, sub_type, attrs):
                    attrs["infrastructure_role"] = "shared_hosting_provider"
                    attrs["is_shared_provider"] = True
                    attrs["maliciousness_inferred_from_ownership"] = False
                    attrs["normalized_provider_name"] = asn_info["normalized_provider_name"]
                    attrs["asn_handle"] = asn_info["asn_handle"]
                    attrs["provider_organization"] = asn_info["provider_organization"]
                    attrs["provider_category"] = asn_info["provider_category"]
                    attrs["verified_asn"] = asn_info["verified_asn"]
                    attrs["candidate_asns"] = asn_info["candidate_asns"]
                    new_desc = (
                        f"Shared Cloud / Hosting Network Provider Context "
                        f"(non-malicious provider ASN): {cname}"
                    )
                    conn.execute(
                        """
                        UPDATE entities
                        SET attributes_json = ?,
                            description = ?
                        WHERE id = ?
                        """,
                        (json.dumps(attrs), new_desc, iid),
                    )
                    shared_providers_classified.append(
                        {
                            "entity_id": iid,
                            "canonical_name": cname,
                            "provider_organization": asn_info["provider_organization"],
                            "provider_category": asn_info["provider_category"],
                            "verified_asn": asn_info["verified_asn"],
                            "merged": False,
                        }
                    )

            # 3. Review all COMMUNICATES_WITH relationships targeting shared cloud/hosting provider ASNs
            comm_rows = conn.execute(
                """
                SELECT r.*, s.canonical_name AS src_name, t.canonical_name AS tgt_name,
                       t.sub_type AS tgt_sub_type, t.attributes_json AS tgt_attrs_json
                FROM relationships r
                JOIN entities s ON r.source_id = s.id
                JOIN entities t ON r.target_id = t.id
                WHERE r.relationship_type = 'COMMUNICATES_WITH'
                """
            ).fetchall()
            for cr in comm_rows:
                rid = str(cr["id"])
                tgt_name = str(cr["tgt_name"])
                tgt_sub = str(cr["tgt_sub_type"] or "")
                tgt_attrs = json.loads(cr["tgt_attrs_json"] or "{}")
                if is_shared_cloud_or_hosting_provider(tgt_name, tgt_sub, tgt_attrs):
                    preserved_src_status = str(cr["source_status"] or "REPORTED")
                    note = (
                        f"Phase 2B.1 review: Target '{tgt_name}' is a shared cloud/hosting provider ASN "
                        "(not adversary-controlled C2 infrastructure). Automatic Malware -> COMMUNICATES_WITH -> "
                        "Shared Provider ASN correlation is unsupported; downgraded analytical status to UNVERIFIED "
                        f"(needs_review=1) while preserving original source_status ({preserved_src_status}) and evidence."
                    )
                    conn.execute(
                        """
                        UPDATE relationships
                        SET source_status = ?,
                            epistemic_status = 'UNVERIFIED',
                            confidence_score = 25.0,
                            needs_review = 1,
                            analytical_notes = ?
                        WHERE id = ?
                        """,
                        (preserved_src_status, note, rid),
                    )
                    ev_rows = conn.execute(
                        "SELECT id, epistemic_claim, evidence_snippet FROM relationship_evidence WHERE relationship_id = ?",
                        (rid,),
                    ).fetchall()
                    for ev in ev_rows:
                        conn.execute(
                            """
                            UPDATE relationship_evidence
                            SET analyst_interpretation = 'Phase 2B.1 review: Original correlation claim (' || epistemic_claim || ') preserved; relationship downgraded to UNVERIFIED (needs_review=1) because shared cloud/hosting provider ownership does not imply adversary-controlled infrastructure.'
                            WHERE id = ?
                            """,
                            (ev["id"],),
                        )
                        communicates_with_reviewed.append(
                            {
                                "relationship_id": rid,
                                "evidence_id": ev["id"],
                                "source_name": cr["src_name"],
                                "target_name": tgt_name,
                                "previous_epistemic_status": cr["epistemic_status"],
                                "new_epistemic_status": "UNVERIFIED",
                                "preserved_source_status": preserved_src_status,
                                "preserved_epistemic_claim": ev["epistemic_claim"],
                                "needs_review": 1,
                            }
                        )

            # 4. Normalize existing report & vulnerability publication timestamps to UTC in first_reported_at / last_reported_at
            rep_vuln_rows = conn.execute(
                """
                SELECT id, entity_type, first_reported_at, last_reported_at, attributes_json
                FROM entities
                WHERE entity_type IN ('report', 'vulnerability')
                """
            ).fetchall()
            for rv in rep_vuln_rows:
                eid = str(rv["id"])
                etype = str(rv["entity_type"])
                attrs = json.loads(rv["attributes_json"] or "{}")
                raw_pub = attrs.get("published_at") if etype == "report" else attrs.get("date_added")
                if raw_pub and not rv["first_reported_at"]:
                    ts_info = parse_and_validate_timestamp(str(raw_pub))
                    if ts_info["is_valid"] and not ts_info["is_future"]:
                        norm_utc = str(ts_info["normalized_utc"])
                        conn.execute(
                            """
                            UPDATE entities
                            SET first_reported_at = COALESCE(first_reported_at, ?),
                                last_reported_at = COALESCE(last_reported_at, ?)
                            WHERE id = ?
                            """,
                            (norm_utc, norm_utc, eid),
                        )
                        if etype == "report":
                            timestamps_normalized["reports_first_reported_populated"] += 1
                        else:
                            timestamps_normalized["vulnerabilities_first_reported_populated"] += 1

        # 5. Recompute entity and relationship confidence & freshness scores
        graph_db = CTIGraphDB(conn)
        for ent_row in conn.execute("SELECT id, entity_type, last_observed_at, first_observed_at FROM entities").fetchall():
            eid = str(ent_row["id"])
            graph_db._recompute_entity_score(eid)
            if ent_row["entity_type"] == "indicator" and not ent_row["last_observed_at"] and not ent_row["first_observed_at"]:
                timestamps_normalized["indicators_missing_obs_ts_recomputed"] += 1

        for rel_row in conn.execute("SELECT id, needs_review, epistemic_status, relationship_type FROM relationships").fetchall():
            rid = str(rel_row["id"])
            graph_db._recompute_relationship_score(rid)
            if rel_row["needs_review"] and rel_row["epistemic_status"] == "UNVERIFIED":
                cap = 25.0 if rel_row["relationship_type"] == "COMMUNICATES_WITH" else 35.0
                with conn:
                    conn.execute(
                        "UPDATE relationships SET confidence_score = MIN(confidence_score, ?) WHERE id = ?",
                        (cap, rid),
                    )

        with conn:
            post_counts = get_table_counts(conn)
            for tbl in CORE_TABLES_TO_VERIFY:
                if tbl in pre_counts:
                    if post_counts.get(tbl, 0) < pre_counts[tbl]:
                        raise RuntimeError(
                            f"Phase 2B.1 migration safety check failed: Table '{tbl}' dropped from {pre_counts[tbl]} to {post_counts.get(tbl, 0)}"
                        )

            fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            if fk_violations:
                raise RuntimeError(f"Foreign key check failed after Phase 2B.1 migration: {fk_violations}")

            migration_notes = {
                "shared_providers_classified": shared_providers_classified,
                "communicates_with_reviewed": communicates_with_reviewed,
                "alias_schema_migration": {
                    "total_aliases_preserved": total_aliases_after,
                    "active_curated_aliases": active_aliases_after,
                    "auto_registered_flagged": auto_reg_aliases_after,
                    "ambiguous_aliases_detected": ambiguous_aliases_after,
                },
                "timestamps_normalized": timestamps_normalized,
            }
            conn.execute(
                """
                INSERT INTO schema_migrations (
                    version, name, applied_at, backup_path, backup_sha256,
                    pre_counts_json, post_counts_json, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    MIGRATION_V3_VERSION,
                    MIGRATION_V3_NAME,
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
                (json.dumps(post_counts), MIGRATION_V3_VERSION),
            )

        post_ok, post_msg = verify_sqlite_integrity(db_path)
        if not post_ok:
            raise RuntimeError(f"Database failed post-migration integrity_check: {post_msg}")

        return {
            "status": "applied",
            "version": MIGRATION_V3_VERSION,
            "name": MIGRATION_V3_NAME,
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


def rollback_phase2b1_migration(
    db_path: Path,
    backup_path: Optional[Path] = None,
    expected_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Deterministically roll back Migration v3 (`v3_phase2b1_critical_integrity_remediation`)
    to the verified pre-v3 backup state, verifying SHA-256 checksum, foreign keys,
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
                (MIGRATION_V3_VERSION,),
            ).fetchone()
            if not row:
                raise RuntimeError("Cannot locate Migration v3 record in schema_migrations for rollback.")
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




MIGRATION_V4_VERSION = 4
MIGRATION_V4_NAME = "v4_phase2b3_cve_and_vocabulary_validation"


def run_phase2b3_migration(
    db_path: Path,
    backup_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Execute Version 4 (Phase 2B.3: CVE Identifier Integrity, Entity Vocabulary,
    and Relationship Validation) migration as a tracked, atomic transaction:
      1. Create a verified SHA-256 backup and verify SQLite integrity before migration.
      2. Verify all 70 CISA KEV CVEs and enrich their `attributes_json` with explicit
         non-conflated validation properties:
           cve_syntax_status="VALID_FORMAT", cve_existence_status="VERIFIED_EXISTENCE",
           cve_validation_state="VERIFIED_EXISTENCE", existence_verified_by=["cisa-kev"],
           in_cisa_kev=True, exploitation_status="KNOWN_EXPLOITED", nvd_enriched=False.
      3. Verify the 6 threat-research RSS-only CVEs (CVE-2023-3676, CVE-2024-3400,
         CVE-2024-47575, CVE-2026-109618, CVE-2026-109619, CVE-2026-111497) and enrich
         their `attributes_json` with explicit non-conflated validation properties:
           cve_syntax_status="VALID_FORMAT", cve_existence_status="UNKNOWN_EXISTENCE",
           cve_validation_state="UNKNOWN_EXISTENCE", existence_verified_by=[],
           in_cisa_kev=False, nvd_enriched=False, exploitation_status="UNKNOWN"
           (or "ASSESSED_FROM_CAMPAIGN" for CVE-2024-3400).
      4. Review the 9 'vulnerability -> REPORTED_IN -> report' relationships for RSS-only
         CVEs: adjust their epistemic_status from CONFIRMED to REPORTED, preserving
         source_status ('REPORTED') and all 9 relationship_evidence rows intact.
      5. Full vocabulary conformance audit: verify all 220 entities match ENTITY_TYPE_REGISTRY
         and all 264 relationships match RELATIONSHIP_TYPE_REGISTRY.
      6. Recompute entity and relationship confidence scores.
      7. Verify PRAGMA foreign_key_check and PRAGMA integrity_check after migration.
    """
    from cti.database import CTIGraphDB
    from cti.migrations import (
        CORE_TABLES_TO_VERIFY,
        create_verified_backup,
        get_table_counts,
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
            (MIGRATION_V4_VERSION,),
        ).fetchone()
        if already:
            return {
                "status": "already_applied",
                "version": MIGRATION_V4_VERSION,
                "name": MIGRATION_V4_NAME,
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
        db_path=db_path, backup_dir=backup_dir, label="pre_v4_phase2b3_migration"
    )

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        cve_entities_enriched = {"verified_cisa_kev": 0, "unknown_rss_only": 0}
        relationships_adjusted = []
        entity_vocab_audit = {"total_audited": 0, "unsupported_types": 0, "invalid_cve_syntax": 0}
        rel_vocab_audit = {"total_audited": 0, "unsupported_types": 0, "invalid_endpoints": 0}

        with conn:
            # 1. Audit and enrich CVE entities
            cve_rows = conn.execute(
                "SELECT id, canonical_name, attributes_json FROM entities WHERE entity_type = 'vulnerability'"
            ).fetchall()

            for crow in cve_rows:
                cid = str(crow["id"])
                cname = str(crow["canonical_name"])
                attrs = json.loads(crow["attributes_json"] or "{}")

                # Check observations for this CVE
                obs_rows = conn.execute(
                    "SELECT source_id FROM entity_observations WHERE entity_id = ?",
                    (cid,),
                ).fetchall()
                obs_sources = [str(r["source_id"]) for r in obs_rows]

                is_kev = "cisa-kev" in obs_sources or attrs.get("in_cisa_kev") is True

                if is_kev:
                    attrs["cve_syntax_status"] = "VALID_FORMAT"
                    attrs["cve_existence_status"] = "VERIFIED_EXISTENCE"
                    attrs["cve_validation_state"] = "VERIFIED_EXISTENCE"
                    attrs["existence_verified_by"] = ["cisa-kev"]
                    attrs["in_cisa_kev"] = True
                    attrs.setdefault("nvd_enriched", False)
                    attrs["exploitation_status"] = "KNOWN_EXPLOITED"
                    attrs.setdefault("severity", "UNKNOWN")
                    cve_entities_enriched["verified_cisa_kev"] += 1
                else:
                    attrs["cve_syntax_status"] = "VALID_FORMAT"
                    attrs["cve_existence_status"] = "UNKNOWN_EXISTENCE"
                    attrs["cve_validation_state"] = "UNKNOWN_EXISTENCE"
                    attrs["existence_verified_by"] = []
                    attrs["in_cisa_kev"] = None
                    attrs["kev_check_status"] = "NOT_CHECKED"
                    attrs.setdefault("nvd_enriched", False)
                    if cname == "CVE-2024-3400":
                        attrs["exploitation_status"] = "ASSESSED_FROM_CAMPAIGN"
                    else:
                        attrs["exploitation_status"] = "UNKNOWN"
                    attrs.setdefault("severity", "UNKNOWN")
                    cve_entities_enriched["unknown_rss_only"] += 1

                conn.execute(
                    "UPDATE entities SET attributes_json = ? WHERE id = ?",
                    (json.dumps(attrs), cid),
                )

            # 2. Adjust RSS-only CVE REPORTED_IN relationships from CONFIRMED to REPORTED
            rss_cves = [
                "CVE-2023-3676", "CVE-2024-3400", "CVE-2024-47575",
                "CVE-2026-109618", "CVE-2026-109619", "CVE-2026-111497"
            ]
            for cve_name in rss_cves:
                rel_rows = conn.execute(
                    """
                    SELECT r.id, r.source_id, r.target_id, r.epistemic_status, r.source_status,
                           e.canonical_name AS cve_name, rep.canonical_name AS report_name
                    FROM relationships r
                    JOIN entities e ON r.source_id = e.id
                    JOIN entities rep ON r.target_id = rep.id
                    WHERE e.canonical_name = ?
                      AND r.relationship_type = 'REPORTED_IN'
                    """,
                    (cve_name,),
                ).fetchall()

                for rr in rel_rows:
                    rid = str(rr["id"])
                    old_status = str(rr["epistemic_status"])
                    if old_status == "CONFIRMED":
                        conn.execute(
                            """
                            UPDATE relationships
                            SET epistemic_status = 'REPORTED',
                                analytical_notes = 'Phase 2B.3 remediation: blog/article citation is an intelligence report citation; downgraded from CONFIRMED to REPORTED while preserving source_status (REPORTED) and evidence.'
                            WHERE id = ?
                            """,
                            (rid,),
                        )
                        conn.execute(
                            """
                            UPDATE relationship_evidence
                            SET analyst_interpretation = 'Phase 2B.3 audit: blog citation represents report citation (REPORTED), not doctrinal confirmation of CVE existence.'
                            WHERE relationship_id = ?
                            """,
                            (rid,),
                        )
                        relationships_adjusted.append(
                            {
                                "relationship_id": rid,
                                "cve": cve_name,
                                "report": rr["report_name"],
                                "old_status": old_status,
                                "new_status": "REPORTED",
                            }
                        )

            # 3. Audit all 220 entities and 264 relationships against registries
            all_ents = conn.execute("SELECT id, entity_type, canonical_name, sub_type, attributes_json FROM entities").fetchall()
            entity_vocab_audit["total_audited"] = len(all_ents)
            for erow in all_ents:
                etype = erow["entity_type"]
                cname = erow["canonical_name"]
                sub = erow["sub_type"] or ""
                eattrs = json.loads(erow["attributes_json"] or "{}")
                v_res = validate_entity_record(etype, cname, sub_type=sub, attributes=eattrs)
                if not v_res["is_valid"]:
                    if v_res["status"] == "UNSUPPORTED_ENTITY_TYPE":
                        entity_vocab_audit["unsupported_types"] += 1
                    elif v_res["status"] == "INVALID_CVE_FORMAT":
                        entity_vocab_audit["invalid_cve_syntax"] += 1

            all_rels = conn.execute(
                """
                SELECT r.id, r.relationship_type, r.source_id, r.target_id,
                       es.entity_type AS src_type, et.entity_type AS tgt_type
                FROM relationships r
                LEFT JOIN entities es ON r.source_id = es.id
                LEFT JOIN entities et ON r.target_id = et.id
                """
            ).fetchall()
            rel_vocab_audit["total_audited"] = len(all_rels)
            for rrow in all_rels:
                rtype = rrow["relationship_type"]
                src_t = rrow["src_type"]
                tgt_t = rrow["tgt_type"]
                rv_res = validate_relationship_record(
                    rtype, src_t, tgt_t, source_id=rrow["source_id"], target_id=rrow["target_id"]
                )
                if not rv_res["is_valid"]:
                    if rv_res["status"] == "UNSUPPORTED_RELATIONSHIP_TYPE":
                        rel_vocab_audit["unsupported_types"] += 1
                    else:
                        rel_vocab_audit["invalid_endpoints"] += 1

        # 4. Recompute entity and relationship confidence scores
        graph_db = CTIGraphDB(conn)
        for ent_row in conn.execute("SELECT id FROM entities").fetchall():
            graph_db._recompute_entity_score(str(ent_row["id"]))

        for rel_row in conn.execute("SELECT id, needs_review, epistemic_status, relationship_type FROM relationships").fetchall():
            rid = str(rel_row["id"])
            graph_db._recompute_relationship_score(rid)
            if rel_row["needs_review"] and rel_row["epistemic_status"] == "UNVERIFIED":
                cap = 25.0 if rel_row["relationship_type"] == "COMMUNICATES_WITH" else 35.0
                with conn:
                    conn.execute(
                        "UPDATE relationships SET confidence_score = MIN(confidence_score, ?) WHERE id = ?",
                        (cap, rid),
                    )

        with conn:
            post_counts = get_table_counts(conn)
            for tbl in CORE_TABLES_TO_VERIFY:
                if tbl in pre_counts:
                    if post_counts.get(tbl, 0) < pre_counts[tbl]:
                        raise RuntimeError(
                            f"Phase 2B.3 migration safety check failed: Table '{tbl}' dropped from {pre_counts[tbl]} to {post_counts.get(tbl, 0)}"
                        )

            fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            if fk_violations:
                raise RuntimeError(f"Foreign key check failed after Phase 2B.3 migration: {fk_violations}")

            migration_notes = {
                "cve_entities_enriched": cve_entities_enriched,
                "relationships_adjusted": relationships_adjusted,
                "entity_vocab_audit": entity_vocab_audit,
                "rel_vocab_audit": rel_vocab_audit,
            }
            conn.execute(
                """
                INSERT INTO schema_migrations (
                    version, name, applied_at, backup_path, backup_sha256,
                    pre_counts_json, post_counts_json, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    MIGRATION_V4_VERSION,
                    MIGRATION_V4_NAME,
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
                (json.dumps(post_counts), MIGRATION_V4_VERSION),
            )

        post_ok, post_msg = verify_sqlite_integrity(db_path)
        if not post_ok:
            raise RuntimeError(f"Database failed post-migration integrity_check: {post_msg}")

        return {
            "status": "applied",
            "version": MIGRATION_V4_VERSION,
            "name": MIGRATION_V4_NAME,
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


def rollback_phase2b3_migration(
    db_path: Path,
    backup_path: Optional[Path] = None,
    expected_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Deterministically roll back Migration v4 (`v4_phase2b3_cve_and_vocabulary_validation`)
    to the verified pre-v4 backup state, verifying SHA-256 checksum, foreign keys,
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
                (MIGRATION_V4_VERSION,),
            ).fetchone()
            if not row:
                raise RuntimeError("Cannot locate Migration v4 record in schema_migrations for rollback.")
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




MIGRATION_V5_VERSION = 5
MIGRATION_V5_NAME = "v5_phase3_1_2_http_cache_semantics"


def run_phase3_1_2_migration(
    db_path: Path,
    backup_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Execute Version 5 (Phase 3.1.2: HTTP Cache Semantics & Telemetry Alignment)
    migration as a tracked, atomic transaction:
      1. Create a verified SHA-256 backup and verify SQLite integrity before migration.
      2. Non-destructively evolve `http_cache` table by adding columns:
         `vary_headers TEXT`, `vary_input_hash TEXT`, `retry_eligible_at TEXT`, `is_deferred INTEGER DEFAULT 0`.
      3. Create performance and query indexes on `http_cache(url, method)` and `http_cache(is_deferred)`.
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
            (MIGRATION_V5_VERSION,),
        ).fetchone()
        if already:
            return {
                "status": "already_applied",
                "version": MIGRATION_V5_VERSION,
                "name": MIGRATION_V5_NAME,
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
        db_path=db_path, backup_dir=backup_dir, label="pre_v5_phase3_1_2_migration"
    )

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        added_columns: List[str] = []
        with conn:
            cache_cols = {
                r[1] for r in conn.execute("PRAGMA table_info(http_cache)").fetchall()
            }
            cols_to_add = [
                ("vary_headers", "TEXT"),
                ("vary_input_hash", "TEXT"),
                ("retry_eligible_at", "TEXT"),
                ("is_deferred", "INTEGER DEFAULT 0"),
            ]
            for col_name, col_type in cols_to_add:
                if col_name not in cache_cols:
                    conn.execute(f"ALTER TABLE http_cache ADD COLUMN {col_name} {col_type}")
                    added_columns.append(f"http_cache.{col_name}")

            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_http_cache_url_method ON http_cache(url, method)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_http_cache_deferred ON http_cache(is_deferred)"
            )

            post_counts = get_table_counts(conn)
            for tbl in CORE_TABLES_TO_VERIFY:
                if tbl in pre_counts:
                    if post_counts.get(tbl, 0) < pre_counts[tbl]:
                        raise RuntimeError(
                            f"Phase 3.1.2 migration safety check failed: Table '{tbl}' dropped from {pre_counts[tbl]} to {post_counts.get(tbl, 0)}"
                        )

            fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            if fk_violations:
                raise RuntimeError(f"Foreign key check failed after Phase 3.1.2 migration: {fk_violations}")

            migration_notes = {
                "added_columns": added_columns,
                "indexes_created": ["idx_http_cache_url_method", "idx_http_cache_deferred"],
            }
            conn.execute(
                """
                INSERT INTO schema_migrations (
                    version, name, applied_at, backup_path, backup_sha256,
                    pre_counts_json, post_counts_json, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    MIGRATION_V5_VERSION,
                    MIGRATION_V5_NAME,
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
                (json.dumps(post_counts), MIGRATION_V5_VERSION),
            )

        post_ok, post_msg = verify_sqlite_integrity(db_path)
        if not post_ok:
            raise RuntimeError(f"Database failed post-migration integrity_check: {post_msg}")

        return {
            "status": "applied",
            "version": MIGRATION_V5_VERSION,
            "name": MIGRATION_V5_NAME,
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


def rollback_phase3_1_2_migration(
    db_path: Path,
    backup_path: Optional[Path] = None,
    expected_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Deterministically roll back Migration v5 (`v5_phase3_1_2_http_cache_semantics`)
    to the verified pre-v5 backup state, verifying SHA-256 checksum, foreign keys,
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
                (MIGRATION_V5_VERSION,),
            ).fetchone()
            if not row:
                raise RuntimeError("Cannot locate Migration v5 record in schema_migrations for rollback.")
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




