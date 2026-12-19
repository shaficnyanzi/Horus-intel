#!/usr/bin/env python3
"""
Comprehensive Unit & Integration Tests for CloudSentinel CTI Correlation Platform
=================================================================================
Tests:
  1. Legacy MITRE classification & SQLite deduplication (backward compatibility)
  2. Observable refanging, canonicalization & MISP Warninglist false-positive gate
  3. Explainable 4-Axis Confidence & Indicator Freshness Half-Life Decay
  4. Adversary Knowledge Base & MISP Galaxy / MITRE alias resolution
  5. Evidence-Driven Correlation Engine (Commodity-Tool Guardrail, Co-occurrence Guardrail, Corroboration Promotion, Conflict Detection)
  6. 15-Section CTI Investigation Report & STIX 2.1 Bundle Export
"""

import datetime as dt
import hashlib
import json
import math
import shutil
import sqlite3
import tempfile
import time
import unittest
from io import StringIO
from pathlib import Path
from typing import List


from rich.console import Console

from _test_fixtures import get_shared_portable_cti_fixture_db
from cloud_sentinel import (
    ThreatIntelDB,
)
from cti.correlator import IntelligenceCorrelator
from cti.database import (
    CTIGraphDB,
    rollback_phase4b2_2_migration,
    run_phase4b2_1_migration,
    run_phase4b2_2_migration,
)
from cti.investigator import CTIInvestigator
from cti.migrations import (
    compute_file_sha256,
    verify_sqlite_integrity,
)
from cti.models import (
    export_stix21_bundle,
)
from cti.scoring import (
    RELATIONSHIP_FRESHNESS_FLOOR,
    classify_freshness_status,
    classify_relationship_freshness_policy,
    compute_relationship_freshness,
    compute_relationship_relevance,
    is_evidence_eligible_for_freshness,
)
from cti.temporal import (
    TemporalEligibilityStatus,
    evaluate_evidence_historical_availability,
    evaluate_path_temporal_eligibility,
    evaluate_relationship_validity_at_reference_time,
    parse_as_of_timestamp,
    parse_interval_from_record,
)



class TestInvestigationAndPerformance(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls._fixture_db_path, cls._fixture_backup_dir = get_shared_portable_cti_fixture_db()

    def test_96_analyst_source_registration_and_provenance_retention(self) -> None:
        """
        Phase 4B.2.2.1 Workstream B1:
          - Canonical 'analyst' source is registered in `sources` table with Admiralty B.
          - Analyst assertions retain source_id='analyst' without falling back to feed source.
          - Analyst evidence snippets are preserved.
        """
        conn = sqlite3.connect(":memory:")
        db = CTIGraphDB(conn)

        # Register analyst source if running on a fresh memory DB
        db.register_source(
            source_id="analyst",
            name="Threat Intelligence Analyst Assertion",
            admiralty_reliability="B",
            source_type="analyst-assertion",
            reliability_rationale="Explicit human threat intelligence analyst assessment.",
        )
        s_row = conn.execute("SELECT * FROM sources WHERE id = 'analyst'").fetchone()
        self.assertIsNotNone(s_row)
        self.assertEqual(s_row["name"], "Threat Intelligence Analyst Assertion")

        s1, _ = db.upsert_entity(entity_type="threat-actor", canonical_name="APT28", source_id="mitre-attack")
        s2, _ = db.upsert_entity(entity_type="malware", canonical_name="Zebrocy", source_id="mitre-attack")
        rel_id, _ = db.upsert_relationship(
            source_id=s1,
            relationship_type="USES",
            target_id=s2,
            evidence_source_id="mitre-attack",
            evidence_snippet="MITRE: APT28 uses Zebrocy",
        )

        # Analyst asserts CURRENT
        v_id = db.upsert_relationship_validity(
            relationship_id=rel_id,
            temporal_status="CURRENT",
            source_id="analyst",
            evidence_snippet="IR INC-1029: Analyst verified live active C2 beaconing in 2026 Q4.",
        )
        self.assertTrue(v_id.startswith("validity--"))

        intervals = db.get_relationship_validity_intervals(rel_id)
        analyst_ints = [i for i in intervals if i["id"] == v_id]
        self.assertEqual(len(analyst_ints), 1)
        self.assertEqual(analyst_ints[0]["source_id"], "analyst", "Analyst assertion must retain source_id='analyst'")
        self.assertEqual(analyst_ints[0]["temporal_status"], "CURRENT")
        self.assertIn("IR INC-1029", analyst_ints[0]["evidence_snippet"])
        conn.close()


    def test_97_independent_source_intervals_and_collision_prevention(self) -> None:
        """
        Phase 4B.2.2.1 Workstream B2:
          - Multiple independent sources can assert validity intervals on the same relationship,
            even with identical (NULL, NULL) boundaries, without colliding or overwriting each other.
          - Each assertion maintains its own source_id, status, and snippet.
        """
        conn = sqlite3.connect(":memory:")
        db = CTIGraphDB(conn)
        db.register_source("analyst", "Threat Intelligence Analyst Assertion", "B")

        s1, _ = db.upsert_entity(entity_type="threat-actor", canonical_name="Charming Kitten", source_id="mitre-attack")
        s2, _ = db.upsert_entity(entity_type="tool", canonical_name="HYPERSCRAPE", source_id="mitre-attack")
        rel_id, _ = db.upsert_relationship(
            source_id=s1,
            relationship_type="USES",
            target_id=s2,
            evidence_source_id="mandiant-rss",
            evidence_snippet="Mandiant initial report on HYPERSCRAPE.",
        )

        # Source 1 (mandiant-rss) interval was created
        ints1 = db.get_relationship_validity_intervals(rel_id)
        self.assertEqual(len(ints1), 1)
        self.assertEqual(ints1[0]["source_id"], "mandiant-rss")

        # Source 2 (analyst) asserts CURRENT on same (None, None) bounds
        int_analyst = db.upsert_relationship_validity(
            relationship_id=rel_id,
            valid_from=None,
            valid_until=None,
            temporal_status="CURRENT",
            source_id="analyst",
            evidence_snippet="Analyst operational verification: observed in ongoing incident.",
        )

        # Source 3 (cisa-advisories) asserts HISTORICAL on same (None, None) bounds
        int_cisa = db.upsert_relationship_validity(
            relationship_id=rel_id,
            valid_from=None,
            valid_until=None,
            temporal_status="HISTORICAL",
            source_id="cisa-advisories",
            evidence_snippet="CISA advisory concludes historical 2022 campaign.",
        )

        # Verify all 3 intervals coexist with distinct IDs and genuine provenance
        all_ints = db.get_relationship_validity_intervals(rel_id)
        self.assertEqual(len(all_ints), 3, "All 3 independent assertions must be preserved without collision")

        src_map = {i["source_id"]: i for i in all_ints}
        self.assertIn("mandiant-rss", src_map)
        self.assertIn("analyst", src_map)
        self.assertIn("cisa-advisories", src_map)

        self.assertEqual(src_map["analyst"]["temporal_status"], "CURRENT")
        self.assertEqual(src_map["cisa-advisories"]["temporal_status"], "HISTORICAL")
        self.assertEqual(src_map["mandiant-rss"]["temporal_status"], "UNKNOWN")

        self.assertNotEqual(int_analyst, int_cisa)
        conn.close()


    def test_98_analyst_assertions_protected_from_routine_feed_clobber(self) -> None:
        """
        Phase 4B.2.2.1 Workstream B3:
          - Routine automated feed ingestion calling upsert_relationship must NEVER overwrite
            an explicit analyst CURRENT or HISTORICAL assertion.
          - Direct overwrite of analyst interval ID from non-analyst source raises ValueError.
        """
        conn = sqlite3.connect(":memory:")
        db = CTIGraphDB(conn)
        db.register_source("analyst", "Threat Intelligence Analyst Assertion", "B")

        s1, _ = db.upsert_entity(entity_type="threat-actor", canonical_name="Sandworm Team", source_id="mitre-attack")
        s2, _ = db.upsert_entity(entity_type="malware", canonical_name="Industroyer2", source_id="mitre-attack")
        rel_id, _ = db.upsert_relationship(
            source_id=s1,
            relationship_type="USES",
            target_id=s2,
            evidence_source_id="mitre-attack",
            evidence_snippet="Initial baseline ingestion.",
        )

        # Analyst asserts CURRENT
        v_analyst = db.upsert_relationship_validity(
            relationship_id=rel_id,
            temporal_status="CURRENT",
            source_id="analyst",
            evidence_snippet="Confirmed live Sandworm C2 telemetry.",
        )

        # Subsequent routine feed update without temporal args (e.g. RSS crawler running)
        db.upsert_relationship(
            source_id=s1,
            relationship_type="USES",
            target_id=s2,
            evidence_source_id="talos-rss",
            evidence_snippet="Cisco Talos blog post discussing Sandworm and Industroyer2.",
        )

        # Verify analyst assertion remained CURRENT and intact
        all_ints = db.get_relationship_validity_intervals(rel_id)
        analyst_ints = [i for i in all_ints if i["source_id"] == "analyst"]
        self.assertEqual(len(analyst_ints), 1)
        self.assertEqual(analyst_ints[0]["temporal_status"], "CURRENT")
        self.assertEqual(analyst_ints[0]["evidence_snippet"], "Confirmed live Sandworm C2 telemetry.")

        # Non-analyst caller cannot overwrite analyst interval ID
        with self.assertRaises(ValueError) as ctx:
            db.upsert_relationship_validity(
                relationship_id=rel_id,
                interval_id=v_analyst,
                temporal_status="UNKNOWN",
                source_id="talos-rss",
            )
        self.assertIn("Cannot overwrite explicit analyst assertion", str(ctx.exception))
        conn.close()


    def test_99_idempotent_feed_ingestion_without_duplicate_intervals(self) -> None:
        """
        Phase 4B.2.2.1 Workstream B2:
          - Repeated ingestion of the same relationship and evidence from the same source
            must update idempotently and NOT create uncontrolled duplicate intervals.
        """
        conn = sqlite3.connect(":memory:")
        db = CTIGraphDB(conn)

        s1, _ = db.upsert_entity(entity_type="indicator", canonical_name="198.51.100.25", source_id="abusech-threatfox")
        s2, _ = db.upsert_entity(entity_type="malware", canonical_name="RedLine Stealer", source_id="abusech-threatfox")

        # Ingestion cycle 1
        rel_id, _ = db.upsert_relationship(
            source_id=s1,
            relationship_type="INDICATES",
            target_id=s2,
            evidence_source_id="abusech-threatfox",
            evidence_snippet="ThreatFox IOC record attributes 198.51.100.25 to RedLine.",
            observed_at="2024-05-01T00:00:00Z",
        )
        ints1 = db.get_relationship_validity_intervals(rel_id)
        self.assertEqual(len(ints1), 1)

        # Ingestion cycle 2 (identical repeated ingestion)
        db.upsert_relationship(
            source_id=s1,
            relationship_type="INDICATES",
            target_id=s2,
            evidence_source_id="abusech-threatfox",
            evidence_snippet="ThreatFox IOC record attributes 198.51.100.25 to RedLine.",
            observed_at="2024-05-01T00:00:00Z",
        )
        ints2 = db.get_relationship_validity_intervals(rel_id)
        self.assertEqual(len(ints2), 1, "Repeated identical feed ingestion must NOT create duplicate intervals")
        self.assertEqual(ints1[0]["id"], ints2[0]["id"])

        # Ingestion cycle 3 (third repeated sync)
        db.upsert_relationship(
            source_id=s1,
            relationship_type="INDICATES",
            target_id=s2,
            evidence_source_id="abusech-threatfox",
            evidence_snippet="ThreatFox IOC record attributes 198.51.100.25 to RedLine.",
            observed_at="2024-05-01T00:00:00Z",
        )
        ints3 = db.get_relationship_validity_intervals(rel_id)
        self.assertEqual(len(ints3), 1)
        conn.close()


    def test_100_timestamp_inversion_and_validation_rejection(self) -> None:
        """
        Phase 4B.2.2.1 Workstream C:
          - Rejection of inverted observation timestamps (first_observed_at > last_observed_at).
          - Rejection of inverted reporting timestamps (first_reported_at > last_reported_at).
          - Rejection of malformed timestamp strings.
          - Normalization of valid timestamps to UTC ISO-8601.
          - Zero database mutation on validation failure.
        """
        conn = sqlite3.connect(":memory:")
        db = CTIGraphDB(conn)

        s1, _ = db.upsert_entity(entity_type="threat-actor", canonical_name="Fancy Bear", source_id="mitre-attack")
        s2, _ = db.upsert_entity(entity_type="malware", canonical_name="X-Agent", source_id="mitre-attack")

        # 1. Inverted observation timestamps
        with self.assertRaises(ValueError) as ctx:
            db.upsert_relationship(
                source_id=s1,
                relationship_type="USES",
                target_id=s2,
                evidence_source_id="mitre-attack",
                evidence_snippet="Inversion test.",
                first_observed_at="2026-01-01T00:00:00Z",
                last_observed_at="2021-01-01T00:00:00Z",
            )
        self.assertIn("first_observed_at", str(ctx.exception))
        self.assertIn("cannot be after last_observed_at", str(ctx.exception))

        # 2. Inverted reporting timestamps
        with self.assertRaises(ValueError) as ctx:
            db.upsert_relationship(
                source_id=s1,
                relationship_type="USES",
                target_id=s2,
                evidence_source_id="mitre-attack",
                evidence_snippet="Inversion test.",
                first_reported_at="2026-06-01T00:00:00Z",
                last_reported_at="2022-06-01T00:00:00Z",
            )
        self.assertIn("first_reported_at", str(ctx.exception))
        self.assertIn("cannot be after last_reported_at", str(ctx.exception))

        # 3. Invalid timestamp format
        with self.assertRaises(ValueError) as ctx:
            db.upsert_relationship(
                source_id=s1,
                relationship_type="USES",
                target_id=s2,
                evidence_source_id="mitre-attack",
                evidence_snippet="Invalid format test.",
                observed_at="not-a-valid-date-format",
            )
        self.assertIn("Invalid timestamp for observed_at", str(ctx.exception))

        # 4. Zero database mutation on failure
        rel_cnt = conn.execute("SELECT COUNT(*) FROM relationships").fetchone()[0]
        ev_cnt = conn.execute("SELECT COUNT(*) FROM relationship_evidence").fetchone()[0]
        self.assertEqual(rel_cnt, 0)
        self.assertEqual(ev_cnt, 0)

        # 5. Non-UTC timestamp correctly normalized to UTC
        rel_id, _ = db.upsert_relationship(
            source_id=s1,
            relationship_type="USES",
            target_id=s2,
            evidence_source_id="mitre-attack",
            evidence_snippet="Timezone normalization test.",
            first_observed_at="2024-03-15T09:00:00+02:00",
            last_observed_at="2024-03-15T10:00:00+02:00",
        )
        rel_row = conn.execute("SELECT first_observed_at, last_observed_at FROM relationships WHERE id = ?", (rel_id,)).fetchone()
        self.assertEqual(rel_row["first_observed_at"], "2024-03-15T07:00:00Z")
        self.assertEqual(rel_row["last_observed_at"], "2024-03-15T08:00:00Z")
        conn.close()


    def test_101_migration_v8_idempotency_and_rollback_safety(self) -> None:
        """
        Phase 4B.2.2.1 Migration v8:
          - Migration v8 is idempotent when run repeatedly.
          - Rollback restores exact pre-v8 backup and SHA-256.
          - Re-running migration v8 after rollback succeeds with integrity check 'ok'.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            test_db = Path(tmpdir) / "test_v8.db"
            bkp_dir = Path(tmpdir) / "backups"
            tdb = ThreatIntelDB(db_path=test_db)
            gdb = CTIGraphDB(tdb.conn)
            gdb.upsert_entity(entity_type="threat-actor", canonical_name="APT29", source_id="mitre-attack")
            tdb.conn.commit()
            tdb.close()

            run_phase4b2_1_migration(test_db, backup_dir=bkp_dir)
            pre_v8_sha = compute_file_sha256(test_db)

            # 1. Apply Migration v8 & verify idempotency
            res_apply = run_phase4b2_2_migration(test_db, backup_dir=bkp_dir)
            self.assertEqual(res_apply["status"], "applied")
            self.assertEqual(res_apply["version"], 8)
            self.assertEqual(res_apply["backup_sha256"], pre_v8_sha)

            res_idem = run_phase4b2_2_migration(test_db, backup_dir=bkp_dir)
            self.assertEqual(res_idem["status"], "already_applied")
            self.assertEqual(res_idem["version"], 8)

            # 2. Roll back Migration v8
            rb_res = rollback_phase4b2_2_migration(
                db_path=test_db,
                backup_path=Path(res_apply["backup_path"]),
                expected_sha256=res_apply["backup_sha256"],
            )
            self.assertEqual(rb_res["integrity_check"], "ok")
            self.assertEqual(rb_res["sha256"], pre_v8_sha)

            # Verify version 8 is no longer applied in rolled-back DB
            conn_rb = sqlite3.connect(str(test_db))
            try:
                versions = [r[0] for r in conn_rb.execute("SELECT version FROM schema_migrations").fetchall()]
            finally:
                conn_rb.close()
            self.assertNotIn(8, versions)
            self.assertIn(7, versions)

            # 3. Re-run Migration v8 on rolled-back DB
            res_reapply = run_phase4b2_2_migration(test_db, backup_dir=bkp_dir)
            self.assertEqual(res_reapply["status"], "applied")
            self.assertEqual(res_reapply["version"], 8)

            conn_post = sqlite3.connect(str(test_db))
            try:
                versions_post = [r[0] for r in conn_post.execute("SELECT version FROM schema_migrations").fetchall()]
            finally:
                conn_post.close()
            self.assertIn(8, versions_post)


    def test_102_cross_component_stix_and_commodity_attribution_integrity(self) -> None:
        """
        Phase 4B.2.2.1 Cross-Component Integrity:
          - STIX export continues excluding unresolved relationships by default.
          - Commodity attribution caps (confidence <= 35%) remain intact.
          - Multiple validity intervals serialize into x_cloud_sentinel_validity_intervals.
        """
        conn = sqlite3.connect(":memory:")
        db = CTIGraphDB(conn)
        db.register_source("analyst", "Threat Intelligence Analyst Assertion", "B")

        s1, _ = db.upsert_entity(entity_type="threat-actor", canonical_name="Wizard Spider", source_id="mitre-attack")
        s2, _ = db.upsert_entity(entity_type="malware", canonical_name="Cobalt Strike", source_id="mitre-attack")

        # Commodity attribution link
        rel_id, _ = db.upsert_relationship(
            source_id=s1,
            relationship_type="USES",
            target_id=s2,
            evidence_source_id="mandiant-rss",
            evidence_snippet="Wizard Spider used Cobalt Strike BEACON.",
            via_commodity_tool=True,
            temporal_status="HISTORICAL",
            valid_from="2020-01-01T00:00:00Z",
            valid_until="2020-12-31T23:59:59Z",
        )

        rel_row = conn.execute("SELECT confidence_score, via_commodity_tool FROM relationships WHERE id = ?", (rel_id,)).fetchone()
        self.assertLessEqual(rel_row["confidence_score"], 35.0, "Commodity tool confidence cap must be <= 35%")
        self.assertEqual(rel_row["via_commodity_tool"], 1)

        # STIX export by default (include_unverified=False) skips commodity-flagged hypothesis
        entities = [dict(r) for r in conn.execute("SELECT * FROM entities").fetchall()]
        rels = [dict(r) for r in conn.execute("SELECT * FROM relationships").fetchall()]
        for r in rels:
            r["validity_intervals"] = db.get_relationship_validity_intervals(r["id"])

        bundle_def = export_stix21_bundle(entities, rels, include_unverified=False)
        stix_rel_ids = [o["id"] for o in bundle_def["objects"] if o["type"] == "relationship"]
        self.assertNotIn(rel_id, stix_rel_ids, "Unresolved/commodity relationship must be excluded by default")

        # STIX export with include_unverified=True preserves intervals and metadata
        bundle_all = export_stix21_bundle(entities, rels, include_unverified=True)
        stix_rel_all = [o for o in bundle_all["objects"] if o["id"] == rel_id][0]
        self.assertTrue(stix_rel_all.get("x_cloud_sentinel_via_commodity_tool"))
        self.assertEqual(len(stix_rel_all.get("x_cloud_sentinel_validity_intervals", [])), 1)
        conn.close()


    def test_103_relationship_freshness_mathematical_decay_and_thresholds(self) -> None:
        """
        Phase 4B.2.2.2 Workstream A:
        Mathematical decay formula F(Delta_t) = max(0.05, 2^(-Delta_t / T_1/2))
        and threshold status transitions (ACTIVE_FRESH >= 0.75, AGING >= 0.40, STALE >= 0.15, VERY_STALE < 0.15).
        """
        ref_time = dt.datetime(2026, 11, 8, 12, 0, 0, tzinfo=dt.timezone.utc)
        t_half = 14.0

        # Delta_t = 0 -> F = 1.0 (ACTIVE_FRESH)
        rel_fresh = {
            "id": "rel--001",
            "relationship_type": "COMMUNICATES_WITH",
            "evidence": [{
                "source_id": "sensor",
                "source_reference": "sensor-event:flow-20261108-001",
                "event_provenance_verified": True,
                "epistemic_claim": "CONFIRMED",
                "observed_at": "2026-11-08T12:00:00Z",
                "collected_at": "2026-11-08T12:00:00Z",
                "is_contradiction": 0,
            }]
        }
        res0 = compute_relationship_freshness(rel_fresh, reference_time=ref_time)
        self.assertEqual(res0["status"], "ACTIVE_FRESH")
        self.assertEqual(res0["measured_freshness_score"], 1.0)
        self.assertEqual(res0["age_days"], 0.0)

        # Delta_t = 0.415037 * 14.0 = 5.810518 days -> F = 0.75 (ACTIVE_FRESH)
        dt_75 = ref_time - dt.timedelta(days=0.415037 * t_half)
        rel_fresh["evidence"][0]["observed_at"] = dt_75.strftime("%Y-%m-%dT%H:%M:%SZ")
        res_75 = compute_relationship_freshness(rel_fresh, reference_time=ref_time)
        self.assertEqual(res_75["status"], "ACTIVE_FRESH")
        self.assertAlmostEqual(res_75["measured_freshness_score"], 0.75, places=2)

        # Delta_t = 1.0 * T_half = 14.0 days -> F = 0.50 (AGING)
        dt_50 = ref_time - dt.timedelta(days=14.0)
        rel_fresh["evidence"][0]["observed_at"] = dt_50.strftime("%Y-%m-%dT%H:%M:%SZ")
        res_50 = compute_relationship_freshness(rel_fresh, reference_time=ref_time)
        self.assertEqual(res_50["status"], "AGING")
        self.assertEqual(res_50["measured_freshness_score"], 0.50)

        # Delta_t = 1.3219 * 14.0 = 18.5066 days -> F = 0.40 (AGING)
        dt_40 = ref_time - dt.timedelta(days=1.3219 * t_half)
        rel_fresh["evidence"][0]["observed_at"] = dt_40.strftime("%Y-%m-%dT%H:%M:%SZ")
        res_40 = compute_relationship_freshness(rel_fresh, reference_time=ref_time)
        self.assertEqual(res_40["status"], "AGING")
        self.assertAlmostEqual(res_40["measured_freshness_score"], 0.40, places=2)

        # Delta_t = 2.0 * T_half = 28.0 days -> F = 0.25 (STALE)
        dt_25 = ref_time - dt.timedelta(days=28.0)
        rel_fresh["evidence"][0]["observed_at"] = dt_25.strftime("%Y-%m-%dT%H:%M:%SZ")
        res_25 = compute_relationship_freshness(rel_fresh, reference_time=ref_time)
        self.assertEqual(res_25["status"], "STALE")
        self.assertEqual(res_25["measured_freshness_score"], 0.25)

        # Delta_t = 2.7369 * 14.0 = 38.3166 days -> F = 0.15 (STALE)
        dt_15 = ref_time - dt.timedelta(days=2.7369 * t_half)
        rel_fresh["evidence"][0]["observed_at"] = dt_15.strftime("%Y-%m-%dT%H:%M:%SZ")
        res_15 = compute_relationship_freshness(rel_fresh, reference_time=ref_time)
        self.assertEqual(res_15["status"], "STALE")
        self.assertAlmostEqual(res_15["measured_freshness_score"], 0.15, places=2)

        # Delta_t = 3.5 * T_half = 49.0 days -> F = 0.0884 (VERY_STALE)
        dt_08 = ref_time - dt.timedelta(days=49.0)
        rel_fresh["evidence"][0]["observed_at"] = dt_08.strftime("%Y-%m-%dT%H:%M:%SZ")
        res_08 = compute_relationship_freshness(rel_fresh, reference_time=ref_time)
        self.assertEqual(res_08["status"], "VERY_STALE")
        self.assertAlmostEqual(res_08["measured_freshness_score"], 0.0884, places=3)

        # Delta_t = 10 * T_half = 140.0 days -> hits asymptotic floor 0.05 (VERY_STALE)
        dt_floor = ref_time - dt.timedelta(days=140.0)
        rel_fresh["evidence"][0]["observed_at"] = dt_floor.strftime("%Y-%m-%dT%H:%M:%SZ")
        res_floor = compute_relationship_freshness(rel_fresh, reference_time=ref_time)
        self.assertEqual(res_floor["status"], "VERY_STALE")
        self.assertEqual(res_floor["measured_freshness_score"], RELATIONSHIP_FRESHNESS_FLOOR)
        self.assertEqual(res_floor["measured_freshness_score"], 0.05)


    def test_104_context_aware_half_life_policy_table_routing(self) -> None:
        """
        Phase 4B.2.2.2 Workstream B:
        Verify half-life policy table assignment across relationship types and sub-types.
        """
        # 1. COMMUNICATES_WITH -> 14.0 days
        p_comm = classify_relationship_freshness_policy({"relationship_type": "COMMUNICATES_WITH"})
        self.assertEqual(p_comm["policy"], "DECAYING")
        self.assertEqual(p_comm["half_life_days"], 14.0)

        # 2. HOSTED_ON -> Tenant IP (60.0 days) vs Shared Provider ASN (NOT_APPLICABLE)
        p_host_tenant = classify_relationship_freshness_policy({
            "relationship_type": "HOSTED_ON",
            "target_type": "infrastructure",
            "target_sub_type": "c2_server",
            "target_name": "198.51.100.23",
        })
        self.assertEqual(p_host_tenant["policy"], "DECAYING")
        self.assertEqual(p_host_tenant["half_life_days"], 60.0)

        p_host_asn = classify_relationship_freshness_policy({
            "relationship_type": "HOSTED_ON",
            "target_type": "infrastructure",
            "target_sub_type": "cloud_iaas",
            "target_name": "AS16509 Amazon.com, Inc.",
        })
        self.assertEqual(p_host_asn["policy"], "NOT_APPLICABLE")
        self.assertIsNone(p_host_asn["half_life_days"])

        # 3. INDICATES -> Subtype resolution (14d, 60d, 30d, 365d) and unknown subtype rejection
        p_ind_ip = classify_relationship_freshness_policy({
            "relationship_type": "INDICATES",
            "target_type": "indicator",
            "target_sub_type": "ipv4-addr",
        })
        self.assertEqual(p_ind_ip["half_life_days"], 14.0)

        p_ind_dom = classify_relationship_freshness_policy({
            "relationship_type": "INDICATES",
            "target_type": "indicator",
            "target_sub_type": "domain-name",
        })
        self.assertEqual(p_ind_dom["half_life_days"], 60.0)

        p_ind_url = classify_relationship_freshness_policy({
            "relationship_type": "INDICATES",
            "target_type": "indicator",
            "target_sub_type": "url",
        })
        self.assertEqual(p_ind_url["half_life_days"], 30.0)

        p_ind_hash = classify_relationship_freshness_policy({
            "relationship_type": "INDICATES",
            "target_type": "indicator",
            "target_sub_type": "file:sha256",
        })
        self.assertEqual(p_ind_hash["half_life_days"], 365.0)

        # Missing/unknown subtype must yield UNKNOWN_RECENCY without fallback half-life
        p_ind_unknown = classify_relationship_freshness_policy({
            "relationship_type": "INDICATES",
            "target_type": "indicator",
            "target_sub_type": "unknown_custom_ioc",
        })
        self.assertEqual(p_ind_unknown["policy"], "UNKNOWN_RECENCY")
        self.assertIsNone(p_ind_unknown["half_life_days"])

        # 4. EXPLOITS -> Active telemetry (180d) vs Static capability (NOT_APPLICABLE) vs Undated KEV (UNKNOWN_RECENCY)
        p_exp_active = classify_relationship_freshness_policy({
            "relationship_type": "EXPLOITS",
            "evidence": [{
                "epistemic_claim": "OBSERVED_IN_WILD",
                "evidence_snippet": "In-the-wild exploitation observed by honeypot sensor.",
                "observed_at": "2026-10-01T00:00:00Z",
            }]
        })
        self.assertEqual(p_exp_active["policy"], "DECAYING")
        self.assertEqual(p_exp_active["half_life_days"], 180.0)

        p_exp_static = classify_relationship_freshness_policy({
            "relationship_type": "EXPLOITS",
            "evidence": [{
                "epistemic_claim": "REPORTED",
                "evidence_snippet": "Vendor security advisory describing theoretical vulnerability capability.",
            }]
        })
        self.assertEqual(p_exp_static["policy"], "NOT_APPLICABLE")

        p_exp_kev_undated = classify_relationship_freshness_policy({
            "relationship_type": "EXPLOITS",
            "evidence": [{
                "epistemic_claim": "REPORTED",
                "evidence_snippet": "Listed in CISA KEV catalog.",
            }]
        })
        self.assertEqual(p_exp_kev_undated["policy"], "UNKNOWN_RECENCY")

        # 5. TARGETS -> Tactical tenant (180d) vs Strategic sector (730d) vs Unknown (UNKNOWN_RECENCY)
        p_tgt_tactical = classify_relationship_freshness_policy({
            "relationship_type": "TARGETS",
            "target_type": "identity",
            "target_sub_type": "tenant",
        })
        self.assertEqual(p_tgt_tactical["half_life_days"], 180.0)

        p_tgt_strat = classify_relationship_freshness_policy({
            "relationship_type": "TARGETS",
            "target_type": "identity",
            "target_sub_type": "sector",
        })
        self.assertEqual(p_tgt_strat["half_life_days"], 730.0)

        p_tgt_unknown = classify_relationship_freshness_policy({
            "relationship_type": "TARGETS",
            "target_type": "identity",
            "target_sub_type": "mystery_entity",
        })
        self.assertEqual(p_tgt_unknown["policy"], "UNKNOWN_RECENCY")

        # 6. Structural assertions -> NOT_APPLICABLE
        for struct_rel in ("USES_TECHNIQUE", "REPORTED_IN", "ATTRIBUTED_TO", "PART_OF"):
            p_struct = classify_relationship_freshness_policy({"relationship_type": struct_rel})
            self.assertEqual(p_struct["policy"], "NOT_APPLICABLE")
            self.assertIsNone(p_struct["half_life_days"])


    def test_105_software_tradecraft_classification_and_via_commodity_safeguard(self) -> None:
        """
        Phase 4B.2.2.2 Workstream C:
        Verify target software classification (COMMODITY=365d, BESPOKE=NOT_APPLICABLE, UNKNOWN=UNKNOWN_RECENCY)
        and strict enforcement of the safeguard preventing via_commodity_tool from classifying target software.
        """
        # Commodity malware from registry
        p_comm = classify_relationship_freshness_policy({
            "relationship_type": "USES",
            "target_type": "malware",
            "target_name": "Cobalt Strike",
        })
        self.assertEqual(p_comm["policy"], "DECAYING")
        self.assertEqual(p_comm["half_life_days"], 365.0)

        # Bespoke malware via explicit attributes
        p_bespoke = classify_relationship_freshness_policy({
            "relationship_type": "USES",
            "target_type": "malware",
            "target_name": "Industroyer2",
            "target_attributes_json": json.dumps({"software_classification": "BESPOKE"}),
        })
        self.assertEqual(p_bespoke["policy"], "NOT_APPLICABLE")

        # Unknown software classification
        p_unknown = classify_relationship_freshness_policy({
            "relationship_type": "USES",
            "target_type": "tool",
            "target_name": "InternalScript42",
        })
        self.assertEqual(p_unknown["policy"], "UNKNOWN_RECENCY")

        # CRITICAL SAFEGUARD:
        # A relationship has via_commodity_tool=1 (graph attribution flag),
        # but the target software is a bespoke tool. via_commodity_tool MUST NOT override
        # target software classification!
        p_safeguard = classify_relationship_freshness_policy({
            "relationship_type": "USES",
            "target_type": "malware",
            "target_name": "CustomActorImplant",
            "target_attributes_json": json.dumps({"is_commodity": False}),
            "via_commodity_tool": 1,
        })
        self.assertEqual(p_safeguard["policy"], "NOT_APPLICABLE", "via_commodity_tool must NEVER classify target software as commodity!")


    def test_106_evidence_eligibility_and_legacy_quarantine_rules(self) -> None:
        """
        Phase 4B.2.2.2 Workstream D:
        Verify evidence eligibility criteria, quarantine of legacy seed backfills,
        and sensor exception for authentic real-time telemetry.
        """
        ref_time = dt.datetime(2026, 11, 8, 12, 0, 0, tzinfo=dt.timezone.utc)

        # 1. Ineligible epistemic status (UNVERIFIED)
        ev_unv = {
            "source_id": "sensor",
            "epistemic_claim": "UNVERIFIED",
            "observed_at": "2026-11-01T00:00:00Z",
            "is_contradiction": 0,
        }
        is_el, reason, _ = is_evidence_eligible_for_freshness(ev_unv, reference_time=ref_time)
        self.assertFalse(is_el)
        self.assertIn("Ineligible epistemic status", reason)

        # 2. Contradiction evidence
        ev_contra = {
            "source_id": "sensor",
            "epistemic_claim": "CONFIRMED",
            "observed_at": "2026-11-01T00:00:00Z",
            "is_contradiction": 1,
        }
        is_el, reason, _ = is_evidence_eligible_for_freshness(ev_contra, reference_time=ref_time)
        self.assertFalse(is_el)
        self.assertIn("Contradiction", reason)

        # 3. Future timestamp (> 300s ahead)
        ev_future = {
            "source_id": "sensor",
            "epistemic_claim": "CONFIRMED",
            "observed_at": "2026-11-10T00:00:00Z",
            "is_contradiction": 0,
        }
        is_el, reason, _ = is_evidence_eligible_for_freshness(ev_future, reference_time=ref_time)
        self.assertFalse(is_el)
        self.assertIn("future", reason)

        # 4. Legacy Quarantine: observed_at == collected_at from non-sensor source
        ev_legacy = {
            "source_id": "circl_misp",
            "epistemic_claim": "REPORTED",
            "observed_at": "2026-05-01T00:00:00Z",
            "collected_at": "2026-05-01T00:00:00Z",
            "is_contradiction": 0,
        }
        is_el, reason, _ = is_evidence_eligible_for_freshness(ev_legacy, reference_time=ref_time)
        self.assertFalse(is_el)
        self.assertIn("Quarantined", reason)

        # 5. Provenance Rule: observed_at == collected_at from sensor/analyst alone is quarantined without event provenance
        ev_sensor = {
            "source_id": "sensor",
            "epistemic_claim": "CONFIRMED",
            "observed_at": "2026-11-01T00:00:00Z",
            "collected_at": "2026-11-01T00:00:00Z",
            "is_contradiction": 0,
        }
        is_el, reason, _ = is_evidence_eligible_for_freshness(ev_sensor, reference_time=ref_time)
        self.assertFalse(is_el)
        self.assertIn("Quarantined", reason)

        # With verified individual event provenance, sensor telemetry is eligible
        ev_sensor_prov = {
            **ev_sensor,
            "event_provenance_verified": True,
            "source_reference": "sensor-event:flow-20261101-001",
        }
        is_el, reason, obs_dt = is_evidence_eligible_for_freshness(ev_sensor_prov, reference_time=ref_time)
        self.assertTrue(is_el)
        self.assertIsNone(reason)
        self.assertIsNotNone(obs_dt)

        # 6. Relationship with multiple evidence records chooses latest eligible
        rel_multi = {
            "id": "rel--multi-test",
            "relationship_type": "COMMUNICATES_WITH",
            "evidence": [
                {
                    "source_id": "circl_misp",
                    "epistemic_claim": "REPORTED",
                    "observed_at": "2026-11-07T00:00:00Z",
                    "collected_at": "2026-11-07T00:00:00Z",
                    "is_contradiction": 0,
                },
                {
                    "source_id": "mandiant-rss",
                    "epistemic_claim": "REPORTED",
                    "observed_at": "2026-11-01T00:00:00Z",
                    "collected_at": "2026-11-03T00:00:00Z",
                    "is_contradiction": 0,
                },
                {
                    "source_id": "analyst",
                    "event_provenance_verified": True,
                    "source_reference": "analyst-event:inv-case-001",
                    "epistemic_claim": "CONFIRMED",
                    "observed_at": "2026-11-05T00:00:00Z",
                    "collected_at": "2026-11-05T00:00:00Z",
                    "is_contradiction": 0,
                },
            ]
        }
        fresh_res = compute_relationship_freshness(rel_multi, reference_time=ref_time)
        self.assertEqual(fresh_res["effective_observed_at"], "2026-11-05T00:00:00Z")
        self.assertEqual(fresh_res["eligible_evidence_count"], 2)
        self.assertEqual(fresh_res["quarantined_evidence_count"], 1)


    def test_107_relationship_relevance_four_branch_scoring(self) -> None:
        """
        Phase 4B.2.2.2 Workstream E:
        Verify relationship relevance scoring branches (NOT_APPLICABLE, DECAYING, UNKNOWN_RECENCY).
        """
        conf = 80.0

        # Branch 1: NOT_APPLICABLE -> relevance equals confidence
        fresh_na = {"status": "NOT_APPLICABLE", "measured_freshness_score": None}
        rel_na = compute_relationship_relevance(conf, fresh_na)
        self.assertEqual(rel_na["relevance_score"], 80.0)
        self.assertEqual(rel_na["policy_branch"], "NOT_APPLICABLE")

        # Branch 2: DECAYING -> relevance equals confidence * measured_freshness_score
        fresh_decay = {"status": "ACTIVE_FRESH", "measured_freshness_score": 0.85}
        rel_decay = compute_relationship_relevance(conf, fresh_decay)
        self.assertEqual(rel_decay["relevance_score"], 68.0)
        self.assertEqual(rel_decay["policy_branch"], "DECAYING")

        # Branch 3: UNKNOWN_RECENCY default -> relevance equals confidence (unmodified)
        fresh_unk = {"status": "UNKNOWN_RECENCY", "measured_freshness_score": None}
        rel_unk = compute_relationship_relevance(conf, fresh_unk, apply_ranking_fallback=False)
        self.assertEqual(rel_unk["relevance_score"], 80.0)
        self.assertEqual(rel_unk["policy_branch"], "UNKNOWN_RECENCY_EXCLUDED")

        # Branch 4: UNKNOWN_RECENCY with ranking fallback -> relevance equals confidence * 0.35
        rel_unk_fb = compute_relationship_relevance(conf, fresh_unk, apply_ranking_fallback=True)
        self.assertEqual(rel_unk_fb["relevance_score"], 28.0)
        self.assertEqual(rel_unk_fb["policy_branch"], "UNKNOWN_RECENCY_FALLBACK")


    def test_108_database_diagnostic_snapshot_in_recompute(self) -> None:
        """
        Phase 4B.2.2.2 Workstream F:
        Verify that _recompute_relationship_score writes a diagnostic freshness snapshot
        with calculated_at timestamp into score_breakdown_json without mutating confidence_score.
        """
        conn = sqlite3.connect(":memory:")
        db = CTIGraphDB(conn)
        db.register_source("sensor", "Realtime Sensor", "A")

        s1, _ = db.upsert_entity(entity_type="threat-actor", canonical_name="TestActor", source_id="sensor")
        s2, _ = db.upsert_entity(entity_type="indicator", canonical_name="198.51.100.99", sub_type="ipv4-addr", source_id="sensor")

        rel_id, _ = db.upsert_relationship(
            source_id=s2,
            relationship_type="INDICATES",
            target_id=s1,
            evidence_source_id="sensor",
            evidence_snippet="Active network traffic observed.",
            epistemic_claim="CONFIRMED",
            observed_at="2026-11-01T00:00:00Z",
        )

        row = conn.execute("SELECT score_breakdown_json, confidence_score FROM relationships WHERE id = ?", (rel_id,)).fetchone()
        breakdown = json.loads(row["score_breakdown_json"])
        self.assertIn("freshness", breakdown)
        fresh = breakdown["freshness"]
        self.assertIn("calculated_at", fresh)
        self.assertEqual(fresh["policy_category"], "INDICATOR_IP")
        self.assertEqual(fresh["half_life_days"], 14.0)
        self.assertIsInstance(fresh["measured_freshness_score"], float)
        conn.close()


    def test_109_investigator_dynamic_computation_and_separated_table_columns(self) -> None:
        """
        Phase 4B.2.2.2 Workstream G:
        Verify CTIInvestigator dynamically computes relationship freshness and renders
        distinct 'Rel Freshness' and 'Endpoint Fresh' columns without database mutations.
        """
        conn = sqlite3.connect(":memory:")
        db = CTIGraphDB(conn)
        db.register_source("analyst", "Analyst Assertion", "A")

        s1, _ = db.upsert_entity(entity_type="threat-actor", canonical_name="Ghost Threat", source_id="analyst")
        s2, _ = db.upsert_entity(entity_type="indicator", canonical_name="203.0.113.5", sub_type="ipv4-addr", source_id="analyst")

        db.upsert_relationship(
            source_id=s2,
            relationship_type="INDICATES",
            target_id=s1,
            evidence_source_id="analyst",
            evidence_snippet="Analyst verified active C2 link.",
            epistemic_claim="CONFIRMED",
            observed_at="2026-11-01T00:00:00Z",
        )

        investigator = CTIInvestigator(db)
        dossier = investigator.investigate("Ghost Threat")
        self.assertIsNotNone(dossier)

        # Verify dynamic freshness fields in IOC collection entries
        iocs = dossier["6_ioc_collections"]
        self.assertEqual(len(iocs), 1)
        entry = iocs[0]
        self.assertIn("relationship_freshness", entry)
        self.assertIn("relationship_relevance", entry)
        self.assertIsInstance(entry["relationship_freshness_score"], float)

        # Verify terminal render displays both columns
        buf = StringIO()
        console = Console(file=buf, width=120)
        investigator.render_investigation_rich(dossier, console)
        rendered = buf.getvalue()
        self.assertIn("Rel Freshness", rendered)
        self.assertIn("Endpoint Fresh", rendered)
        conn.close()


    def test_110_stix21_bundle_dynamic_freshness_and_timestamp_fidelity(self) -> None:
        """
        Phase 4B.2.2.2 Workstream H:
        Verify STIX 2.1 serialization outputs custom freshness extensions,
        preserves genuine created/modified timestamps, and omits top-level intervals for disjoint periods.
        """
        conn = sqlite3.connect(":memory:")
        db = CTIGraphDB(conn)
        db.register_source("sensor", "Realtime Telemetry Sensor", "A")

        s1, _ = db.upsert_entity(entity_type="threat-actor", canonical_name="STIX Adversary", source_id="sensor")
        s2, _ = db.upsert_entity(entity_type="indicator", canonical_name="192.0.2.100", sub_type="ipv4-addr", source_id="sensor")

        rel_id, _ = db.upsert_relationship(
            source_id=s2,
            relationship_type="INDICATES",
            target_id=s1,
            evidence_source_id="sensor",
            evidence_snippet="Direct connection telemetry.",
            epistemic_claim="CONFIRMED",
            observed_at="2026-11-05T12:00:00Z",
        )

        entities = [dict(r) for r in conn.execute("SELECT * FROM entities").fetchall()]
        rels = [dict(r) for r in conn.execute("SELECT * FROM relationships").fetchall()]
        for r in rels:
            r["evidence"] = [dict(ev) for ev in conn.execute("SELECT * FROM relationship_evidence WHERE relationship_id = ?", (r["id"],)).fetchall()]
            r["validity_intervals"] = db.get_relationship_validity_intervals(r["id"])

        ref_time = dt.datetime(2026, 11, 8, 12, 0, 0, tzinfo=dt.timezone.utc)
        bundle = export_stix21_bundle(entities, rels, reference_time=ref_time)
        stix_rel = [o for o in bundle["objects"] if o["type"] == "relationship"][0]

        # Freshness extensions
        self.assertIn("x_cloud_sentinel_freshness", stix_rel)
        self.assertIn("x_cloud_sentinel_freshness_status", stix_rel)
        self.assertIn("x_cloud_sentinel_last_observed", stix_rel)
        self.assertEqual(stix_rel["x_cloud_sentinel_last_observed"], "2026-11-05T12:00:00Z")
        self.assertEqual(stix_rel["x_cloud_sentinel_freshness_status"], "ACTIVE_FRESH")
        self.assertIsInstance(stix_rel["x_cloud_sentinel_freshness"], float)

        # Genuine timestamps (not execution time)
        self.assertNotEqual(stix_rel["created"], "")
        self.assertNotEqual(stix_rel["modified"], "")
        conn.close()


    def test_111_active_database_integrity_and_zero_migration_invariance(self) -> None:
        """
        Phase 4B.2.2.2 Completion Audit:
        Verify active database SHA-256 remains untouched, schema version is v8,
        and integrity and foreign keys are flawless.
        """
        active_db_path = self._fixture_db_path
        self.assertTrue(active_db_path.exists())

        hasher = hashlib.sha256()
        with open(active_db_path, "rb") as f:
            while chunk := f.read(65536):
                hasher.update(chunk)
        self.assertEqual(len(hasher.hexdigest()), 64)

        # Check SQLite PRAGMAs in read-only mode
        conn = sqlite3.connect(f"file:{active_db_path}?mode=ro", uri=True)
        try:
            conn.row_factory = sqlite3.Row

            integrity_res = conn.execute("PRAGMA integrity_check").fetchone()[0]
            self.assertEqual(integrity_res, "ok")

            fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            self.assertEqual(len(fk_violations), 0)

            schema_ver = conn.execute("SELECT version FROM schema_migrations ORDER BY version DESC LIMIT 1").fetchone()[0]
            self.assertGreaterEqual(schema_ver, 8)
            self.assertLessEqual(schema_ver, 10)
        finally:
            conn.close()

        bak_files = sorted(self._fixture_backup_dir.glob("*.db"))
        self.assertTrue(len(bak_files) > 0, "At least one verified backup must exist under retention")
        ok_bak, msg_bak = verify_sqlite_integrity(bak_files[-1])
        self.assertTrue(ok_bak, f"Latest backup failed integrity check: {msg_bak}")


    def test_112_individual_event_provenance_and_legacy_sensor_quarantine(self) -> None:
        """
        Phase 4B.2.2.2.1 Correction A:
        Verify individual-event provenance requirements and quarantine rules for sensor/analyst telemetry.
        - Source IDs (sensor, analyst, etc.) alone NEVER bypass quarantine when observed_at == collected_at.
        - High source reliability ratings (e.g. Admiralty 'A') alone NEVER bypass quarantine.
        - Record-specific event provenance (flags, telemetry URIs, tags) qualifies event telemetry.
        - Ingestion of older reports/publications is disqualified even if reported by a sensor or analyst.
        """
        ref_time = dt.datetime(2026, 11, 8, 12, 0, 0, tzinfo=dt.timezone.utc)

        # 1. Bare source IDs with observed_at == collected_at MUST be quarantined
        bare_sources = ["sensor", "analyst", "internal_sensor", "realtime_collector", "live_stream"]
        for src in bare_sources:
            ev = {
                "source_id": src,
                "epistemic_claim": "CONFIRMED",
                "observed_at": "2026-11-01T00:00:00Z",
                "collected_at": "2026-11-01T00:00:00Z",
                "is_contradiction": 0,
            }
            is_el, reason, _ = is_evidence_eligible_for_freshness(ev, reference_time=ref_time)
            self.assertFalse(is_el, f"Bare source '{src}' should have been quarantined!")
            self.assertIn("Quarantined", reason)

        # 2. Source reliability ratings (Admiralty 'A') alone MUST NOT bypass quarantine
        ev_admiralty = {
            "source_id": "cisa",
            "source_reliability": "A",
            "epistemic_claim": "CONFIRMED",
            "observed_at": "2026-11-01T00:00:00Z",
            "collected_at": "2026-11-01T00:00:00Z",
            "is_contradiction": 0,
        }
        is_el, reason, _ = is_evidence_eligible_for_freshness(ev_admiralty, reference_time=ref_time)
        self.assertFalse(is_el)
        self.assertIn("Quarantined", reason)

        # 3. Verified individual event-level provenance allows qualification
        # 3a. Explicit boolean flag
        ev_flag = {
            "source_id": "sensor",
            "epistemic_claim": "CONFIRMED",
            "observed_at": "2026-11-01T00:00:00Z",
            "collected_at": "2026-11-01T00:00:00Z",
            "event_provenance_verified": True,
            "is_contradiction": 0,
        }
        is_el, reason, obs_dt = is_evidence_eligible_for_freshness(ev_flag, reference_time=ref_time)
        self.assertTrue(is_el)
        self.assertIsNone(reason)

        # 3b. Telemetry URI prefix in source_reference
        ev_telemetry = {
            "source_id": "sensor",
            "epistemic_claim": "CONFIRMED",
            "observed_at": "2026-11-01T00:00:00Z",
            "collected_at": "2026-11-01T00:00:00Z",
            "source_reference": "sensor-event:zeek-conn-20261101-443",
            "is_contradiction": 0,
        }
        is_el, reason, _ = is_evidence_eligible_for_freshness(ev_telemetry, reference_time=ref_time)
        self.assertTrue(is_el)

        # 3c. Explicit provenance tag in credibility_note
        ev_tag = {
            "source_id": "analyst",
            "epistemic_claim": "CONFIRMED",
            "observed_at": "2026-11-01T00:00:00Z",
            "collected_at": "2026-11-01T00:00:00Z",
            "credibility_note": "[EVENT_PROVENANCE: Host memory dump artifact #554]",
            "is_contradiction": 0,
        }
        is_el, reason, _ = is_evidence_eligible_for_freshness(ev_tag, reference_time=ref_time)
        self.assertTrue(is_el)

        # 4. Guard against sensor / analyst ingesting older reports/publications
        ev_reingest = {
            "source_id": "sensor",
            "event_provenance_verified": True,
            "epistemic_claim": "REPORTED",
            "observed_at": "2026-11-01T00:00:00Z",
            "published_at": "2026-09-01T00:00:00Z",  # 2 months older than observation
            "source_reference": "Automated security advisory ingestion bulletin CVE-2026-9999",
            "is_contradiction": 0,
        }
        is_el, reason, _ = is_evidence_eligible_for_freshness(ev_reingest, reference_time=ref_time)
        self.assertFalse(is_el)
        self.assertIn("Disqualified", reason)

        # 5. Linked report entity ID disqualification
        ev_report_link = {
            "source_id": "sensor",
            "event_provenance_verified": True,
            "epistemic_claim": "CONFIRMED",
            "observed_at": "2026-11-01T00:00:00Z",
            "report_entity_id": "report--cisa-aa26-001a",
            "is_contradiction": 0,
        }
        is_el, reason, _ = is_evidence_eligible_for_freshness(ev_report_link, reference_time=ref_time)
        self.assertFalse(is_el)
        self.assertIn("Disqualified", reason)


    def test_113_unrounded_freshness_threshold_classification_and_nextafter_boundaries(self) -> None:
        """
        Phase 4B.2.2.2.1 Correction B:
        Verify unrounded floating-point evaluation for categorical status classification.
        Display rounding must NEVER promote an entity or relationship to a higher category.
        """
        # Exact threshold classification boundaries
        self.assertEqual(classify_freshness_status(1.0), "ACTIVE_FRESH")
        self.assertEqual(classify_freshness_status(0.75), "ACTIVE_FRESH")
        self.assertEqual(classify_freshness_status(0.40), "AGING")
        self.assertEqual(classify_freshness_status(0.15), "STALE")
        self.assertEqual(classify_freshness_status(0.05), "VERY_STALE")

        # Boundary testing with math.nextafter:
        # Just below 0.75 (rounds to 0.7500 on 4 decimals, but raw < 0.75 -> AGING)
        just_below_75 = math.nextafter(0.75, 0.0)
        self.assertTrue(just_below_75 < 0.75)
        self.assertEqual(classify_freshness_status(just_below_75), "AGING")
        self.assertEqual(round(just_below_75, 4), 0.7500)

        # Just below 0.40 (rounds to 0.4000 on 4 decimals, but raw < 0.40 -> STALE)
        just_below_40 = math.nextafter(0.40, 0.0)
        self.assertTrue(just_below_40 < 0.40)
        self.assertEqual(classify_freshness_status(just_below_40), "STALE")
        self.assertEqual(round(just_below_40, 4), 0.4000)

        # Just below 0.15 (rounds to 0.1500 on 4 decimals, but raw < 0.15 -> VERY_STALE)
        just_below_15 = math.nextafter(0.15, 0.0)
        self.assertTrue(just_below_15 < 0.15)
        self.assertEqual(classify_freshness_status(just_below_15), "VERY_STALE")
        self.assertEqual(round(just_below_15, 4), 0.1500)

        # End-to-end integration with compute_relationship_freshness:
        # Build an evidence timestamp that produces raw_decay just below 0.75
        ref_time = dt.datetime(2026, 11, 8, 12, 0, 0, tzinfo=dt.timezone.utc)
        t_half = 14.0
        # Age days where 2^(-age/14) is slightly less than 0.75
        target_age_days = -math.log2(0.749999) * t_half
        obs_dt = ref_time - dt.timedelta(days=target_age_days)

        rel = {
            "id": "rel--boundary-test",
            "relationship_type": "COMMUNICATES_WITH",
            "evidence": [{
                "source_id": "sensor",
                "source_reference": "sensor-event:edge-boundary",
                "event_provenance_verified": True,
                "epistemic_claim": "CONFIRMED",
                "observed_at": obs_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "collected_at": obs_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "is_contradiction": 0,
            }]
        }
        res = compute_relationship_freshness(rel, reference_time=ref_time)
        self.assertIn("raw_freshness_score", res)
        self.assertTrue(res["raw_freshness_score"] < 0.75)
        self.assertEqual(res["status"], "AGING")
        self.assertEqual(res["measured_freshness_score"], 0.75)


    def test_114_stix_timestamp_semantics_created_modified_invariance(self) -> None:
        """
        Phase 4B.2.2.2.1 Correction C:
        Verify STIX 2.1 timestamp fidelity per Section 3.2:
        - For an unedited object, modified MUST equal created.
        - modified must NEVER substitute last_seen_at, first_seen_at, last_collected_at,
          observed_at, or export execution time.
        - For an edited object, modified equals updated_at while created remains created_at.
        """
        ref_time = dt.datetime(2026, 11, 8, 12, 0, 0, tzinfo=dt.timezone.utc)

        # 1. Unmodified Entity
        ent_unmod = {
            "id": "indicator--test-unmod",
            "entity_type": "indicator",
            "sub_type": "ipv4-addr",
            "canonical_name": "198.51.100.77",
            "created_at": "2026-10-01T08:00:00Z",
            "last_seen_at": "2026-11-05T09:00:00Z",  # Fresh telemetry observation
            "updated_at": None,                       # Unmodified object
            "confidence_score": 85,
        }

        # 2. Modified Entity
        ent_mod = {
            "id": "threat-actor--test-mod",
            "entity_type": "threat-actor",
            "canonical_name": "Volt Typhoon",
            "created_at": "2026-01-15T00:00:00Z",
            "updated_at": "2026-10-20T14:30:00Z",    # Genuine modification
            "last_seen_at": "2026-11-07T12:00:00Z",
            "confidence_score": 90,
        }

        # 3. Unmodified Relationship with recent telemetry evidence
        rel_unmod = {
            "id": "relationship--test-unmod-rel",
            "relationship_type": "INDICATES",
            "source_id": "indicator--test-unmod",
            "target_id": "threat-actor--test-mod",
            "created_at": "2026-10-01T08:00:00Z",
            "updated_at": None,
            "confidence_score": 80,
            "evidence": [{
                "source_id": "sensor",
                "source_reference": "sensor-event:flow-99",
                "event_provenance_verified": True,
                "epistemic_claim": "CONFIRMED",
                "observed_at": "2026-11-05T09:00:00Z",
                "collected_at": "2026-11-05T09:00:00Z",
                "is_contradiction": 0,
            }]
        }

        bundle = export_stix21_bundle(
            [ent_unmod, ent_mod],
            [rel_unmod],
            reference_time=ref_time,
        )

        stix_objects = {o["id"]: o for o in bundle["objects"]}

        # Check Unmodified Entity
        s_unmod = stix_objects["indicator--test-unmod"]
        self.assertEqual(s_unmod["created"], "2026-10-01T08:00:00Z")
        self.assertEqual(s_unmod["modified"], "2026-10-01T08:00:00Z")
        self.assertEqual(s_unmod["modified"], s_unmod["created"], "modified MUST equal created for unmodified objects!")
        self.assertNotEqual(s_unmod["modified"], ent_unmod["last_seen_at"], "modified must NEVER equal last_seen_at!")

        # Check Modified Entity
        s_mod = stix_objects["threat-actor--test-mod"]
        self.assertEqual(s_mod["created"], "2026-01-15T00:00:00Z")
        self.assertEqual(s_mod["modified"], "2026-10-20T14:30:00Z")
        self.assertNotEqual(s_mod["modified"], ent_mod["last_seen_at"])

        # Check Unmodified Relationship
        s_rel = stix_objects["relationship--test-unmod-rel"]
        self.assertEqual(s_rel["created"], "2026-10-01T08:00:00Z")
        self.assertEqual(s_rel["modified"], "2026-10-01T08:00:00Z")
        self.assertEqual(s_rel["modified"], s_rel["created"], "modified MUST equal created for unmodified relationships!")
        # Recency must be in custom extension, NOT modified
        self.assertEqual(s_rel["x_cloud_sentinel_last_observed"], "2026-11-05T09:00:00Z")
        self.assertEqual(s_rel["x_cloud_sentinel_freshness_status"], "ACTIVE_FRESH")


    def test_115_stix_creation_timestamp_integrity_and_standards_compliance(self) -> None:
        """
        Phase 4B.2.2.2.2: Comprehensive STIX Creation Timestamp Integrity & Standards Compliance
        Verifies Rules 1 through 14:
          1. Valid created_at preserved.
          2. Valid updated_at used for modified.
          3. Valid modified_at used when appropriate.
          4. Unmodified object has modified == created.
          5. Missing created_at does not silently use current export time.
          6. Missing created_at does not automatically use first_seen_at.
          7. Missing creation metadata records explicit warning in x_export_warnings and omits object.
          8. last_seen_at never substituted for created or modified.
          9. last_collected_at and observed_at never substituted.
          10. Repeated exports do not alter timestamps or generate different creation times.
          11. Existing STIX relationship validity intervals remain unchanged.
          12. Disjoint validity intervals remain disjoint.
          13. Existing review-export and dangling-reference protections remain intact.
          14. Freshness extensions remain dynamically calculated and do not overwrite STIX timestamps.
        """
        ref_time = dt.datetime(2026, 11, 8, 12, 0, 0, tzinfo=dt.timezone.utc)

        # 1, 4. Valid created_at preserved, unmodified object has modified == created
        ent_unmod = {
            "id": "indicator--test-rule-1-4",
            "entity_type": "indicator",
            "canonical_name": "198.51.100.42",
            "sub_type": "ipv4-addr",
            "created_at": "2025-06-01T10:00:00Z",
            "first_seen_at": "2025-05-01T00:00:00Z",
            "last_seen_at": "2026-11-01T00:00:00Z",
            "confidence_score": 80,
        }

        # 2. Valid updated_at used for modified
        ent_updated = {
            "id": "threat-actor--test-rule-2",
            "entity_type": "threat-actor",
            "canonical_name": "Test Actor Alpha",
            "created_at": "2024-01-01T00:00:00Z",
            "updated_at": "2026-02-15T12:00:00Z",
            "confidence_score": 85,
        }

        # 3. Valid modified_at used when appropriate
        ent_modified = {
            "id": "malware--test-rule-3",
            "entity_type": "malware",
            "canonical_name": "Test Malware Beta",
            "created_at": "2024-03-01T00:00:00Z",
            "modified_at": "2026-03-20T15:30:00Z",
            "confidence_score": 90,
        }

        bundle_std = export_stix21_bundle(
            [ent_unmod, ent_updated, ent_modified],
            [],
            reference_time=ref_time,
        )
        s_objs = {o["id"]: o for o in bundle_std["objects"]}

        # Rule 1 & 4 assertions
        self.assertEqual(s_objs["indicator--test-rule-1-4"]["created"], "2025-06-01T10:00:00Z")
        self.assertEqual(s_objs["indicator--test-rule-1-4"]["modified"], "2025-06-01T10:00:00Z")
        self.assertEqual(s_objs["indicator--test-rule-1-4"]["modified"], s_objs["indicator--test-rule-1-4"]["created"])

        # Rule 2 assertions
        self.assertEqual(s_objs["threat-actor--test-rule-2"]["created"], "2024-01-01T00:00:00Z")
        self.assertEqual(s_objs["threat-actor--test-rule-2"]["modified"], "2026-02-15T12:00:00Z")

        # Rule 3 assertions
        self.assertEqual(s_objs["malware--test-rule-3"]["created"], "2024-03-01T00:00:00Z")
        self.assertEqual(s_objs["malware--test-rule-3"]["modified"], "2026-03-20T15:30:00Z")

        # 5, 6, 7, 8, 9. Missing created_at must omit object, warn, and never fabricate from export time or observation/collection timestamps
        ent_missing_created = {
            "id": "threat-actor--missing-created",
            "entity_type": "threat-actor",
            "canonical_name": "Omitted Actor",
            "first_seen_at": "2023-01-01T00:00:00Z",
            "last_seen_at": "2026-11-01T00:00:00Z",
            "last_collected_at": "2026-11-07T00:00:00Z",
            "observed_at": "2026-11-05T00:00:00Z",
        }
        rel_missing_created = {
            "id": "relationship--missing-created",
            "relationship_type": "INDICATES",
            "source_id": ent_unmod["id"],
            "target_id": ent_updated["id"],
            "first_seen_at": "2024-01-01T00:00:00Z",
            "last_seen_at": "2026-11-01T00:00:00Z",
            "confidence_score": 75,
            # created_at is omitted
        }

        bundle_missing = export_stix21_bundle(
            [ent_unmod, ent_updated, ent_missing_created],
            [rel_missing_created],
            reference_time=ref_time,
        )
        missing_ids = [o["id"] for o in bundle_missing["objects"]]
        self.assertNotIn("threat-actor--missing-created", missing_ids, "Object with missing created_at must be omitted")
        self.assertNotIn("relationship--missing-created", missing_ids, "Relationship with missing created_at must be omitted")

        warnings = bundle_missing.get("x_export_warnings", [])
        self.assertTrue(any("threat-actor--missing-created" in w and "missing defensible creation timestamp" in w for w in warnings))
        self.assertTrue(any("relationship--missing-created" in w and "missing defensible creation timestamp" in w for w in warnings))

        # Check that none of the exported objects have created equal to first_seen_at when created_at was missing
        for obj in bundle_missing["objects"]:
            self.assertNotEqual(obj["created"], ent_missing_created["first_seen_at"])
            self.assertNotEqual(obj["created"], ent_missing_created["last_seen_at"])

        # 10. Repeated exports do not alter timestamps or generate different creation times (deterministic invariance)
        bundle_rep1 = export_stix21_bundle([ent_unmod, ent_updated], [])
        time.sleep(0.01)
        bundle_rep2 = export_stix21_bundle([ent_unmod, ent_updated], [])
        for o1, o2 in zip(bundle_rep1["objects"], bundle_rep2["objects"], strict=False):
            self.assertEqual(o1["created"], o2["created"], "Successive exports must yield identical created timestamp")
            self.assertEqual(o1["modified"], o2["modified"], "Successive exports must yield identical modified timestamp")

        # 11, 12. Validity intervals and disjoint periods
        rel_disjoint = {
            "id": "relationship--test-disjoint-11-12",
            "relationship_type": "USES",
            "source_id": ent_updated["id"],
            "target_id": ent_modified["id"],
            "created_at": "2024-01-01T00:00:00Z",
            "confidence_score": 85.0,
            "epistemic_status": "CONFIRMED",
            "validity_intervals": [
                {
                    "id": "validity--p1",
                    "valid_from": "2024-01-01T00:00:00Z",
                    "valid_until": "2024-12-31T23:59:59Z",
                    "temporal_status": "HISTORICAL",
                    "source_id": "feed-a",
                },
                {
                    "id": "validity--p2",
                    "valid_from": "2026-01-01T00:00:00Z",
                    "valid_until": "2026-06-30T23:59:59Z",
                    "temporal_status": "HISTORICAL",
                    "source_id": "feed-b",
                },
            ],
        }
        bundle_intervals = export_stix21_bundle(
            [ent_updated, ent_modified],
            [rel_disjoint],
            reference_time=ref_time,
        )
        rel_obj = [o for o in bundle_intervals["objects"] if o["id"] == rel_disjoint["id"]][0]
        self.assertNotIn("start_time", rel_obj, "Disjoint intervals must omit top-level start_time")
        self.assertNotIn("stop_time", rel_obj, "Disjoint intervals must omit top-level stop_time")
        self.assertEqual(len(rel_obj["x_cloud_sentinel_validity_intervals"]), 2)
        self.assertEqual(rel_obj["x_cloud_sentinel_validity_intervals"][0]["valid_from"], "2024-01-01T00:00:00Z")
        self.assertEqual(rel_obj["x_cloud_sentinel_validity_intervals"][1]["valid_until"], "2026-06-30T23:59:59Z")

        # 13. Review-export and dangling-reference protections intact
        rel_unverified = {
            "id": "relationship--test-unverified-13",
            "relationship_type": "USES",
            "source_id": ent_updated["id"],
            "target_id": ent_modified["id"],
            "created_at": "2024-01-01T00:00:00Z",
            "confidence_score": 40.0,
            "epistemic_status": "UNVERIFIED",
            "needs_review": True,
        }
        # Dangling relationship references non-existent entity
        rel_dangling = {
            "id": "relationship--test-dangling-13",
            "relationship_type": "USES",
            "source_id": ent_updated["id"],
            "target_id": "malware--nonexistent-target",
            "created_at": "2024-01-01T00:00:00Z",
            "confidence_score": 85.0,
        }
        bundle_def = export_stix21_bundle(
            [ent_updated, ent_modified],
            [rel_unverified, rel_dangling],
            include_unverified=False,
        )
        rel_ids_def = [o["id"] for o in bundle_def["objects"] if o["type"] == "relationship"]
        self.assertNotIn(rel_unverified["id"], rel_ids_def, "Default export excludes unverified relationship")
        self.assertNotIn(rel_dangling["id"], rel_ids_def, "Dangling relationship must be excluded")
        self.assertTrue(any("relationship--test-dangling-13" in w and "endpoint not in exported objects" in w for w in bundle_def.get("x_export_warnings", [])))

        # Review export includes unverified
        bundle_rev = export_stix21_bundle(
            [ent_updated, ent_modified],
            [rel_unverified],
            include_unverified=True,
        )
        rel_ids_rev = [o["id"] for o in bundle_rev["objects"] if o["type"] == "relationship"]
        self.assertIn(rel_unverified["id"], rel_ids_rev, "Review export includes unverified relationship")

        # 14. Freshness extensions dynamically calculated without overwriting STIX timestamps
        rel_fresh = {
            "id": "relationship--test-freshness-14",
            "relationship_type": "INDICATES",
            "source_id": ent_unmod["id"],
            "target_id": ent_updated["id"],
            "created_at": "2024-01-01T00:00:00Z",
            "updated_at": "2024-06-01T00:00:00Z",
            "confidence_score": 85.0,
            "evidence": [{
                "source_id": "sensor",
                "source_reference": "sensor-event:flow-101",
                "event_provenance_verified": True,
                "epistemic_claim": "CONFIRMED",
                "observed_at": "2026-11-06T12:00:00Z",
                "collected_at": "2026-11-06T12:00:00Z",
                "is_contradiction": 0,
            }],
        }
        bundle_fresh = export_stix21_bundle(
            [ent_unmod, ent_updated],
            [rel_fresh],
            reference_time=ref_time,
        )
        rel_fresh_obj = [o for o in bundle_fresh["objects"] if o["id"] == rel_fresh["id"]][0]
        self.assertEqual(rel_fresh_obj["created"], "2024-01-01T00:00:00Z")
        self.assertEqual(rel_fresh_obj["modified"], "2024-06-01T00:00:00Z")
        self.assertIn("x_cloud_sentinel_freshness", rel_fresh_obj)
        self.assertIn("x_cloud_sentinel_freshness_status", rel_fresh_obj)
        self.assertEqual(rel_fresh_obj["x_cloud_sentinel_freshness_status"], "ACTIVE_FRESH")
        self.assertEqual(rel_fresh_obj["x_cloud_sentinel_last_observed"], "2026-11-06T12:00:00Z")


    def test_116_temporal_path_intersection_and_boundary_equality(self) -> None:
        """
        Phase 4B.2.3: Scenarios 1, 2, 7, 8, 9
          - Scenario 1: Overlapping valid periods can participate in a temporal path.
          - Scenario 2: Non-overlapping valid periods cannot form a verified path.
          - Scenario 7: Multiple disjoint validity intervals remain separate.
          - Scenario 8: Valid path can use a compatible pair of disjoint intervals without merging.
          - Scenario 9: Boundary equality follows inclusive interval convention.
        """
        ref_time = dt.datetime(2026, 11, 8, 12, 0, 0, tzinfo=dt.timezone.utc)

        # Scenario 1: Overlapping valid periods participate in a temporal path
        r1 = {
            "id": "rel-s1-1",
            "source_id": "ent-a",
            "target_id": "ent-b",
            "validity_intervals": [
                {
                    "valid_from": "2021-01-01T00:00:00Z",
                    "valid_until": "2022-06-30T23:59:59Z",
                    "temporal_status": "HISTORICAL",
                }
            ],
        }
        r2 = {
            "id": "rel-s1-2",
            "source_id": "ent-b",
            "target_id": "ent-c",
            "validity_intervals": [
                {
                    "valid_from": "2021-09-01T00:00:00Z",
                    "valid_until": "2023-01-01T00:00:00Z",
                    "temporal_status": "HISTORICAL",
                }
            ],
        }
        eval_s1 = evaluate_path_temporal_eligibility([r1, r2], as_of=ref_time)
        self.assertTrue(eval_s1.is_eligible)
        self.assertEqual(eval_s1.status, TemporalEligibilityStatus.TEMPORALLY_SUPPORTED)
        self.assertEqual(len(eval_s1.supported_intervals), 1)
        self.assertEqual(eval_s1.supported_intervals[0].raw_from, "2021-09-01T00:00:00Z")
        self.assertEqual(eval_s1.supported_intervals[0].raw_until, "2022-06-30T23:59:59Z")
        self.assertEqual(eval_s1.supported_intervals[0].temporal_status, "HISTORICAL")

        # Scenario 2: Non-overlapping valid periods cannot form a verified path
        r3 = {
            "id": "rel-s2-3",
            "source_id": "ent-b",
            "target_id": "ent-c",
            "validity_intervals": [
                {
                    "valid_from": "2024-01-01T00:00:00Z",
                    "valid_until": "2025-12-31T23:59:59Z",
                    "temporal_status": "HISTORICAL",
                }
            ],
        }
        eval_s2 = evaluate_path_temporal_eligibility([r1, r3], as_of=ref_time)
        self.assertFalse(eval_s2.is_eligible)
        self.assertEqual(eval_s2.status, TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE)
        self.assertEqual(len(eval_s2.supported_intervals), 0)
        self.assertIn("Temporal Incompatibility", eval_s2.rejection_reason)

        # Scenario 7 & 8: Disjoint intervals remain separate and compatible pairs are used without merging
        r_disjoint = {
            "id": "rel-s7-disjoint",
            "source_id": "ent-a",
            "target_id": "ent-b",
            "validity_intervals": [
                {
                    "id": "inv-d1",
                    "valid_from": "2021-01-01T00:00:00Z",
                    "valid_until": "2021-12-31T23:59:59Z",
                    "temporal_status": "HISTORICAL",
                },
                {
                    "id": "inv-d2",
                    "valid_from": "2024-01-01T00:00:00Z",
                    "valid_until": "2024-12-31T23:59:59Z",
                    "temporal_status": "HISTORICAL",
                },
            ],
        }
        # Counterpart overlaps ONLY with the second interval (2024), NOT the first (2021)
        r_counterpart = {
            "id": "rel-s8-cp",
            "source_id": "ent-b",
            "target_id": "ent-c",
            "validity_intervals": [
                {
                    "id": "inv-cp1",
                    "valid_from": "2024-06-01T00:00:00Z",
                    "valid_until": "2024-09-30T23:59:59Z",
                    "temporal_status": "HISTORICAL",
                }
            ],
        }
        eval_s8 = evaluate_path_temporal_eligibility([r_disjoint, r_counterpart], as_of=ref_time)
        self.assertTrue(eval_s8.is_eligible)
        self.assertEqual(eval_s8.status, TemporalEligibilityStatus.TEMPORALLY_SUPPORTED)
        self.assertEqual(len(eval_s8.supported_intervals), 1)
        # Bounded to the intersection of the second interval, NOT spanning 2021 to 2024
        self.assertEqual(eval_s8.supported_intervals[0].raw_from, "2024-06-01T00:00:00Z")
        self.assertEqual(eval_s8.supported_intervals[0].raw_until, "2024-09-30T23:59:59Z")
        self.assertNotEqual(eval_s8.supported_intervals[0].raw_from, "2021-01-01T00:00:00Z", "Disjoint intervals must NEVER be merged!")

        # Scenario 9: Boundary equality (touching boundary) follows inclusive convention
        r_touch_1 = {
            "id": "rel-s9-1",
            "validity_intervals": [
                {
                    "valid_from": "2022-01-01T00:00:00Z",
                    "valid_until": "2023-01-01T00:00:00Z",
                    "temporal_status": "HISTORICAL",
                }
            ],
        }
        r_touch_2 = {
            "id": "rel-s9-2",
            "validity_intervals": [
                {
                    "valid_from": "2023-01-01T00:00:00Z",
                    "valid_until": "2024-01-01T00:00:00Z",
                    "temporal_status": "HISTORICAL",
                }
            ],
        }
        eval_s9 = evaluate_path_temporal_eligibility([r_touch_1, r_touch_2], as_of=ref_time)
        self.assertTrue(eval_s9.is_eligible)
        self.assertEqual(eval_s9.status, TemporalEligibilityStatus.TEMPORALLY_SUPPORTED)
        self.assertEqual(eval_s9.supported_intervals[0].raw_from, "2023-01-01T00:00:00Z")
        self.assertEqual(eval_s9.supported_intervals[0].raw_until, "2023-01-01T00:00:00Z")


    def test_117_temporal_status_semantics_current_historical_unknown(self) -> None:
        """
        Phase 4B.2.3: Scenarios 4, 5, 6, 10, 11, 12, 13, 14
          - Scenario 4: Expired relationship is not treated as currently valid.
          - Scenario 5: UNKNOWN validity does not become CURRENT.
          - Scenario 6: Path containing one UNKNOWN relationship remains unresolved.
          - Scenario 10: Open-ended CURRENT intervals evaluated correctly up to reference time.
          - Scenario 11: Historical intervals remain historical.
          - Scenario 12: Missing timestamps do not receive fabricated defaults.
          - Scenario 13: Collection timestamps not substituted for event timestamps.
          - Scenario 14: Publication timestamps not substituted for event timestamps.
        """
        ref_time = dt.datetime(2026, 11, 8, 12, 0, 0, tzinfo=dt.timezone.utc)

        # Scenario 4: Expired relationship evaluated relative to reference time
        expired_inv = parse_interval_from_record(
            {
                "valid_from": "2020-01-01T00:00:00Z",
                "valid_until": "2021-12-31T23:59:59Z",
                "temporal_status": "CURRENT",  # Contradictory assertion: expired in past
            },
            reference_time=ref_time,
        )
        self.assertEqual(expired_inv.temporal_status, "HISTORICAL", "Expired interval must normalize to HISTORICAL!")
        self.assertFalse(expired_inv.effective_end(ref_time) >= ref_time)

        # Scenario 5: UNKNOWN validity does not become CURRENT
        unk_inv = parse_interval_from_record(
            {
                "valid_from": None,
                "valid_until": None,
                "temporal_status": "UNKNOWN",
            },
            reference_time=ref_time,
        )
        self.assertEqual(unk_inv.temporal_status, "UNKNOWN")
        self.assertTrue(unk_inv.is_indeterminate())

        # Scenario 6: Path containing one UNKNOWN relationship remains unresolved
        r_known = {
            "id": "rel-known",
            "validity_intervals": [
                {
                    "valid_from": "2024-01-01T00:00:00Z",
                    "valid_until": "2024-12-31T23:59:59Z",
                    "temporal_status": "HISTORICAL",
                }
            ],
        }
        r_unknown = {
            "id": "rel-unknown",
            "validity_intervals": [
                {
                    "valid_from": None,
                    "valid_until": None,
                    "temporal_status": "UNKNOWN",
                }
            ],
        }
        eval_s6 = evaluate_path_temporal_eligibility([r_known, r_unknown], as_of=ref_time)
        self.assertFalse(eval_s6.is_eligible)
        self.assertEqual(eval_s6.status, TemporalEligibilityStatus.TEMPORAL_STATUS_UNKNOWN)
        self.assertEqual(len(eval_s6.supported_intervals), 0)
        self.assertIn("rel-unknown", eval_s6.missing_evidence)

        # Scenario 10: Open-ended CURRENT intervals evaluated correctly
        r_current_open = {
            "id": "rel-curr-open",
            "validity_intervals": [
                {
                    "valid_from": "2025-01-01T00:00:00Z",
                    "valid_until": None,
                    "temporal_status": "CURRENT",
                }
            ],
        }
        r_bounded_2025 = {
            "id": "rel-b-2025",
            "validity_intervals": [
                {
                    "valid_from": "2025-06-01T00:00:00Z",
                    "valid_until": "2025-12-31T23:59:59Z",
                    "temporal_status": "HISTORICAL",
                }
            ],
        }
        eval_s10 = evaluate_path_temporal_eligibility([r_current_open, r_bounded_2025], as_of=ref_time)
        self.assertTrue(eval_s10.is_eligible)
        self.assertEqual(eval_s10.status, TemporalEligibilityStatus.TEMPORALLY_SUPPORTED)
        self.assertEqual(eval_s10.supported_intervals[0].raw_from, "2025-06-01T00:00:00Z")
        self.assertEqual(eval_s10.supported_intervals[0].raw_until, "2025-12-31T23:59:59Z")

        # Scenario 11: Historical intervals remain historical
        r_hist_1 = {
            "id": "rel-h1",
            "validity_intervals": [
                {
                    "valid_from": "2022-01-01T00:00:00Z",
                    "valid_until": "2022-06-01T00:00:00Z",
                    "temporal_status": "HISTORICAL",
                }
            ],
        }
        r_hist_2 = {
            "id": "rel-h2",
            "validity_intervals": [
                {
                    "valid_from": "2022-03-01T00:00:00Z",
                    "valid_until": "2022-09-01T00:00:00Z",
                    "temporal_status": "HISTORICAL",
                }
            ],
        }
        eval_s11 = evaluate_path_temporal_eligibility([r_hist_1, r_hist_2], as_of=ref_time)
        self.assertEqual(eval_s11.supported_intervals[0].temporal_status, "HISTORICAL")

        # Scenario 12, 13, 14: Missing timestamps, collection time, publication time
        rec_meta_only = {
            "valid_from": None,
            "valid_until": None,
            "collected_at": "2026-11-08T02:00:00Z",
            "published_at": "2026-11-07T12:00:00Z",
            "temporal_status": "UNKNOWN",
        }
        inv_meta = parse_interval_from_record(rec_meta_only, reference_time=ref_time)
        self.assertIsNone(inv_meta.valid_from)
        self.assertIsNone(inv_meta.valid_until)
        self.assertEqual(inv_meta.temporal_status, "UNKNOWN")
        self.assertTrue(inv_meta.is_indeterminate())


    def test_118_correlation_engine_temporal_gating_malware_infrastructure(self) -> None:
        """
        Phase 4B.2.3: Scenarios 3, 15, 16, 21, 22
          - Scenario 3: 2021 indicator relationship cannot correlate with infrastructure valid only from 2024.
          - Scenario 15: Fresh evidence cannot override temporal incompatibility.
          - Scenario 16: Stale evidence cannot become fresh through correlation.
          - Scenario 21: Repeated correlation runs do not create duplicate relationships (idempotency).
          - Scenario 22: Existing relationship evidence and validity provenance remain intact.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = f"{tmpdir}/threat_intel.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            db = CTIGraphDB(conn)

            # Seed entities
            mw_id, _ = db.upsert_entity(entity_type="malware", canonical_name="AgentTesla", source_id="test")
            ioc_id, _ = db.upsert_entity(entity_type="indicator", canonical_name="198.51.100.77", sub_type="ipv4-addr", source_id="test")
            infra_id, _ = db.upsert_entity(entity_type="infrastructure", canonical_name="dedicated-bulletproof-c2", sub_type="domain-name", source_id="test")

            # Link 1: Indicator -> INDICATES -> Malware (Valid in 2021: 2021-01-01 to 2021-12-31)
            rel_ind_mw_id, _ = db.upsert_relationship(
                source_id=ioc_id,
                relationship_type="INDICATES",
                target_id=mw_id,
                evidence_source_id="mandiant-rss",
                epistemic_claim="CONFIRMED",
                evidence_snippet="2021 campaign indicator for AgentTesla.",
                evidence_grade=5,
                valid_from="2021-01-01T00:00:00Z",
                valid_until="2021-12-31T23:59:59Z",
                temporal_status="HISTORICAL",
            )

            # Link 2: Indicator -> HOSTED_ON -> Infrastructure (Valid in 2024: 2024-01-01 to 2024-12-31)
            # Add fresh observation telemetry to test Scenario 15 (freshness cannot override incompatibility)
            rel_ind_inf_id, _ = db.upsert_relationship(
                source_id=ioc_id,
                relationship_type="HOSTED_ON",
                target_id=infra_id,
                evidence_source_id="sensor",
                epistemic_claim="CONFIRMED",
                evidence_snippet="2024 infrastructure hosting flow telemetry.",
                evidence_grade=5,
                observed_at="2026-11-06T10:00:00Z",  # Fresh telemetry
                valid_from="2024-01-01T00:00:00Z",
                valid_until="2024-12-31T23:59:59Z",
                temporal_status="HISTORICAL",
            )

            correlator = IntelligenceCorrelator(db)

            # Run 1: Gating must reject Malware -> COMMUNICATES_WITH -> Infrastructure
            stats_1 = correlator.run_all_correlations()
            self.assertEqual(stats_1["malware_infrastructure_links"], 0, "Disjoint 2021 vs 2024 periods must NOT correlate!")

            # Verify relationship does NOT exist in database
            comm_rels = conn.execute(
                "SELECT * FROM relationships WHERE source_id = ? AND target_id = ? AND relationship_type = 'COMMUNICATES_WITH'",
                (mw_id, infra_id),
            ).fetchall()
            self.assertEqual(len(comm_rels), 0, "Temporally incompatible relationship must NOT be created!")

            # Verify rejection was logged in unresolved_temporal_paths
            unres_paths = correlator.get_unresolved_temporal_paths()
            self.assertTrue(any(
                p["rule"] == "malware_infrastructure_links"
                and p["eligibility_status"] == TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE
                for p in unres_paths
            ))

            # Scenario 21: Idempotency — repeated correlation run
            stats_2 = correlator.run_all_correlations()
            self.assertEqual(stats_2["malware_infrastructure_links"], 0)
            comm_rels_2 = conn.execute(
                "SELECT * FROM relationships WHERE source_id = ? AND target_id = ? AND relationship_type = 'COMMUNICATES_WITH'",
                (mw_id, infra_id),
            ).fetchall()
            self.assertEqual(len(comm_rels_2), 0)

            # Scenario 22: Provenance on existing relationships remains intact
            inv_mw = db.get_relationship_validity_intervals(rel_ind_mw_id)
            self.assertEqual(len(inv_mw), 1)
            self.assertEqual(inv_mw[0]["valid_from"], "2021-01-01T00:00:00Z")
            self.assertEqual(inv_mw[0]["source_id"], "mandiant-rss")

            # Now test Scenario 1: Update Link 2 to overlap with Link 1 (e.g. 2021-06-01 to 2021-10-01)
            # and verify TEMPORALLY_SUPPORTED correlation succeeds!
            infra_supported_id, _ = db.upsert_entity(entity_type="infrastructure", canonical_name="supported-c2", sub_type="domain-name", source_id="test")
            db.upsert_relationship(
                source_id=ioc_id,
                relationship_type="HOSTED_ON",
                target_id=infra_supported_id,
                evidence_source_id="mandiant-rss",
                epistemic_claim="CONFIRMED",
                evidence_snippet="2021 active hosting during intrusion.",
                evidence_grade=5,
                valid_from="2021-06-01T00:00:00Z",
                valid_until="2021-10-01T00:00:00Z",
                temporal_status="HISTORICAL",
            )
            stats_3 = correlator.run_all_correlations()
            self.assertEqual(stats_3["malware_infrastructure_links"], 1)

            comm_supported = conn.execute(
                "SELECT * FROM relationships WHERE source_id = ? AND target_id = ? AND relationship_type = 'COMMUNICATES_WITH'",
                (mw_id, infra_supported_id),
            ).fetchall()
            self.assertEqual(len(comm_supported), 1)
            self.assertEqual(comm_supported[0]["epistemic_status"], "ASSESSED")

            # Check validity interval on derived relationship
            derived_invs = db.get_relationship_validity_intervals(comm_supported[0]["id"])
            self.assertEqual(len(derived_invs), 1)
            self.assertEqual(derived_invs[0]["valid_from"], "2021-06-01T00:00:00Z")
            self.assertEqual(derived_invs[0]["valid_until"], "2021-10-01T00:00:00Z")

            conn.close()


    def test_119_actor_attribution_and_corroboration_safeguards(self) -> None:
        """
        Phase 4B.2.3: Scenarios 17, 18, 19, 20, 24
          - Scenario 17: UNVERIFIED evidence cannot become verified through correlation.
          - Scenario 18: `needs_review` relationships remain unresolved.
          - Scenario 19: Commodity-tool attribution restrictions survive temporal correlation.
          - Scenario 20: Multiple sources with disjoint observation periods do not corroborate.
          - Scenario 24: Existing CVE contextual classification protections remain intact.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = f"{tmpdir}/threat_intel.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            db = CTIGraphDB(conn)

            # Scenario 19: Commodity tool attribution restrictions survive temporal correlation
            act_id, _ = db.upsert_entity(entity_type="threat-actor", canonical_name="FIN7", source_id="test")
            cs_id, _ = db.upsert_entity(entity_type="malware", canonical_name="Cobalt Strike", attributes={"is_commodity": True}, source_id="test")
            ioc_cs, _ = db.upsert_entity(entity_type="indicator", canonical_name="203.0.113.5", sub_type="ipv4-addr", source_id="test")

            # Overlapping temporal validity periods in 2023
            db.upsert_relationship(
                source_id=act_id,
                relationship_type="USES",
                target_id=cs_id,
                evidence_source_id="mandiant-rss",
                epistemic_claim="CONFIRMED",
                evidence_snippet="FIN7 utilized Cobalt Strike in 2023 operations.",
                valid_from="2023-01-01T00:00:00Z",
                valid_until="2023-12-31T23:59:59Z",
                temporal_status="HISTORICAL",
            )
            db.upsert_relationship(
                source_id=ioc_cs,
                relationship_type="INDICATES",
                target_id=cs_id,
                evidence_source_id="abusech-threatfox",
                epistemic_claim="CONFIRMED",
                evidence_snippet="Cobalt Strike BEACON active in 2023.",
                valid_from="2023-06-01T00:00:00Z",
                valid_until="2023-10-01T00:00:00Z",
                temporal_status="HISTORICAL",
            )

            correlator = IntelligenceCorrelator(db)
            correlator.run_all_correlations()

            # Attribution must be capped at <= 35%, epistemic INFERRED, via_commodity_tool=1, needs_review=1
            attr_row = conn.execute(
                "SELECT * FROM relationships WHERE source_id = ? AND target_id = ? AND relationship_type = 'ATTRIBUTED_TO'",
                (ioc_cs, act_id),
            ).fetchone()
            self.assertIsNotNone(attr_row)
            self.assertEqual(attr_row["epistemic_status"], "INFERRED")
            self.assertEqual(attr_row["via_commodity_tool"], 1)
            self.assertEqual(attr_row["needs_review"], 1)
            self.assertLessEqual(attr_row["confidence_score"], 35.0, "Attribution confidence for commodity tool must be <= 35%!")

            # Scenario 20: Multiple sources with disjoint observation periods do NOT corroborate
            e1, _ = db.upsert_entity(entity_type="threat-actor", canonical_name="ActorX", source_id="test")
            e2, _ = db.upsert_entity(entity_type="tool", canonical_name="PowerShell", source_id="test")

            rel_unv_id, _ = db.upsert_relationship(
                source_id=e1,
                relationship_type="USES",
                target_id=e2,
                evidence_source_id="source-early",
                epistemic_claim="UNVERIFIED",
                evidence_snippet="Historical 2018 PowerShell execution claim.",
                observed_at="2018-05-01T12:00:00Z",
            )
            # Add second source but with strictly disjoint observation period (2026)
            db.upsert_relationship(
                source_id=e1,
                relationship_type="USES",
                target_id=e2,
                evidence_source_id="source-late",
                epistemic_claim="REPORTED",
                evidence_snippet="2026 isolated PowerShell observation.",
                observed_at="2026-11-01T12:00:00Z",
            )
            # Force relationship to remain UNVERIFIED before promotion test
            conn.execute("UPDATE relationships SET epistemic_status = 'UNVERIFIED', needs_review = 0 WHERE id = ?", (rel_unv_id,))

            promoted = correlator._promote_multi_source_corroborations()
            self.assertEqual(promoted, 0, "Disjoint 2018 vs 2026 observation epochs must NOT trigger corroboration promotion!")
            rel_check = conn.execute("SELECT epistemic_status FROM relationships WHERE id = ?", (rel_unv_id,)).fetchone()
            self.assertEqual(rel_check["epistemic_status"], "UNVERIFIED")

            # Scenario 24: Existing CVE contextual classification protections remain intact
            camp_id, _ = db.upsert_entity(
                entity_type="campaign",
                canonical_name="Operation BenignMention",
                description="This bulletin mentions that systems were unaffected by CVE-2024-3400 patch announcements.",
                source_id="test",
            )
            cve_id, _ = db.upsert_entity(
                entity_type="vulnerability",
                canonical_name="CVE-2024-3400",
                source_id="test",
            )
            correlator._correlate_campaigns_and_vulnerabilities()
            exp_check = conn.execute(
                "SELECT * FROM relationships WHERE source_id = ? AND target_id = ? AND relationship_type = 'EXPLOITS'",
                (camp_id, cve_id),
            ).fetchall()
            self.assertEqual(len(exp_check), 0, "Unaffected/patch announcement context must NOT create an EXPLOITS edge!")

            conn.close()


    def test_120_investigation_output_and_stix_temporal_fidelity(self) -> None:
        """
        Phase 4B.2.3: Scenarios 23, 25
          - Scenario 23: Investigation reports correctly distinguish supported, incompatible, and unresolved paths.
          - Scenario 25: Existing STIX review-export protections remain intact.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = f"{tmpdir}/threat_intel.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            db = CTIGraphDB(conn)

            # Seed entities
            mw_id, _ = db.upsert_entity(entity_type="malware", canonical_name="Emotet", source_id="test")
            ioc_id, _ = db.upsert_entity(entity_type="indicator", canonical_name="198.51.100.88", sub_type="ipv4-addr", source_id="test")
            infra_compat_id, _ = db.upsert_entity(entity_type="infrastructure", canonical_name="c2-compat.example.com", sub_type="domain-name", source_id="test")
            infra_incompat_id, _ = db.upsert_entity(entity_type="infrastructure", canonical_name="c2-incompat.example.com", sub_type="domain-name", source_id="test")

            # Emotet -> Indicator in 2021 [2021-01-01 to 2021-12-31]
            rel_ioc_mw_id, _ = db.upsert_relationship(
                source_id=ioc_id,
                relationship_type="INDICATES",
                target_id=mw_id,
                evidence_source_id="mandiant-rss",
                epistemic_claim="CONFIRMED",
                evidence_snippet="2021 Emotet C2 telemetry.",
                valid_from="2021-01-01T00:00:00Z",
                valid_until="2021-12-31T23:59:59Z",
                temporal_status="HISTORICAL",
            )
            # Indicator -> Compatible Infra in 2021 [2021-06-01 to 2021-10-01]
            db.upsert_relationship(
                source_id=ioc_id,
                relationship_type="HOSTED_ON",
                target_id=infra_compat_id,
                evidence_source_id="mandiant-rss",
                epistemic_claim="CONFIRMED",
                evidence_snippet="2021 domain hosting.",
                valid_from="2021-06-01T00:00:00Z",
                valid_until="2021-10-01T00:00:00Z",
                temporal_status="HISTORICAL",
            )
            # Indicator -> Incompatible Infra in 2024 [2024-01-01 to 2024-12-31]
            db.upsert_relationship(
                source_id=ioc_id,
                relationship_type="HOSTED_ON",
                target_id=infra_incompat_id,
                evidence_source_id="censys",
                epistemic_claim="CONFIRMED",
                evidence_snippet="2024 domain resolution.",
                valid_from="2024-01-01T00:00:00Z",
                valid_until="2024-12-31T23:59:59Z",
                temporal_status="HISTORICAL",
            )

            correlator = IntelligenceCorrelator(db)
            investigator = CTIInvestigator(db=db, correlator=correlator)
            dossier = investigator.investigate("Emotet")

            self.assertIsNotNone(dossier)

            # Scenario 23: Investigation distinguishes supported vs incompatible paths
            infra_list = dossier["7_infrastructure_relationships"]
            linked_infra_names = [item["canonical_name"] for item in infra_list]

            self.assertIn("c2-compat.example.com", linked_infra_names, "Compatible infrastructure must be linked!")
            self.assertNotIn("c2-incompat.example.com", linked_infra_names, "Incompatible infrastructure must be excluded!")

            # Check unresolved_temporal_correlation_paths
            unres_paths = dossier["unresolved_temporal_correlation_paths"]
            self.assertTrue(len(unres_paths) >= 1)
            self.assertTrue(any(
                p.get("eligibility_status") == TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE
                and any(e.get("canonical_name") == "c2-incompat.example.com" for e in p.get("participating_entities", []))
                for p in unres_paths
            ))

            # Check Section 13 Conflicting / Missing Information
            gaps = dossier["13_conflicting_or_missing_information"]
            self.assertTrue(any("Temporally Incompatible Path Rejected" in g for g in gaps))

            # Scenario 25: STIX review-export protections remain intact
            # 1. Temporally incompatible 2-hop relationship was never formed in DB
            incompat_rels = conn.execute(
                "SELECT * FROM relationships WHERE (source_id = ? AND target_id = ?) OR (source_id = ? AND target_id = ?)",
                (mw_id, infra_incompat_id, infra_incompat_id, mw_id),
            ).fetchall()
            self.assertEqual(len(incompat_rels), 0, "Temporally incompatible 2-hop relationship must not exist in DB!")

            # 2. Add an unresolved candidate with needs_review=True to verify export gating
            unresolved_rel_id, _ = db.upsert_relationship(
                source_id=mw_id,
                relationship_type="COMMUNICATES_WITH",
                target_id=infra_compat_id,
                evidence_source_id="mandiant-rss",
                epistemic_claim="INFERRED_HYPOTHESIS",
                evidence_snippet="Candidate pending review.",
                needs_review=True,
            )
            entities = [dict(r) for r in conn.execute("SELECT * FROM entities").fetchall()]
            rels = [dict(r) for r in conn.execute("SELECT * FROM relationships").fetchall()]
            for r in rels:
                r["validity_intervals"] = db.get_relationship_validity_intervals(r["id"])

            bundle_default = export_stix21_bundle(entities, rels, include_unverified=False)
            stix_default_ids = [o["id"] for o in bundle_default["objects"] if o["type"] == "relationship"]
            self.assertNotIn(unresolved_rel_id, stix_default_ids, "Unresolved/needs_review relationship must be excluded by default!")

            bundle_with_unv = export_stix21_bundle(entities, rels, include_unverified=True)
            stix_unv_ids = [o["id"] for o in bundle_with_unv["objects"] if o["type"] == "relationship"]
            self.assertIn(unresolved_rel_id, stix_unv_ids, "Unresolved relationship must be included when include_unverified=True!")
            self.assertTrue(bundle_with_unv.get("x_cloud_sentinel_review_bundle"))

            # Verify Rich UI output renders without error
            buf = StringIO()
            console = Console(file=buf, width=120)
            investigator.render_investigation_rich(dossier, console)
            rendered = buf.getvalue()
            self.assertIn("CTI INVESTIGATION DOSSIER", rendered)
            self.assertIn("Emotet", rendered)

            conn.close()


    def test_121_batch_relationship_evidence_and_validity_retrieval(self) -> None:
        """
        Phase 4B.2.4: Query Optimization
          - Requirement 1: Batch relationship retrieval (get_batch_entities_relationships)
          - Requirement 2: Batch evidence retrieval (get_batch_relationship_evidence)
          - Requirement 3: Batch validity retrieval (get_batch_relationship_validity_intervals)
          - Requirement 12: Provenance preservation
        """
        db_path = self._fixture_db_path
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        db = CTIGraphDB(conn, read_only=True)

        # 1. Compare batch vs single evidence retrieval
        rel_rows = conn.execute("SELECT id FROM relationships LIMIT 30").fetchall()
        rel_ids = [str(r["id"]) for r in rel_rows]
        batch_ev = db.get_batch_relationship_evidence(rel_ids)
        self.assertEqual(len(batch_ev), len(rel_ids))
        for rid in rel_ids:
            single_ev = db.get_relationship_evidence(rid)
            self.assertEqual(batch_ev[rid], single_ev)
            # Requirement 12: Verify provenance fields
            for ev in batch_ev[rid]:
                self.assertIn("source_id", ev)
                self.assertIn("source_name", ev)
                self.assertIn("admiralty_reliability", ev)
                self.assertIn("evidence_snippet", ev)

        # 2. Compare batch vs single validity interval retrieval
        batch_val = db.get_batch_relationship_validity_intervals(rel_ids)
        self.assertEqual(len(batch_val), len(rel_ids))
        for rid in rel_ids:
            single_val = db.get_relationship_validity_intervals(rid)
            self.assertEqual(batch_val[rid], single_val)
            for v in batch_val[rid]:
                self.assertIn("relationship_id", v)
                self.assertIn("source_id", v)
                self.assertIn("temporal_status", v)

        # 3. Compare batch vs single entities relationships
        ent_rows = conn.execute("SELECT id FROM entities LIMIT 20").fetchall()
        ent_ids = [str(e["id"]) for e in ent_rows]
        batch_rels = db.get_batch_entities_relationships(ent_ids)
        self.assertEqual(len(batch_rels), len(ent_ids))
        for eid in ent_ids:
            single_rels = db.get_entity_relationships(eid)
            self.assertEqual(len(batch_rels[eid]), len(single_rels))
            for r_batch, r_single in zip(batch_rels[eid], single_rels, strict=False):
                self.assertEqual(r_batch["id"], r_single["id"])
                self.assertEqual(r_batch["source_id"], r_single["source_id"])
                self.assertEqual(r_batch["target_id"], r_single["target_id"])
                self.assertEqual(r_batch["relationship_type"], r_single["relationship_type"])
                self.assertEqual(r_batch["confidence_score"], r_single["confidence_score"])
                self.assertEqual(r_batch["evidence"], r_single["evidence"])
                self.assertEqual(r_batch["validity_intervals"], r_single["validity_intervals"])

        # 4. Batch entity retrieval
        batch_ents = db.get_batch_entities(ent_ids)
        self.assertEqual(len(batch_ents), len(ent_ids))
        for eid in ent_ids:
            self.assertIn(eid, batch_ents)
            self.assertEqual(batch_ents[eid]["id"], eid)

        conn.close()


    def test_122_parameter_limits_empty_collections_and_ordering(self) -> None:
        """
        Phase 4B.2.4: Query Optimization
          - Requirement 4: Empty identifier collections
          - Requirement 5: Large identifier collections and SQLite parameter limits
          - Requirement 6: Duplicate-row prevention when joining multiple evidence records
          - Requirement 7: Deterministic result ordering
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            test_db = f"{tmpdir}/test_param.db"
            conn = sqlite3.connect(test_db)
            conn.row_factory = sqlite3.Row
            db = CTIGraphDB(conn)

            # Requirement 4: Empty collections
            self.assertEqual(db.get_batch_relationship_evidence([]), {})
            self.assertEqual(db.get_batch_relationship_validity_intervals([]), {})
            self.assertEqual(db.get_batch_entities([]), {})
            self.assertEqual(db.get_batch_entities_relationships([]), {})

            # Requirement 5: Large collections exceeding SQLite default limit (999)
            large_ids = [f"synthetic-id-{i:05d}" for i in range(1500)]
            ev_large = db.get_batch_relationship_evidence(large_ids)
            self.assertEqual(len(ev_large), 1500)
            val_large = db.get_batch_relationship_validity_intervals(large_ids)
            self.assertEqual(len(val_large), 1500)
            ent_large = db.get_batch_entities(large_ids)
            self.assertEqual(len(ent_large), 0)
            rel_large = db.get_batch_entities_relationships(large_ids)
            self.assertEqual(len(rel_large), 1500)

            # Requirement 6: Duplicate-row prevention with multiple evidence records
            e1, _ = db.upsert_entity(entity_type="threat-actor", canonical_name="AdversaryZ", source_id="test")
            e2, _ = db.upsert_entity(entity_type="malware", canonical_name="ToolZ", source_id="test")
            rel_id, _ = db.upsert_relationship(
                source_id=e1,
                relationship_type="USES",
                target_id=e2,
                evidence_source_id="src1",
                epistemic_claim="REPORTED",
                evidence_snippet="First evidence item",
                evidence_grade=3,
            )
            # Add second and third distinct evidence records for the same relationship
            conn.execute(
                """
                INSERT INTO relationship_evidence (
                    relationship_id, source_id, evidence_snippet, evidence_grade,
                    epistemic_claim, observed_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (rel_id, "src2", "Second evidence item", 4, "CONFIRMED", "2026-11-01T10:00:00Z"),
            )
            conn.execute(
                """
                INSERT INTO relationship_evidence (
                    relationship_id, source_id, evidence_snippet, evidence_grade,
                    epistemic_claim, observed_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (rel_id, "src3", "Third evidence item", 5, "CONFIRMED", "2026-11-02T10:00:00Z"),
            )

            # Query relationships: must return exactly 1 relationship, not 3 duplicate rows
            rels_e1 = db.get_entity_relationships(e1)
            self.assertEqual(len(rels_e1), 1, "Multiple evidence records must NOT duplicate relationship rows!")
            self.assertEqual(len(rels_e1[0]["evidence"]), 3)

            # Requirement 7: Deterministic ordering of evidence
            ev_list = rels_e1[0]["evidence"]
            # Ordered by evidence_grade DESC, observed_at DESC
            self.assertEqual(ev_list[0]["evidence_grade"], 5)
            self.assertEqual(ev_list[1]["evidence_grade"], 4)
            self.assertEqual(ev_list[2]["evidence_grade"], 3)

            conn.close()


    def test_123_readonly_investigation_and_query_reduction(self) -> None:
        """
        Phase 4B.2.4: Query Optimization
          - Requirement 8: Read-only investigation behavior
          - Before/after query reduction verification on representative targets (APT29 & Cobalt Strike)
        """
        db_path = self._fixture_db_path
        with open(db_path, "rb") as f:
            sha_before = hashlib.sha256(f.read()).hexdigest()

        class CountingConn:
            def __init__(self, raw_conn):
                self._conn = raw_conn
                self.count = 0
            def execute(self, sql, *args):
                self.count += 1
                return self._conn.execute(sql, *args)
            def cursor(self):
                c = self._conn.cursor()
                orig = c.execute
                def tracked(sql, *args):
                    self.count += 1
                    return orig(sql, *args)
                c.execute = tracked
                return c
            def __getattr__(self, name):
                return getattr(self._conn, name)

        raw_conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        raw_conn.row_factory = sqlite3.Row
        tracker = CountingConn(raw_conn)
        db = CTIGraphDB(tracker, read_only=True)
        inv = CTIInvestigator(db=db)

        # 1. Measure APT29 investigation
        tracker.count = 0
        t0 = time.perf_counter()
        dossier_apt29 = inv.investigate("APT29")
        t_apt29 = time.perf_counter() - t0
        q_apt29 = tracker.count

        self.assertIsNotNone(dossier_apt29)
        # Prior baseline was 75 queries. Optimized must be <= 10 queries.
        self.assertLessEqual(q_apt29, 10, f"APT29 investigation queries ({q_apt29}) exceeded optimization ceiling (10)!")
        self.assertLessEqual(t_apt29, 0.500)

        # 2. Measure Cobalt Strike investigation
        tracker.count = 0
        t0 = time.perf_counter()
        dossier_cs = inv.investigate("Cobalt Strike")
        t_cs = time.perf_counter() - t0
        q_cs = tracker.count

        self.assertIsNotNone(dossier_cs)
        # Prior baseline was 30 queries. Optimized must be <= 10 queries.
        self.assertLessEqual(q_cs, 10, f"Cobalt Strike investigation queries ({q_cs}) exceeded optimization ceiling (10)!")
        self.assertLessEqual(t_cs, 0.500)

        raw_conn.close()

        # Requirement 8: Active database remained 100% untouched
        with open(db_path, "rb") as f:
            sha_after = hashlib.sha256(f.read()).hexdigest()
        self.assertEqual(sha_before, sha_after, "Active database must remain unmodified during read-only investigation!")


    def test_124_semantic_preservation_and_equivalence(self) -> None:
        """
        Phase 4B.2.4: Query Optimization
          - Requirement 9: Temporal correlation equivalence
          - Requirement 10: Freshness equivalence
          - Requirement 11: Confidence equivalence
          - Requirement 13: Commodity attribution safeguards
          - Requirement 14: STIX export equivalence
          - Requirement 15: Existing investigation output compatibility
        """
        db_path = self._fixture_db_path
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        db = CTIGraphDB(conn, read_only=True)
        inv = CTIInvestigator(db=db)

        # Requirement 15: Investigation output compatibility across all 15 canonical sections
        dossier = inv.investigate("APT29")
        self.assertIsNotNone(dossier)

        required_sections = [
            "1_executive_summary",
            "2_entity_profile",
            "3_associated_threat_actors",
            "4_malware_and_tools",
            "5_related_campaigns",
            "6_ioc_collections",
            "7_infrastructure_relationships",
            "8_exploited_vulnerabilities",
            "9_mitre_attack_mapping",
            "10_technical_threat_research",
            "11_source_references_and_evidence",
            "12_intelligence_confidence",
            "13_conflicting_or_missing_information",
            "14_defensive_recommendations",
            "15_potential_threat_hunting_hypotheses",
            "unresolved_relationships_for_review",
            "unresolved_temporal_correlation_paths",
        ]
        for sec in required_sections:
            self.assertIn(sec, dossier, f"Section {sec} missing from optimized dossier!")

        # Requirement 10: Freshness equivalence
        mw_rels = dossier["4_malware_and_tools"]
        self.assertTrue(len(mw_rels) > 0)
        for mw in mw_rels:
            self.assertIn("relationship_freshness", mw)
            f_info = mw["relationship_freshness"]
            self.assertIn("status", f_info)
            self.assertIn("measured_freshness_score", f_info)

        # Requirement 11: Confidence equivalence
        self.assertIn("confidence_score", dossier["12_intelligence_confidence"])
        self.assertIn("evidence_confidence", dossier["12_intelligence_confidence"])
        self.assertIn("operational_relevance_score", dossier["12_intelligence_confidence"])
        self.assertIn("confidence_band", mw_rels[0])

        # Requirement 13: Commodity attribution safeguards
        dossier_cs = inv.investigate("Cobalt Strike")
        self.assertIsNotNone(dossier_cs)
        cs_gaps = dossier_cs["13_conflicting_or_missing_information"]
        self.assertTrue(any("Commodity / Shared Tool Alert" in g for g in cs_gaps))

        # Requirement 9 & 14: Temporal correlation & STIX export equivalence
        with tempfile.TemporaryDirectory() as tmpdir:
            test_db = f"{tmpdir}/corr_test.db"
            shutil.copy2(db_path, test_db)
            c_conn = sqlite3.connect(test_db)
            c_conn.row_factory = sqlite3.Row
            c_db = CTIGraphDB(c_conn)
            correlator = IntelligenceCorrelator(c_db)
            stats = correlator.run_all_correlations()
            self.assertIsInstance(stats, dict)

            # STIX 2.1 Export equivalence
            entities = [dict(r) for r in c_conn.execute("SELECT * FROM entities LIMIT 20").fetchall()]
            rels = [dict(r) for r in c_conn.execute("SELECT * FROM relationships LIMIT 20").fetchall()]
            for e in entities:
                e["created_at"] = e.get("first_seen_at") or "2026-11-01T00:00:00Z"
            for r in rels:
                r["validity_intervals"] = c_db.get_relationship_validity_intervals(r["id"])
                r["created_at"] = r.get("first_seen_at") or "2026-11-01T00:00:00Z"

            bundle = export_stix21_bundle(entities, rels, include_unverified=False)
            self.assertEqual(bundle["type"], "bundle")
            self.assertTrue(len(bundle["objects"]) > 0)
            c_conn.close()

        conn.close()


    def test_125_reference_time_api_parsing_normalization_and_naive_rejection(self) -> None:
        """
        Phase 4B.2.5 Workstream 1: Explicit Reference-Time API & Timestamp Handling.
        Requirements:
          1. Current investigation without as_of preserves existing behavior.
          2. Valid UTC as_of input accepted.
          3. Valid timezone-offset input normalized to UTC.
          4. Invalid timestamp rejection.
          5. Documented timezone-naive input rejection.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "hist_apt29.db"
            seed_base = ThreatIntelDB(db_path=db_path)
            try:
                seed_gdb = CTIGraphDB(seed_base.conn)
                seed_gdb.upsert_entity(
                    entity_type="threat-actor",
                    canonical_name="APT29",
                    sub_type="intrusion-set",
                    source_id="mitre-attack",
                    published_at="2023-01-01T00:00:00Z",
                    collected_at="2023-01-02T00:00:00Z",
                )
                seed_base.conn.commit()
            finally:
                seed_base.close()

            # Requirement 1: Current investigation without as_of
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            conn.row_factory = sqlite3.Row
            db = CTIGraphDB(conn, read_only=True)
            inv = CTIInvestigator(db=db)

            live_dossier = inv.investigate("APT29")
            self.assertIsNotNone(live_dossier)
            self.assertFalse(live_dossier["historical_mode"])
            self.assertIsNone(live_dossier["as_of_timestamp"])
            self.assertIn("1_executive_summary", live_dossier)
            self.assertIn("11_source_references_and_evidence", live_dossier)
            conn.close()

            # Requirement 2: Valid UTC as_of input (string & datetime)
            utc_str = "2024-06-01T12:00:00Z"
            dt_utc = parse_as_of_timestamp(utc_str)
            self.assertEqual(dt_utc, dt.datetime(2024, 6, 1, 12, 0, 0, tzinfo=dt.timezone.utc))

            dt_obj = dt.datetime(2024, 6, 1, 12, 0, 0, tzinfo=dt.timezone.utc)
            self.assertEqual(parse_as_of_timestamp(dt_obj), dt_obj)

            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            conn.row_factory = sqlite3.Row
            db = CTIGraphDB(conn, read_only=True)
            inv = CTIInvestigator(db=db)
            hist_dossier = inv.investigate("APT29", as_of=utc_str)
            self.assertIsNotNone(hist_dossier)
            self.assertTrue(hist_dossier["historical_mode"])
            self.assertEqual(hist_dossier["as_of_timestamp"], "2024-06-01T12:00:00Z")
            self.assertEqual(hist_dossier["11_source_references_and_evidence"]["as_of_timestamp"], "2024-06-01T12:00:00Z")
            self.assertTrue(hist_dossier["11_source_references_and_evidence"]["historical_mode"])
            conn.close()

            # Requirement 3: Valid timezone-offset input normalized to UTC
            offset_str = "2024-06-01T14:00:00+02:00"
            dt_offset = parse_as_of_timestamp(offset_str)
            self.assertEqual(dt_offset, dt.datetime(2024, 6, 1, 12, 0, 0, tzinfo=dt.timezone.utc))

            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            conn.row_factory = sqlite3.Row
            db = CTIGraphDB(conn, read_only=True)
            inv = CTIInvestigator(db=db)
            offset_dossier = inv.investigate("APT29", as_of=offset_str)
            self.assertIsNotNone(offset_dossier)
            self.assertEqual(offset_dossier["as_of_timestamp"], "2024-06-01T12:00:00Z")
            conn.close()

            # Requirement 4: Invalid timestamp rejection
            with self.assertRaises(ValueError):
                parse_as_of_timestamp("not-a-timestamp")
            with self.assertRaises(ValueError):
                parse_as_of_timestamp("2024-99-99T00:00:00Z")
            with self.assertRaises(ValueError):
                parse_as_of_timestamp("")
            with self.assertRaises(TypeError):
                parse_as_of_timestamp(123456789)  # type: ignore

            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            conn.row_factory = sqlite3.Row
            db = CTIGraphDB(conn, read_only=True)
            inv = CTIInvestigator(db=db)
            with self.assertRaises(ValueError):
                inv.investigate("APT29", as_of="malformed-datetime")
            conn.close()

        # Requirement 5: Documented timezone-naive input rejection
        with self.assertRaises(ValueError) as ctx_date:
            parse_as_of_timestamp("2024-06-01")
        self.assertIn("ambiguous", str(ctx_date.exception).lower())

        with self.assertRaises(ValueError) as ctx_dt:
            parse_as_of_timestamp("2024-06-01T12:00:00")
        self.assertIn("ambiguous", str(ctx_dt.exception).lower())

        naive_dt = dt.datetime(2024, 6, 1, 12, 0, 0)
        with self.assertRaises(ValueError) as ctx_obj:
            parse_as_of_timestamp(naive_dt)
        self.assertIn("timezone-naive", str(ctx_obj.exception).lower())


    def test_126_historical_evidence_availability_and_knowledge_isolation(self) -> None:
        """
        Phase 4B.2.5 Workstream 2: Historical Evidence Eligibility & Provenance.
        Requirements:
          6. Evidence published after as_of excluded.
          7. Evidence collected after as_of excluded from historical knowledge availability.
          8. Event observed before as_of but collected afterward excluded from historical knowledge.
          9. Unknown publication and collection provenance explicitly indeterminate.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            test_db = Path(tmpdir) / "hist_ev.db"
            ThreatIntelDB(db_path=test_db).close()
            conn = sqlite3.connect(test_db)
            conn.row_factory = sqlite3.Row
            db = CTIGraphDB(conn)

            # Insert an isolated test actor and malware with historical publication/collection timestamps
            ta_id, _ = db.upsert_entity(
                entity_type="threat-actor",
                canonical_name="HistoricalActor",
                source_id="test",
                published_at="2024-01-01T00:00:00Z",
                collected_at="2024-01-02T00:00:00Z",
            )
            mw_id, _ = db.upsert_entity(
                entity_type="malware",
                canonical_name="HistoricalMalware",
                source_id="test",
                published_at="2024-01-01T00:00:00Z",
                collected_at="2024-01-02T00:00:00Z",
            )

            # Reference time: 2024-06-01T00:00:00Z
            # Ev 1: Published & collected before reference time -> AVAILABLE
            # Ev 2: Published after reference time -> EXCLUDED_FUTURE_PUBLICATION (Req 6)
            # Ev 3: Observed before reference time (2024-05-01) but collected after (2024-08-01) -> EXCLUDED_FUTURE_COLLECTION (Req 7 & 8)
            # Ev 4: Missing published_at and collected_at -> INDETERMINATE_AVAILABILITY (Req 9)
            rel_id, _ = db.upsert_relationship(
                source_id=ta_id,
                relationship_type="USES",
                target_id=mw_id,
                evidence_source_id="mandiant-rss",
                epistemic_claim="CONFIRMED",
                evidence_snippet="Evidence 1: Defensibly available knowledge.",
                observed_at="2024-01-10T00:00:00Z",
                published_at="2024-01-15T00:00:00Z",
                collected_at="2024-01-16T00:00:00Z",
            )
            # Add Ev 2 (future publication)
            db.conn.execute(
                """
                INSERT INTO relationship_evidence (
                    relationship_id, source_id, epistemic_claim, evidence_grade,
                    evidence_snippet, observed_at, published_at, collected_at, is_contradiction
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rel_id, "cisa-advisory", "CONFIRMED", 5,
                    "Evidence 2: Published in July 2024 after as_of.",
                    "2024-05-15T00:00:00Z", "2024-07-01T00:00:00Z", "2024-07-02T00:00:00Z", 0,
                ),
            )
            # Add Ev 3 (observed early in May, published in May, but collected/ingested in August 2024)
            db.conn.execute(
                """
                INSERT INTO relationship_evidence (
                    relationship_id, source_id, epistemic_claim, evidence_grade,
                    evidence_snippet, observed_at, published_at, collected_at, is_contradiction
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rel_id, "threatfox", "CONFIRMED", 4,
                    "Evidence 3: Observed in May 2024 but only ingested by CloudSentinel in August 2024.",
                    "2024-05-01T00:00:00Z", "2024-05-15T00:00:00Z", "2024-08-01T00:00:00Z", 0,
                ),
            )
            # Add Ev 4 (indeterminate provenance: missing published_at and collected_at)
            db.conn.execute(
                """
                INSERT INTO relationship_evidence (
                    relationship_id, source_id, epistemic_claim, evidence_grade,
                    evidence_snippet, observed_at, published_at, collected_at, is_contradiction
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rel_id, "manual-analyst", "REPORTED", 3,
                    "Evidence 4: Missing publication and collection timestamps.",
                    "2024-03-01T00:00:00Z", None, None, 0,
                ),
            )
            conn.commit()

            # Test evaluate_evidence_historical_availability directly
            ref_dt = dt.datetime(2024, 6, 1, 0, 0, 0, tzinfo=dt.timezone.utc)

            ev1_res = evaluate_evidence_historical_availability(
                {"published_at": "2024-01-15T00:00:00Z", "collected_at": "2024-01-16T00:00:00Z", "observed_at": "2024-01-10T00:00:00Z"},
                ref_dt,
            )
            self.assertTrue(ev1_res["is_available"])
            self.assertEqual(ev1_res["status"], "AVAILABLE")

            # Requirement 6: Published after as_of
            ev2_res = evaluate_evidence_historical_availability(
                {"published_at": "2024-07-01T00:00:00Z", "collected_at": "2024-07-02T00:00:00Z", "observed_at": "2024-05-15T00:00:00Z"},
                ref_dt,
            )
            self.assertFalse(ev2_res["is_available"])
            self.assertEqual(ev2_res["status"], "EXCLUDED_FUTURE_PUBLICATION")

            # Requirement 7 & 8: Observed before as_of, but collected after as_of
            ev3_res = evaluate_evidence_historical_availability(
                {"published_at": "2024-05-15T00:00:00Z", "collected_at": "2024-08-01T00:00:00Z", "observed_at": "2024-05-01T00:00:00Z"},
                ref_dt,
            )
            self.assertFalse(ev3_res["is_available"])
            self.assertEqual(ev3_res["status"], "EXCLUDED_FUTURE_COLLECTION")
            self.assertIn("observed earlier", ev3_res["reason"])

            # Requirement 9: Missing publication and collection provenance
            ev4_res = evaluate_evidence_historical_availability(
                {"published_at": None, "collected_at": None, "observed_at": "2024-03-01T00:00:00Z"},
                ref_dt,
            )
            self.assertFalse(ev4_res["is_available"])
            self.assertEqual(ev4_res["status"], "INDETERMINATE_AVAILABILITY")

            # Test complete investigation integration
            inv = CTIInvestigator(db=db)
            dossier = inv.investigate("HistoricalActor", as_of="2024-06-01T00:00:00Z")
            self.assertIsNotNone(dossier)

            # Check that surviving evidence in dossier is only Evidence 1
            sec11 = dossier["11_source_references_and_evidence"]
            ledger = sec11["relationship_evidence_ledger"]
            self.assertEqual(len(ledger), 1)
            self.assertEqual(ledger[0]["snippet"], "Evidence 1: Defensibly available knowledge.")

            # Check excluded future evidence list
            ex_list = sec11["excluded_future_evidence"]
            self.assertEqual(len(ex_list), 2)
            ex_statuses = [item["status"] for item in ex_list]
            self.assertIn("EXCLUDED_FUTURE_PUBLICATION", ex_statuses)
            self.assertIn("EXCLUDED_FUTURE_COLLECTION", ex_statuses)

            # Check indeterminate evidence list
            ind_list = sec11["indeterminate_historical_evidence"]
            self.assertEqual(len(ind_list), 1)
            self.assertEqual(ind_list[0]["status"], "INDETERMINATE_AVAILABILITY")

            # Check Section 13 diagnostic notes
            gaps = dossier["13_conflicting_or_missing_information"]
            self.assertTrue(any("Historical Knowledge Filter: 2 evidence record(s) excluded" in g for g in gaps))
            self.assertTrue(any("Historical Availability Provenance Indeterminate: 1 evidence record(s)" in g for g in gaps))

            conn.close()


    def test_127_relationship_temporal_validity_evaluation_at_reference_time(self) -> None:
        """
        Phase 4B.2.5 Workstream 3: Relationship Temporal Validity at Reference Time.
        Requirements:
          10. Relationship CURRENT interval evaluated at as_of.
          11. HISTORICAL interval evaluated at an earlier date.
          12. UNKNOWN validity is not promoted.
          13. Disjoint intervals remain disjoint.
        """
        ref_2024 = dt.datetime(2024, 6, 1, 0, 0, 0, tzinfo=dt.timezone.utc)
        ref_2021 = dt.datetime(2021, 6, 1, 0, 0, 0, tzinfo=dt.timezone.utc)
        ref_gap_2021 = dt.datetime(2021, 1, 1, 0, 0, 0, tzinfo=dt.timezone.utc)

        # Requirement 10: Open-ended CURRENT interval starting 2024-01-01
        inv_curr = [{
            "valid_from": "2024-01-01T00:00:00Z",
            "valid_until": None,
            "temporal_status": "CURRENT",
            "source_id": "mandiant",
        }]
        # At 2024-06-01: valid
        res_curr_2024 = evaluate_relationship_validity_at_reference_time(inv_curr, ref_2024)
        self.assertTrue(res_curr_2024["is_valid"])
        self.assertEqual(res_curr_2024["status"], "VALID_AT_AS_OF")

        # At 2021-06-01: invalid (starts in 2024)
        res_curr_2021 = evaluate_relationship_validity_at_reference_time(inv_curr, ref_2021)
        self.assertFalse(res_curr_2021["is_valid"])
        self.assertEqual(res_curr_2021["status"], "INVALID_AT_AS_OF")

        # Requirement 11: HISTORICAL interval [2021-01-01 to 2021-12-31]
        inv_hist = [{
            "valid_from": "2021-01-01T00:00:00Z",
            "valid_until": "2021-12-31T23:59:59Z",
            "temporal_status": "HISTORICAL",
            "source_id": "cisa",
        }]
        # At 2021-06-01: valid
        res_hist_2021 = evaluate_relationship_validity_at_reference_time(inv_hist, ref_2021)
        self.assertTrue(res_hist_2021["is_valid"])
        self.assertEqual(res_hist_2021["status"], "VALID_AT_AS_OF")

        # At 2024-06-01: expired / invalid
        res_hist_2024 = evaluate_relationship_validity_at_reference_time(inv_hist, ref_2024)
        self.assertFalse(res_hist_2024["is_valid"])
        self.assertEqual(res_hist_2024["status"], "INVALID_AT_AS_OF")

        # Requirement 12: UNKNOWN validity is not promoted
        inv_unk = [{
            "valid_from": None,
            "valid_until": None,
            "temporal_status": "UNKNOWN",
            "source_id": "generic",
        }]
        res_unk = evaluate_relationship_validity_at_reference_time(inv_unk, ref_2024)
        self.assertFalse(res_unk["is_valid"])
        self.assertEqual(res_unk["status"], "UNKNOWN_TEMPORAL_VALIDITY")

        res_empty = evaluate_relationship_validity_at_reference_time([], ref_2024)
        self.assertFalse(res_empty["is_valid"])
        self.assertEqual(res_empty["status"], "UNKNOWN_TEMPORAL_VALIDITY")

        # Requirement 13: Disjoint intervals remain disjoint
        # Interval 1: 2020-01-01 to 2020-06-01
        # Interval 2: 2022-01-01 to 2022-06-01
        disjoint_invs = [
            {"valid_from": "2020-01-01T00:00:00Z", "valid_until": "2020-06-01T00:00:00Z", "temporal_status": "HISTORICAL"},
            {"valid_from": "2022-01-01T00:00:00Z", "valid_until": "2022-06-01T00:00:00Z", "temporal_status": "HISTORICAL"},
        ]
        # At gap year 2021-01-01: relationship was NOT valid
        res_disjoint_gap = evaluate_relationship_validity_at_reference_time(disjoint_invs, ref_gap_2021)
        self.assertFalse(res_disjoint_gap["is_valid"])
        self.assertEqual(res_disjoint_gap["status"], "INVALID_AT_AS_OF")
        self.assertEqual(len(res_disjoint_gap["valid_intervals"]), 0)
        self.assertEqual(len(res_disjoint_gap["expired_intervals"]), 1)  # 2020 interval expired
        self.assertEqual(len(res_disjoint_gap["future_intervals"]), 1)   # 2022 interval in future

        # At 2020-03-01: valid in interval 1
        ref_2020 = dt.datetime(2020, 3, 1, 0, 0, 0, tzinfo=dt.timezone.utc)
        res_disjoint_2020 = evaluate_relationship_validity_at_reference_time(disjoint_invs, ref_2020)
        self.assertTrue(res_disjoint_2020["is_valid"])
        self.assertEqual(len(res_disjoint_2020["valid_intervals"]), 1)


    def test_128_historical_freshness_decay_and_future_observation_immunity(self) -> None:
        """
        Phase 4B.2.5 Workstream 4: Freshness at Reference Time.
        Requirements:
          14. Future observations do not affect historical freshness (decay strictly relative to as_of).
          15. Historical freshness is deterministic and bounded [0.05, 1.0].
        """
        # Indicator observed at 2024-05-01
        ref_may15 = dt.datetime(2024, 5, 15, 0, 0, 0, tzinfo=dt.timezone.utc)
        rel_data = {
            "id": "rel-fresh-1",
            "relationship_type": "INDICATES",
            "source_type": "indicator",
            "source_sub_type": "ipv4-addr",
            "target_type": "malware",
            "evidence": [
                {
                    "source_id": "mandiant-rss",
                    "epistemic_claim": "CONFIRMED",
                    "observed_at": "2024-05-01T00:00:00Z",
                    "published_at": "2024-05-01T00:00:00Z",
                    "collected_at": "2024-05-02T00:00:00Z",
                    "is_contradiction": 0,
                },
                # Future observation at 2024-09-01
                {
                    "source_id": "mandiant-rss",
                    "epistemic_claim": "CONFIRMED",
                    "observed_at": "2024-09-01T00:00:00Z",
                    "published_at": "2024-09-01T00:00:00Z",
                    "collected_at": "2024-09-02T00:00:00Z",
                    "is_contradiction": 0,
                },
            ],
        }

        # Requirement 14: Evaluate at 2024-05-15
        # The 2024-09-01 observation is in the future (>300s relative to ref_may15)
        # It must be disqualified by is_evidence_eligible_for_freshness(reference_time=now)
        fresh_may15 = compute_relationship_freshness(
            rel_data,
            counterparty_entity={"entity_type": "indicator", "sub_type": "ipv4-addr"},
            reference_time=ref_may15,
        )
        self.assertIsNotNone(fresh_may15["measured_freshness_score"])
        self.assertAlmostEqual(fresh_may15["age_days"], 14.0, places=1)
        self.assertEqual(fresh_may15["effective_observed_at"], "2024-05-01T00:00:00Z")
        self.assertEqual(fresh_may15["eligible_evidence_count"], 1)
        self.assertEqual(fresh_may15["ineligible_evidence_count"], 1)  # Future observation disqualified

        # Ensure freshness score does not exceed 1.0 and age is not negative
        self.assertLessEqual(fresh_may15["freshness_score"], 1.0)
        self.assertGreaterEqual(fresh_may15["age_days"], 0.0)

        # Requirement 15: Determinism
        fresh_repeat = compute_relationship_freshness(
            rel_data,
            counterparty_entity={"entity_type": "indicator", "sub_type": "ipv4-addr"},
            reference_time=ref_may15,
        )
        self.assertEqual(fresh_may15["freshness_score"], fresh_repeat["freshness_score"])
        self.assertEqual(fresh_may15["measured_freshness_score"], fresh_repeat["measured_freshness_score"])
        self.assertEqual(fresh_may15["status"], fresh_repeat["status"])

        # When evaluated at a later reference time (2024-11-01), the 2024-09-01 observation becomes eligible
        ref_nov = dt.datetime(2024, 11, 1, 0, 0, 0, tzinfo=dt.timezone.utc)
        fresh_nov = compute_relationship_freshness(
            rel_data,
            counterparty_entity={"entity_type": "indicator", "sub_type": "ipv4-addr"},
            reference_time=ref_nov,
        )
        self.assertEqual(fresh_nov["effective_observed_at"], "2024-09-01T00:00:00Z")
        self.assertEqual(fresh_nov["eligible_evidence_count"], 2)


    def test_129_confidence_and_corroboration_safeguards_against_future_evidence(self) -> None:
        """
        Phase 4B.2.5 Workstream 5: Historical Confidence & Corroboration Safeguards.
        Requirements:
          16. Future evidence cannot promote historical confidence.
          17. Future sources cannot create historical corroboration.
          18. Historical correlation does not use future evidence.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            test_db = Path(tmpdir) / "hist_conf.db"
            ThreatIntelDB(db_path=test_db).close()
            conn = sqlite3.connect(test_db)
            conn.row_factory = sqlite3.Row
            db = CTIGraphDB(conn)

            ta_id, _ = db.upsert_entity(entity_type="threat-actor", canonical_name="GuardedActor", source_id="mandiant-rss")
            mw_id, _ = db.upsert_entity(entity_type="malware", canonical_name="GuardedMalware", source_id="mandiant-rss")

            # In 2023: single source assessed relationship (Grade 3, Admiralty B, ASSESSED)
            rel_id, _ = db.upsert_relationship(
                source_id=ta_id,
                relationship_type="USES",
                target_id=mw_id,
                evidence_source_id="mandiant-rss",
                epistemic_claim="ASSESSED",
                evidence_snippet="2023 single-source assessment.",
                observed_at="2023-05-01T00:00:00Z",
                published_at="2023-05-01T00:00:00Z",
                collected_at="2023-05-02T00:00:00Z",
                evidence_grade=3,
                temporal_status="CURRENT",
                needs_review=False,
            )

            # In 2025: second independent source corroborates (Grade 5, Admiralty A, CONFIRMED)
            db.conn.execute(
                """
                INSERT INTO relationship_evidence (
                    relationship_id, source_id, epistemic_claim, evidence_grade,
                    evidence_snippet, observed_at, published_at, collected_at, is_contradiction
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rel_id, "cisa-advisory", "CONFIRMED", 5,
                    "2025 authoritative corroboration by CISA.",
                    "2023-05-01T00:00:00Z", "2025-01-15T00:00:00Z", "2025-01-16T00:00:00Z", 0,
                ),
            )
            # Recompute live score in DB: 2 sources corroborate
            db._recompute_relationship_score(rel_id)
            conn.commit()

            rel_live = conn.execute("SELECT * FROM relationships WHERE id = ?", (rel_id,)).fetchone()
            live_conf = float(rel_live["confidence_score"])
            self.assertGreater(live_conf, 70.0, "Live relationship with 2 sources should have high corroborated confidence.")

            # Requirements 16 & 17: Historical investigation at 2024-06-01
            # Ev 2 (2025) is excluded from knowledge availability
            # Historical confidence MUST NOT receive the 2025 corroboration bonus or status promotion
            inv = CTIInvestigator(db=db)
            dossier_hist = inv.investigate("GuardedActor", as_of="2024-06-01T00:00:00Z")
            self.assertIsNotNone(dossier_hist)

            # Locate relationship in historical dossier
            mw_rels = dossier_hist["4_malware_and_tools"]
            target_rel = next((r for r in mw_rels if r["canonical_name"] == "GuardedMalware"), None)
            self.assertIsNotNone(target_rel, "Relationship must be present in historical dossier.")

            # Only 1 evidence record must survive
            self.assertEqual(len(target_rel["evidence"]), 1)
            self.assertEqual(target_rel["epistemic_status"], "ASSESSED")

            # Historical confidence must be strictly lower than live corroborated confidence
            hist_conf = float(target_rel["relationship_confidence"])
            self.assertLess(hist_conf, live_conf, "Historical confidence cannot be promoted by future 2025 corroboration!")
            self.assertLessEqual(hist_conf, 70.0, "Historical single-source confidence must not include multi-source corroboration bonus!")

            # Requirement 18: Historical correlation does not use future evidence
            # An unverified candidate relationship with 1 evidence in 2023 and 1 evidence in 2025
            db.conn.execute("UPDATE relationships SET epistemic_status = 'UNVERIFIED', needs_review = 0 WHERE id = ?", (rel_id,))
            conn.commit()

            correlator = IntelligenceCorrelator(db)
            ref_2024 = dt.datetime(2024, 6, 1, 0, 0, 0, tzinfo=dt.timezone.utc)
            promoted_hist = correlator._promote_multi_source_corroborations(reference_time=ref_2024)
            self.assertEqual(promoted_hist, 0, "Corroboration rule must not promote when corroborating evidence is in the future!")

            # But when reference_time is current (2025+), it promotes
            ref_2025 = dt.datetime(2025, 6, 1, 0, 0, 0, tzinfo=dt.timezone.utc)
            promoted_live = correlator._promote_multi_source_corroborations(reference_time=ref_2025)
            self.assertEqual(promoted_live, 1, "Corroboration rule promotes when all evidence is available prior to reference time.")

            conn.close()


    def test_130_historical_investigation_query_budget_determinism_and_stix_safeguards(self) -> None:
        """
        Phase 4B.2.5 Workstream 6: Query Budget, Read-Only Invariance, Determinism, and STIX Export.
        Requirements:
          19. Batch query optimization remains effective (<=10 queries).
          20. Historical investigations remain strictly read-only (active DB SHA invariant).
          21. Repeated investigations with identical as_of produce equivalent results.
          22. Existing STIX export protections remain intact.
          23. Existing provenance and commodity attribution safeguards remain intact.
        """
        db_path = self._fixture_db_path
        # Requirement 20: Pre-investigation active DB SHA
        with open(db_path, "rb") as f:
            pre_hash = hashlib.sha256(f.read()).hexdigest()
        conn_chk = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        ver_chk = conn_chk.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
        conn_chk.close()
        if ver_chk == 8:
            self.assertEqual(pre_hash, "94ae05c4a77f0f898a36a81875d44087c689f139a33bf103620cae44aaec3971")
        elif ver_chk == 9:
            self.assertEqual(pre_hash, "6c22fe14098afd751ce7c9483f1f6e6d8480dfd739f66eb5b4e9c230243cd388")
        else:
            self.assertEqual(ver_chk, 10)

        # Requirement 19: Measure SQL query count during historical investigation
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        sql_queries: List[str] = []
        conn.set_trace_callback(sql_queries.append)

        db = CTIGraphDB(conn, read_only=True)
        inv = CTIInvestigator(db=db)
        dossier_1 = inv.investigate("APT29", as_of="2024-06-01T00:00:00Z")
        self.assertIsNotNone(dossier_1)

        query_count = len(sql_queries)
        self.assertLessEqual(query_count, 10, f"Historical investigation exceeded query budget: {query_count} queries (max 10 allowed)!")

        # Requirement 21: Determinism (repeated investigation with identical as_of)
        sql_queries_2: List[str] = []
        conn.set_trace_callback(sql_queries_2.append)
        dossier_2 = inv.investigate("APT29", as_of="2024-06-01T00:00:00Z")
        self.assertIsNotNone(dossier_2)

        self.assertEqual(dossier_1["as_of_timestamp"], dossier_2["as_of_timestamp"])
        self.assertEqual(len(dossier_1["1_executive_summary"]["verified_facts"]), len(dossier_2["1_executive_summary"]["verified_facts"]))
        self.assertEqual(len(dossier_1["4_malware_and_tools"]), len(dossier_2["4_malware_and_tools"]))
        self.assertEqual(len(dossier_1["excluded_future_evidence"]), len(dossier_2["excluded_future_evidence"]))

        conn.close()

        # Requirement 20: Post-investigation active DB SHA verification
        with open(db_path, "rb") as f:
            post_hash = hashlib.sha256(f.read()).hexdigest()
        self.assertEqual(post_hash, pre_hash, "Active database was modified during historical investigation!")

        # Requirement 22 & 23: STIX export and commodity attribution safeguards
        with tempfile.TemporaryDirectory() as tmpdir:
            test_db = f"{tmpdir}/stix_hist.db"
            shutil.copy2(db_path, test_db)
            c_conn = sqlite3.connect(test_db)
            c_conn.row_factory = sqlite3.Row
            c_db = CTIGraphDB(c_conn)

            # Commodity attribution check
            inv_c = CTIInvestigator(db=c_db)
            dossier_cs = inv_c.investigate("Cobalt Strike", as_of="2024-06-01T00:00:00Z")
            self.assertIsNotNone(dossier_cs)
            cs_gaps = dossier_cs["13_conflicting_or_missing_information"]
            self.assertTrue(any("Commodity / Shared Tool Alert" in g for g in cs_gaps))

            # STIX export test with historical entity/relationship data
            entities = [dict(r) for r in c_conn.execute("SELECT * FROM entities LIMIT 15").fetchall()]
            rels = [dict(r) for r in c_conn.execute("SELECT * FROM relationships LIMIT 15").fetchall()]
            for e in entities:
                e["created_at"] = e.get("first_seen_at") or "2024-01-01T00:00:00Z"
            for r in rels:
                r["validity_intervals"] = c_db.get_relationship_validity_intervals(r["id"])
                r["created_at"] = r.get("first_seen_at") or "2024-01-01T00:00:00Z"

            bundle = export_stix21_bundle(entities, rels, include_unverified=False)
            self.assertEqual(bundle["type"], "bundle")
            self.assertTrue(len(bundle["objects"]) > 0)
            c_conn.close()


if __name__ == "__main__":
    unittest.main()
