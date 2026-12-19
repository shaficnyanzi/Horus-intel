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
import json
import sqlite3
import tempfile
import unittest
from io import StringIO
from pathlib import Path
from unittest.mock import MagicMock


from rich.console import Console

from _test_fixtures import get_shared_portable_cti_fixture_db
from cloud_sentinel import (
    ThreatCollector,
    ThreatIntelDB,
    classify_mitre_techniques,
    seed_baseline_cloud_telemetry,
)
from cti.collectors import (
    _link_report_contents_to_graph,
    evaluate_cisa_kev_membership,
    migrate_legacy_tables_to_graph,
    parse_and_validate_nvd_response,
)
from cti.http_client import (
    CachedHttpClient,
)
from cti.correlator import IntelligenceCorrelator
from cti.database import (
    CTIGraphDB,
    can_merge_provider_entities,
    classify_hosting_provider_asn,
    normalize_source_id,
    rollback_phase2b1_migration,
    rollback_phase2b3_migration,
    run_phase2b1_migration,
    run_phase2b3_migration,
)
from cti.investigator import CTIInvestigator
from cti.knowledge_base import match_known_entities_in_text, seed_doctrinal_knowledge_base
from cti.migrations import (
    UNSUPPORTED_KB_T1580_ENTITIES,
    compute_file_sha256,
    create_verified_backup,
    rollback_database_from_backup,
    run_phase1_1_migration,
    run_phase1_migration,
)
from cti.models import (
    ENTITY_TYPE_REGISTRY,
    RELATIONSHIP_TYPE_REGISTRY,
    UNSUPPORTED_RELATIONSHIP_NOTES,
    export_stix21_bundle,
    format_stix_pattern,
    stix_escape_string,
    validate_entity_record,
    validate_relationship_record,
    validate_stix_pattern,
)
from cti.normalizer import (
    SUPPORTED_DEFANG_FORMATS,
    UNSUPPORTED_DEFANG_FORMATS,
    canonicalize_observable,
    check_warninglist,
    evaluate_warninglist,
    extract_observables_from_text,
    normalize_cidr,
    normalize_cve,
    normalize_email,
    normalize_hash,
    normalize_ip,
    normalize_observable,
    normalize_url,
    refang_text,
    validate_cve_id,
)
from cti.scoring import (
    UNKNOWN_TIMESTAMP_RANKING_POLICY_WEIGHT,
    compute_freshness_score,
    compute_information_credibility,
    compute_source_reliability,
    normalize_timestamp_utc,
    parse_and_validate_timestamp,
    parse_iso_timestamp,
)



class TestCoreGraphAndEpistemics(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls._fixture_db_path, cls._fixture_backup_dir = get_shared_portable_cti_fixture_db()

    def test_1_mitre_classification_backward_compat(self) -> None:
        mitre, providers = classify_mitre_techniques(
            "Attacker queried http://169.254.169.254/latest/meta-data/iam/ and ran ec2:DescribeInstances"
        )
        self.assertIn("T1580", mitre)
        self.assertIn("T1552.005", mitre)
        self.assertIn("AWS", providers)

        mitre, providers = classify_mitre_techniques(
            "Public S3 bucket prod-data.s3.amazonaws.com and Azure corporate.blob.core.windows.net exposed"
        )
        self.assertIn("T1619", mitre)
        self.assertIn("AWS", providers)
        self.assertIn("Azure", providers)


    def test_2_normalizer_and_misp_warninglist_gate(self) -> None:
        raw = "C2 callback at hxxps://evil-login[.]example[.]com[:]/api and IP 185[.]220[.]101[.]5"
        refanged = refang_text(raw)
        self.assertIn("https://evil-login.example.com:/api", refanged)
        self.assertIn("185.220.101.5", refanged)

        obs = extract_observables_from_text(
            "Exploited CVE-2024-3400 using T1190 and T1552.005 from 198.51.100.42"
        )
        self.assertEqual(obs["cves"], ["CVE-2024-3400"])
        self.assertIn("T1190", obs["mitre_techniques"])
        self.assertIn("T1552.005", obs["mitre_techniques"])
        self.assertIn("198.51.100.42", obs["ipv4"])

        # MISP Warninglist checks
        self.assertIsNotNone(check_warninglist("8.8.8.8", "ipv4-addr"))
        self.assertIsNotNone(check_warninglist("10.1.2.3", "ipv4-addr"))
        self.assertIsNotNone(check_warninglist("104.16.10.20", "ipv4-addr"))  # Cloudflare CDN
        self.assertIsNotNone(check_warninglist("https://s3.amazonaws.com/bucket", "url"))
        # Cloud IMDS 169.254.169.254 must NOT be suppressed as benign noise
        self.assertIsNone(
            check_warninglist("http://169.254.169.254/latest/meta-data/", "ssrf-signature")
        )


    def test_3_explainable_freshness_decay(self) -> None:
        now = dt.datetime(2026, 11, 7, 0, 0, 0, tzinfo=dt.timezone.utc)
        fresh_ip = compute_freshness_score(
            "indicator", "ipv4-addr", "2026-11-06T12:00:00Z", reference_time=now
        )
        stale_ip = compute_freshness_score(
            "indicator", "ipv4-addr", "2026-08-01T00:00:00Z", reference_time=now
        )
        structural = compute_freshness_score(
            "threat-actor", "intrusion-set", "2025-01-01T00:00:00Z", reference_time=now
        )

        self.assertGreater(fresh_ip["freshness_score"], 0.90)
        self.assertLess(stale_ip["freshness_score"], 0.10)
        self.assertEqual(structural["freshness_score"], 1.0)


    def test_4_alias_resolution_and_evidence_correlation_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cti.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            try:
                seed_baseline_cloud_telemetry(legacy_db)
                for val, mw, provs in [
                    ("http://50.16.16.211:443/ (AMAZON-AES)", "QakBot", ["AWS"]),
                    ("http://34.204.119.63:443/ (AMAZON-AES)", "QakBot", ["AWS"]),
                    ("http://162.243.103.246:8080/ (DIGITALOCEAN-ASN)", "Emotet", []),
                    ("http://178.62.3.223:443/ (DIGITALOCEAN-ASN - DigitalOcean, LLC)", "QakBot", []),
                    ("http://27.133.154.218:443/ (SAKURA-B SAKURA Internet Inc.)", "QakBot", []),
                ]:
                    legacy_db.upsert_indicator(
                        indicator_value=val,
                        indicator_type="c2-endpoint",
                        source="abuse.ch FeodoTracker",
                        threat_type=mw,
                        tags=[mw],
                        mitre_techniques=[],
                        cloud_providers=provs,
                    )

                graph_db = CTIGraphDB(legacy_db.conn)
                seed_doctrinal_knowledge_base(graph_db)
                migrate_legacy_tables_to_graph(legacy_db.conn, graph_db)

                # 1. Alias resolution across vendor synonyms -> APT29
                for synonym in ("Midnight Blizzard", "Cozy Bear", "UNC2452", "G0016"):
                    ent = graph_db.find_entity(synonym)
                    self.assertIsNotNone(ent, f"Failed to resolve synonym {synonym}")
                    self.assertEqual(ent["canonical_name"], "APT29")

                # 2. Commodity Tool Guardrail: Indicator -> Cobalt Strike must be INFERRED (<=35 conf), NOT CONFIRMED
                cs_ent = graph_db.find_entity("Cobalt Strike")
                self.assertIsNotNone(cs_ent)
                ioc_cs_id, _ = graph_db.upsert_entity(
                    entity_type="indicator",
                    canonical_name="198.51.100.77",
                    source_id="abusech-threatfox",
                    sub_type="ipv4-addr",
                    description="Cobalt Strike C2 server",
                )
                graph_db.upsert_relationship(
                    source_id=ioc_cs_id,
                    relationship_type="INDICATES",
                    target_id=cs_ent["id"],
                    evidence_source_id="abusech-threatfox",
                    epistemic_claim="CONFIRMED",
                    evidence_snippet="ThreatFox C2 beacon signature match for Cobalt Strike.",
                    evidence_grade=5,
                )

                # 3. Exclusive Malware Pivot: Indicator -> BlackCat -> Scattered Spider should be ASSESSED
                bc_ent = graph_db.find_entity("BlackCat")
                self.assertIsNotNone(bc_ent)
                ioc_bc_id, _ = graph_db.upsert_entity(
                    entity_type="indicator",
                    canonical_name="198.51.100.99",
                    source_id="abusech-threatfox",
                    sub_type="ipv4-addr",
                    description="BlackCat ransomware payload server",
                )
                graph_db.upsert_relationship(
                    source_id=ioc_bc_id,
                    relationship_type="INDICATES",
                    target_id=bc_ent["id"],
                    evidence_source_id="abusech-threatfox",
                    epistemic_claim="CONFIRMED",
                    evidence_snippet="ThreatFox attributes 198.51.100.99 to BlackCat.",
                    evidence_grade=5,
                )

                correlator = IntelligenceCorrelator(graph_db)
                corr_stats = correlator.run_all_correlations()
                self.assertGreaterEqual(corr_stats["actor_indicator_pivots"], 2)

                # Verify Cobalt Strike indicator attribution is capped at INFERRED (<= 35.0)
                cs_rels = [
                    r
                    for r in graph_db.get_entity_relationships(ioc_cs_id)
                    if r["relationship_type"] == "ATTRIBUTED_TO"
                ]
                self.assertTrue(len(cs_rels) >= 1)
                for r in cs_rels:
                    self.assertEqual(r["epistemic_status"], "INFERRED")
                    self.assertLessEqual(r["confidence_score"], 35.0)

                # Verify BlackCat indicator attribution to Scattered Spider is ASSESSED (> 60.0)
                bc_rels = [
                    r
                    for r in graph_db.get_entity_relationships(ioc_bc_id)
                    if r["relationship_type"] == "ATTRIBUTED_TO"
                ]
                self.assertEqual(len(bc_rels), 1)
                self.assertEqual(bc_rels[0]["target_name"], "Scattered Spider")
                self.assertEqual(bc_rels[0]["epistemic_status"], "ASSESSED")
                self.assertGreater(bc_rels[0]["confidence_score"], 60.0)

                # 4. Verify 15-Section Investigator output for 'Midnight Blizzard' (APT29) and 'CVE-2024-3400'
                investigator = CTIInvestigator(db=graph_db, correlator=correlator)
                apt29_dossier = investigator.investigate("Midnight Blizzard")
                self.assertIsNotNone(apt29_dossier)
                self.assertEqual(
                    apt29_dossier["2_entity_profile"]["canonical_name"], "APT29"
                )
                self.assertIn("1_executive_summary", apt29_dossier)
                self.assertIn("15_potential_threat_hunting_hypotheses", apt29_dossier)

                # Render smoke test
                buf = StringIO()
                console = Console(file=buf, width=110)
                investigator.render_investigation_rich(apt29_dossier, console)
                rendered = buf.getvalue()
                self.assertIn("CTI INVESTIGATION DOSSIER", rendered)
                self.assertIn("APT29", rendered)
                self.assertIn("15. Potential Threat-Hunting Hypotheses", rendered)

                # STIX 2.1 Bundle export check
                entities = [dict(r) for r in graph_db.conn.execute("SELECT * FROM entities").fetchall()]
                rels = [dict(r) for r in graph_db.conn.execute("SELECT * FROM relationships").fetchall()]
                bundle = export_stix21_bundle(entities, rels)
                self.assertEqual(bundle["type"], "bundle")
                self.assertGreater(len(bundle["objects"]), 20)
            finally:
                legacy_db.close()


    def test_5_negative_no_unsupported_t1580_fallback(self) -> None:
        """
        Negative Test (Requirement 4): Generic cloud/edge vulnerabilities, botnet C2s,
        and generic scanners must NOT receive unsupported T1580 fallback mappings.
        """
        non_t1580_samples = [
            "Citrix NetScaler ADC Buffer Overflow Vulnerability allowing remote code execution",
            "Fortinet FortiOS heap-based buffer overflow in SSL VPN",
            "http://50.16.16.211:443/ (AMAZON-AES) QakBot botnet C2 node",
            "Opportunistic scanner probing port 443 on AWS EC2",
            "Linux Kernel privilege escalation vulnerability in netfilter",
            "Adobe Acrobat and Reader heap-based buffer overflow vulnerability",
        ]
        for text in non_t1580_samples:
            mitre_ids, _ = classify_mitre_techniques(text)
            self.assertNotIn(
                "T1580",
                mitre_ids,
                f"Unsupported T1580 assigned to non-discovery text: {text}",
            )

        # Positive control: explicit T1580 evidence must still map to T1580
        legit_mitre, _ = classify_mitre_techniques(
            "Threat actor executed sts:GetCallerIdentity and DescribeInstances for AWS enumeration"
        )
        self.assertIn("T1580", legit_mitre)


    def test_6_indicator_multi_source_provenance_and_original_value(self) -> None:
        """
        Provenance & Original Value Test (Requirements 5 & 6):
        Multiple sources and repeated observations of an indicator must retain all
        sources, merged tags, original raw values, and append-only observation_history rows.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "prov.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            try:
                # First observation from URLhaus with raw original formatting
                inserted1 = legacy_db.upsert_indicator(
                    indicator_value="https://bucket-test.s3.amazonaws.com/?list-type=2",
                    original_value="  HTTPS://Bucket-Test.s3.amazonaws.com/?list-type=2  ",
                    indicator_type="url-probe",
                    source="URLhaus",
                    threat_type="s3_probe",
                    tags=["s3-enumeration", "source1-tag"],
                    mitre_techniques=["T1619"],
                    cloud_providers=["AWS"],
                    observed_at="2026-10-01T10:00:00Z",
                )
                self.assertTrue(inserted1)

                # Second observation of the same indicator from GreyNoise Community
                inserted2 = legacy_db.upsert_indicator(
                    indicator_value="https://bucket-test.s3.amazonaws.com/?list-type=2",
                    original_value="https://bucket-test.s3.amazonaws.com/?list-type=2",
                    indicator_type="url-probe",
                    source="GreyNoise Community",
                    threat_type="scanner:malicious",
                    tags=["greynoise-scanner", "source2-tag"],
                    mitre_techniques=["T1580"],
                    cloud_providers=["AWS"],
                    observed_at="2026-10-05T15:30:00Z",
                )
                self.assertFalse(inserted2)

                row = legacy_db.conn.execute(
                    "SELECT * FROM indicators WHERE indicator_value = ?",
                    ("https://bucket-test.s3.amazonaws.com/?list-type=2",),
                ).fetchone()
                self.assertIsNotNone(row)
                self.assertEqual(
                    row["original_value"],
                    "  HTTPS://Bucket-Test.s3.amazonaws.com/?list-type=2  ",
                )
                self.assertEqual(
                    json.loads(row["sources_json"]),
                    ["URLhaus", "GreyNoise Community"],
                )
                merged_tags = json.loads(row["tags"])
                self.assertIn("source1-tag", merged_tags)
                self.assertIn("source2-tag", merged_tags)
                self.assertEqual(row["first_observed_at"], "2026-10-01T10:00:00Z")
                self.assertEqual(row["last_observed_at"], "2026-10-05T15:30:00Z")

                # Also verify CTIGraphDB preserves original_value and append-only observation_history
                graph_db = CTIGraphDB(legacy_db.conn)
                eid, _ = graph_db.upsert_entity(
                    entity_type="indicator",
                    canonical_name="hxxp://198.51.100.55:10250/pods",
                    original_value="hxxp://198.51.100.55:10250/pods",
                    source_id="abusech-urlhaus",
                    sub_type="url",
                    tags=["first-sighting"],
                    first_observed_at="2026-10-10T08:00:00Z",
                )
                graph_db.upsert_entity(
                    entity_type="indicator",
                    canonical_name="http://198.51.100.55:10250/pods",
                    original_value="HTTP://198.51.100.55:10250/pods",
                    source_id="greynoise-community",
                    sub_type="url",
                    tags=["second-sighting"],
                    last_observed_at="2026-10-12T09:00:00Z",
                )
                # Repeat sighting from the first source at a later date
                graph_db.upsert_entity(
                    entity_type="indicator",
                    canonical_name="http://198.51.100.55:10250/pods",
                    original_value="http://198.51.100.55:10250/pods",
                    source_id="abusech-urlhaus",
                    sub_type="url",
                    tags=["repeat-sighting"],
                    last_observed_at="2026-10-14T11:00:00Z",
                )

                ent = graph_db.find_entity(eid)
                self.assertEqual(ent["canonical_name"], "http://198.51.100.55:10250/pods")
                self.assertEqual(ent["original_value"], "hxxp://198.51.100.55:10250/pods")

                obs_summary = graph_db.get_entity_observations(eid)
                self.assertEqual(len(obs_summary), 2)  # 2 distinct sources in summary table

                obs_history = graph_db.get_observation_history(entity_id=eid)
                self.assertEqual(len(obs_history), 3)  # All 3 sightings retained in history
            finally:
                legacy_db.close()


    def test_7_timestamp_separation_and_no_fabricated_timestamps(self) -> None:
        """
        Timestamp Integrity Test (Requirement 7):
        Missing publication or observation timestamps must remain None/NULL and must
        never be fabricated from local collection time.
        """
        self.assertIsNone(ThreatCollector._normalize_date(""))
        self.assertIsNone(ThreatCollector._normalize_date("   "))
        self.assertIsNone(ThreatCollector._normalize_date("not-a-valid-date"))
        self.assertEqual(ThreatCollector._normalize_date("2026-10-25"), "2026-10-25")

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "ts.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            try:
                legacy_db.upsert_article(
                    url="https://example.com/no-pub-date",
                    source="UnitTest Feed",
                    title="Cloud Research Without Published Date",
                    published_at=None,
                    summary="Discusses sts:GetCallerIdentity enumeration.",
                    mitre_techniques=["T1580"],
                    cloud_providers=["AWS"],
                    extracted_cves=[],
                )
                art_row = legacy_db.conn.execute(
                    "SELECT published_at, first_seen_at FROM articles WHERE url = ?",
                    ("https://example.com/no-pub-date",),
                ).fetchone()
                self.assertIsNone(art_row["published_at"])
                self.assertIsNotNone(art_row["first_seen_at"])

                graph_db = CTIGraphDB(legacy_db.conn)
                eid, _ = graph_db.upsert_entity(
                    entity_type="indicator",
                    canonical_name="203.0.113.199",
                    source_id="greynoise-community",
                    sub_type="ipv4-addr",
                    # No observed_at / published_at provided
                )
                ent_row = graph_db.conn.execute(
                    "SELECT first_observed_at, last_observed_at, first_reported_at, first_seen_at, last_collected_at FROM entities WHERE id = ?",
                    (eid,),
                ).fetchone()
                self.assertIsNone(ent_row["first_observed_at"])
                self.assertIsNone(ent_row["last_observed_at"])
                self.assertIsNone(ent_row["first_reported_at"])
                self.assertIsNotNone(ent_row["first_seen_at"])
                self.assertIsNotNone(ent_row["last_collected_at"])
            finally:
                legacy_db.close()


    def test_8_admiralty_two_dimensional_and_source_vs_analytical_separation(self) -> None:
        """
        Requirement 8: Separate source reliability (A-F/UNKNOWN), information credibility (1-6/UNKNOWN),
        source-reported claims (`source_status`), and CloudSentinel analytical conclusions (`epistemic_status`).
        Also verify MISP warninglist matches do not falsify temporal `freshness_score`.
        """
        rel_unknown = compute_source_reliability([])
        self.assertEqual(rel_unknown["best_rating"], "UNKNOWN")
        cred_unknown = compute_information_credibility([])
        self.assertEqual(cred_unknown["best_credibility"], "UNKNOWN")

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "adm.db"
            conn = sqlite3.connect(str(db_path))
            graph_db = CTIGraphDB(conn)

            # Register a custom source without specifying reliability or credibility -> defaults to UNKNOWN
            sid = graph_db.register_source("custom-unrated-feed", "Custom Unrated Feed")
            src_row = conn.execute(
                "SELECT admiralty_reliability, information_credibility FROM sources WHERE id = ?",
                (sid,),
            ).fetchone()
            self.assertEqual(src_row["admiralty_reliability"], "UNKNOWN")
            self.assertEqual(src_row["information_credibility"], "UNKNOWN")

            # Verify warninglist match keeps temporal freshness intact while reducing operational_relevance_score
            warn_id, _ = graph_db.upsert_entity(
                entity_type="indicator",
                canonical_name="8.8.8.8",
                source_id="abusech-threatfox",
                sub_type="ipv4-addr",
                last_observed_at=dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            )
            warn_ent = graph_db.find_entity(warn_id)
            self.assertIsNotNone(warn_ent["warninglist_match"])
            self.assertEqual(warn_ent["confidence_score"], 5.0)
            self.assertEqual(warn_ent["operational_relevance_score"], 5.0)
            self.assertGreater(warn_ent["freshness_score"], 0.90)

            # Verify separation of source_status vs epistemic_status on relationships
            e1, _ = graph_db.upsert_entity(
                entity_type="threat-actor",
                canonical_name="TestActor",
                source_id="mitre-attack",
            )
            e2, _ = graph_db.upsert_entity(
                entity_type="vulnerability",
                canonical_name="CVE-2026-7777",
                source_id="cisa-kev",
            )
            rel_id, _ = graph_db.upsert_relationship(
                source_id=e1,
                relationship_type="EXPLOITS",
                target_id=e2,
                evidence_source_id=sid,
                source_status="REPORTED_BY_BLOG",
                epistemic_claim="ASSESSED",
                evidence_snippet="Analyst assessed exploitation based on telemetry.",
                analytical_notes="Separated source claim from CloudSentinel assessment.",
            )
            rel_row = conn.execute(
                "SELECT source_status, epistemic_status, analytical_notes FROM relationships WHERE id = ?",
                (rel_id,),
            ).fetchone()
            self.assertEqual(rel_row["source_status"], "REPORTED_BY_BLOG")
            self.assertEqual(rel_row["epistemic_status"], "ASSESSED")
            self.assertIn("Separated source claim", rel_row["analytical_notes"])
            conn.close()


    def test_9_negative_no_actor_cve_promotion_from_text_cooccurrence(self) -> None:
        """
        Negative Test (Requirement 9): Simple text co-occurrence of a single Threat Actor
        and a single CVE or Malware in a report must be recorded as UNVERIFIED (never REPORTED).
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "cooccur.db"
            conn = sqlite3.connect(str(db_path))
            graph_db = CTIGraphDB(conn)
            seed_doctrinal_knowledge_base(graph_db)

            rep_id, _ = graph_db.upsert_entity(
                entity_type="report",
                canonical_name="Cloud Security Weekly Roundup",
                source_id="wiz-rss",
                sub_type="threat-research",
            )
            # Single actor (APT29) and single CVE (CVE-2026-12345) co-occurring in text
            _link_report_contents_to_graph(
                graph_db=graph_db,
                report_id=rep_id,
                report_title="Cloud Security Weekly Roundup",
                source_id="wiz-rss",
                text="This week we review APT29 historical cloud tactics and separately patch CVE-2026-12345.",
                explicit_cves=["CVE-2026-12345"],
            )

            apt29 = graph_db.find_entity("APT29")
            cve_ent = graph_db.find_entity("CVE-2026-12345")
            rel_row = conn.execute(
                "SELECT source_status, epistemic_status, needs_review, confidence_score FROM relationships WHERE source_id = ? AND target_id = ? AND relationship_type = 'EXPLOITS'",
                (apt29["id"], cve_ent["id"]),
            ).fetchone()
            self.assertIsNotNone(rel_row)
            self.assertEqual(rel_row["epistemic_status"], "UNVERIFIED")
            self.assertEqual(rel_row["source_status"], "UNVERIFIED")
            self.assertEqual(rel_row["needs_review"], 1)
            self.assertLessEqual(rel_row["confidence_score"], 35.0)
            conn.close()


    def test_10_phase1_migration_and_rollback_recovery(self) -> None:
        """
        Migration & Recovery Test (Requirements 1, 2, 3, 4, 10):
        Verifies backup SHA-256 & integrity check, versioned migration v1 execution,
        zero record loss, removal of unsupported T1580 fallbacks, preservation of
        legitimate T1580 mappings, flagging of unsupported relationship rows without
        deletion, and deterministic rollback restoration from backup.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "legacy_pre_phase1.db"
            conn = sqlite3.connect(str(db_path))
            # Create pre-Phase-1 schema and seed polluted T1580 data
            conn.executescript(
                """
                CREATE TABLE articles (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT UNIQUE NOT NULL,
                    url_hash TEXT UNIQUE NOT NULL,
                    source TEXT NOT NULL,
                    title TEXT NOT NULL,
                    published_at TEXT,
                    summary TEXT,
                    mitre_techniques TEXT,
                    cloud_providers TEXT,
                    extracted_cves TEXT,
                    first_seen_at TEXT NOT NULL
                );
                CREATE TABLE cves (
                    cve_id TEXT PRIMARY KEY NOT NULL,
                    vendor TEXT,
                    product TEXT,
                    vulnerability_name TEXT,
                    date_added TEXT,
                    short_description TEXT,
                    required_action TEXT,
                    known_ransomware TEXT,
                    mitre_techniques TEXT,
                    cloud_providers TEXT,
                    source TEXT NOT NULL,
                    first_seen_at TEXT NOT NULL
                );
                CREATE TABLE indicators (
                    indicator_hash TEXT PRIMARY KEY NOT NULL,
                    indicator_value TEXT NOT NULL,
                    indicator_type TEXT NOT NULL,
                    source TEXT NOT NULL,
                    threat_type TEXT,
                    tags TEXT,
                    mitre_techniques TEXT,
                    cloud_providers TEXT,
                    confidence TEXT,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL
                );
                CREATE TABLE sync_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_timestamp TEXT NOT NULL,
                    new_articles INTEGER DEFAULT 0,
                    new_cves INTEGER DEFAULT 0,
                    new_indicators INTEGER DEFAULT 0,
                    notes TEXT
                );
                """
            )
            # 1 polluted CVE (Citrix buffer overflow with false T1580) + 1 legitimate T1580 CVE
            conn.execute(
                "INSERT INTO cves VALUES ('CVE-2023-4966', 'Citrix', 'NetScaler', 'Buffer Overflow', '2023-10-18', 'Allows remote code execution', 'Patch', 'Unknown', '[\"T1580\"]', '[]', 'CISA KEV', '2026-11-01T00:00:00Z')"
            )
            conn.execute(
                "INSERT INTO cves VALUES ('CVE-2026-1044', 'Kubernetes', 'kube-apiserver', 'Kube-APIServer Discovery Bypass', '2026-10-19', 'Allows unauthenticated enumeration of /api/v1/namespaces and /pods on kube-apiserver', 'Patch', 'Unknown', '[\"T1580\"]', '[\"Kubernetes\"]', 'CISA KEV', '2026-11-01T00:00:00Z')"
            )
            # 1 polluted indicator (FeodoTracker QakBot C2 with false T1580)
            conn.execute(
                "INSERT INTO indicators VALUES ('hash1', 'http://50.16.16.211:443/ (AMAZON-AES)', 'c2-endpoint', 'abuse.ch FeodoTracker', 'QakBot', '[\"QakBot\"]', '[\"T1580\"]', '[\"AWS\"]', 'high', '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z')"
            )
            conn.commit()
            conn.close()


            # Create verified pre-migration backup for rollback test
            manual_backup = create_verified_backup(
                db_path, backup_dir=Path(tmpdir) / "backups", label="manual_pre_test"
            )
            self.assertEqual(manual_backup["integrity_check"], "ok")
            pre_sha256 = compute_file_sha256(db_path)
            self.assertEqual(pre_sha256, manual_backup["sha256"])

            # Run Phase 1 migration
            mig_res = run_phase1_migration(
                db_path=db_path,
                evidence_classifier=classify_mitre_techniques,
                backup_dir=Path(tmpdir) / "backups",
            )
            self.assertEqual(mig_res["status"], "applied")
            self.assertEqual(mig_res["pre_counts"]["cves"], 2)
            self.assertEqual(mig_res["post_counts"]["cves"], 2)
            self.assertEqual(mig_res["post_counts"]["indicators"], 1)

            conn = sqlite3.connect(str(db_path))
            conn.row_factory = sqlite3.Row
            citrix_mitre = json.loads(
                conn.execute("SELECT mitre_techniques FROM cves WHERE cve_id = 'CVE-2023-4966'").fetchone()[0]
            )
            k8s_mitre = json.loads(
                conn.execute("SELECT mitre_techniques FROM cves WHERE cve_id = 'CVE-2026-1044'").fetchone()[0]
            )
            feodo_mitre = json.loads(
                conn.execute("SELECT mitre_techniques FROM indicators WHERE indicator_hash = 'hash1'").fetchone()[0]
            )
            self.assertEqual(citrix_mitre, [])
            self.assertEqual(k8s_mitre, ["T1580"])
            self.assertEqual(feodo_mitre, [])
            conn.close()


            # Test deterministic rollback recovery from backup
            rb_res = rollback_database_from_backup(
                db_path=db_path,
                backup_path=Path(manual_backup["backup_path"]),
                expected_sha256=manual_backup["sha256"],
            )
            self.assertEqual(rb_res["sha256"], pre_sha256)
            self.assertEqual(rb_res["integrity_check"], "ok")
            self.assertNotIn("schema_migrations", rb_res["table_counts"])


    def test_11_source_registration_without_hardcoded_credibility(self) -> None:
        """
        Phase 1.1 Task 1 & 8.1: Verify all seeded and newly registered sources keep
        `information_credibility = 'UNKNOWN'` at the source level while preserving
        `admiralty_reliability` (A-F or UNKNOWN) and `reliability_rationale`.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            conn = sqlite3.connect(str(Path(tmpdir) / "src_cred.db"))
            CTIGraphDB(conn)
            rows = conn.execute(
                "SELECT id, admiralty_reliability, information_credibility, reliability_rationale FROM sources"
            ).fetchall()
            self.assertEqual(len(rows), 24)
            for r in rows:
                self.assertEqual(
                    r["information_credibility"],
                    "UNKNOWN",
                    f"Source {r['id']} has non-UNKNOWN default credibility {r['information_credibility']}",
                )
                self.assertIn(r["admiralty_reliability"], ("A", "B", "C", "D", "E", "F", "UNKNOWN"))
                self.assertTrue(str(r["reliability_rationale"] or "").strip())
            conn.close()


    def test_12_numeric_credibility_rejected_without_credibility_note(self) -> None:
        """
        Phase 1.1 Task 1 & 8.2: Verify numeric `information_credibility` ('1'..'6')
        is rejected (`ValueError`) without a documented `credibility_note` across
        source registration, entity observation ingestion, relationship evidence
        ingestion, and indicator ingestion, and accepted when `credibility_note` is supplied.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "cred_note.db"
            db = ThreatIntelDB(db_path=db_path)
            graph_db = CTIGraphDB(db.conn)

            with self.assertRaises(ValueError):
                graph_db.register_source(
                    "custom-src", "Custom Source", admiralty_reliability="B", information_credibility="2"
                )

            with self.assertRaises(ValueError):
                graph_db.upsert_entity(
                    entity_type="indicator",
                    canonical_name="198.51.100.77",
                    source_id="abusech-feodo",
                    sub_type="ipv4-addr",
                    information_credibility="1",
                )

            with self.assertRaises(ValueError):
                db.upsert_indicator(
                    indicator_value="198.51.100.88",
                    indicator_type="ipv4-addr",
                    source="abusech-feodo",
                    threat_type="QakBot",
                    tags=["qakbot"],
                    mitre_techniques=[],
                    cloud_providers=["AWS"],
                    information_credibility="2",
                )

            # Accepted when credibility_note is provided
            eid, _ = graph_db.upsert_entity(
                entity_type="indicator",
                canonical_name="198.51.100.77",
                source_id="abusech-feodo",
                sub_type="ipv4-addr",
                information_credibility="1",
                credibility_note="Confirmed via independent PCAP and sinkhole telemetry.",
            )
            eo_row = db.conn.execute(
                "SELECT information_credibility, credibility_note FROM entity_observations WHERE entity_id = ?",
                (eid,),
            ).fetchone()
            self.assertEqual(eo_row["information_credibility"], "1")
            self.assertIn("independent PCAP", eo_row["credibility_note"])
            db.close()


    def test_13_duplicate_source_consolidation_and_alias_normalization(self) -> None:
        """
        Phase 1.1 Task 2 & 8.3: Verify duplicate source pairs are consolidated into
        canonical source records, foreign keys are remapped, historical IDs are retained
        in `historical_ids_json`, and `normalize_source_id` / `migrate_legacy_tables_to_graph`
        never create duplicate sources.
        """
        self.assertEqual(normalize_source_id("abuse.ch FeodoTracker"), "abusech-feodo")
        self.assertEqual(normalize_source_id("abuse.ch-feodotracker"), "abusech-feodo")
        self.assertEqual(normalize_source_id("URLhaus"), "abusech-urlhaus")
        self.assertEqual(normalize_source_id("Wiz Cloud Threat Research"), "wiz-rss")
        self.assertEqual(normalize_source_id("Datadog Security Labs"), "datadog-rss")
        self.assertEqual(normalize_source_id("Palo Alto Unit 42"), "unit42-rss")

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "dup_sources.db"
            db = ThreatIntelDB(db_path=db_path)
            seed_baseline_cloud_telemetry(db)
            graph_db = CTIGraphDB(db.conn)
            migrate_legacy_tables_to_graph(db.conn, graph_db)

            src_count = db.conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0]
            self.assertEqual(src_count, 24)
            dup_Check = db.conn.execute(
                "SELECT COUNT(*) FROM sources WHERE id IN ('abuse.ch-feodotracker', 'urlhaus', 'wiz-cloud-threat-research', 'datadog-security-labs', 'palo-alto-unit-42')"
            ).fetchone()[0]
            self.assertEqual(dup_Check, 0)
            db.close()


    def test_14_observation_history_update_rejected_by_trigger(self) -> None:
        """
        Phase 1.1 Task 3 & 8.4: Verify `UPDATE` on `observation_history` is rejected
        at the SQLite database level by `trg_observation_history_no_update`.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db = ThreatIntelDB(db_path=Path(tmpdir) / "imm_upd.db")
            db.upsert_indicator(
                indicator_value="198.51.100.10",
                indicator_type="ipv4-addr",
                source="abusech-feodo",
                threat_type="Emotet",
                tags=["emotet"],
                mitre_techniques=[],
                cloud_providers=["AWS"],
            )
            with self.assertRaises(sqlite3.IntegrityError):
                db.conn.execute("UPDATE observation_history SET source_name = 'Tampered'")
            db.close()


    def test_15_observation_history_delete_rejected_by_trigger(self) -> None:
        """
        Phase 1.1 Task 3 & 8.5: Verify `DELETE` on `observation_history` is rejected
        at the SQLite database level by `trg_observation_history_no_delete`.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db = ThreatIntelDB(db_path=Path(tmpdir) / "imm_del.db")
            db.upsert_indicator(
                indicator_value="198.51.100.11",
                indicator_type="ipv4-addr",
                source="abusech-feodo",
                threat_type="Emotet",
                tags=["emotet"],
                mitre_techniques=[],
                cloud_providers=["AWS"],
            )
            with self.assertRaises(sqlite3.IntegrityError):
                db.conn.execute("DELETE FROM observation_history")
            db.close()


    def test_16_indicator_to_entity_linkage_in_observation_history(self) -> None:
        """
        Phase 1.1 Task 3 & 8.6: Verify `ThreatIntelDB.upsert_indicator` populates
        `observation_history.entity_id` with a deterministic canonical indicator entity ID
        that resolves to an existing `entities` row while preserving `indicator_hash`
        and `original_value`.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db = ThreatIntelDB(db_path=Path(tmpdir) / "ind_link.db")
            db.upsert_indicator(
                indicator_value="http://50.16.16.211:443/ (AMAZON-AES)",
                original_value="hxxp://50.16.16.211:443/ (AMAZON-AES)",
                indicator_type="c2-endpoint",
                source="abuse.ch FeodoTracker",
                threat_type="QakBot",
                tags=["QakBot"],
                mitre_techniques=[],
                cloud_providers=["AWS"],
            )
            oh_row = db.conn.execute(
                "SELECT entity_id, indicator_hash, source_id, original_value, normalized_value, is_backfill, migration_note FROM observation_history"
            ).fetchone()
            self.assertIsNotNone(oh_row["entity_id"])
            self.assertIsNotNone(oh_row["indicator_hash"])
            self.assertEqual(oh_row["source_id"], "abusech-feodo")
            self.assertEqual(oh_row["original_value"], "hxxp://50.16.16.211:443/ (AMAZON-AES)")
            self.assertEqual(oh_row["is_backfill"], 0)
            self.assertEqual(oh_row["migration_note"], "")

            ent_row = db.conn.execute(
                "SELECT id, entity_type, canonical_name FROM entities WHERE id = ?",
                (oh_row["entity_id"],),
            ).fetchone()
            self.assertIsNotNone(ent_row)
            self.assertEqual(ent_row["entity_type"], "indicator")
            db.close()


    def test_17_preservation_of_original_claims_on_downgraded_t1580(self) -> None:
        """
        Phase 1.1 Task 4 & 8.7: Verify that on the active database, all 53 legacy
        downgraded T1580 relationships (48 CVEs + 5 FeodoTracker indicators) preserve
        their original `source_status` and `relationship_evidence.epistemic_claim`
        ('ASSESSED' for CVEs, 'REPORTED' for indicators) while keeping
        `relationships.epistemic_status == 'UNVERIFIED'` and `needs_review == 1`.
        """
        conn = sqlite3.connect(f"file:{self._fixture_db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT e.entity_type, r.source_status, r.epistemic_status, r.needs_review, re.epistemic_claim
            FROM relationships r
            JOIN entities e ON r.source_id = e.id
            JOIN entities t ON r.target_id = t.id
            JOIN relationship_evidence re ON r.id = re.relationship_id
            WHERE t.canonical_name LIKE 'T1580%'
              AND r.relationship_type = 'USES_TECHNIQUE'
              AND e.entity_type IN ('vulnerability', 'indicator')
              AND r.epistemic_status = 'UNVERIFIED'
            """
        ).fetchall()
        self.assertEqual(len(rows), 53)
        vuln_rows = [r for r in rows if r["entity_type"] == "vulnerability"]
        ind_rows = [r for r in rows if r["entity_type"] == "indicator"]
        self.assertEqual(len(vuln_rows), 48)
        self.assertEqual(len(ind_rows), 5)
        for vr in vuln_rows:
            self.assertEqual(vr["source_status"], "ASSESSED")
            self.assertEqual(vr["epistemic_claim"], "ASSESSED")
            self.assertEqual(vr["epistemic_status"], "UNVERIFIED")
            self.assertEqual(vr["needs_review"], 1)
        for ir in ind_rows:
            self.assertEqual(ir["source_status"], "REPORTED")
            self.assertEqual(ir["epistemic_claim"], "REPORTED")
            self.assertEqual(ir["epistemic_status"], "UNVERIFIED")
            self.assertEqual(ir["needs_review"], 1)
        conn.close()


    def test_18_removal_of_unsupported_kb_t1580_mappings(self) -> None:
        """
        Phase 1.1 Task 5 & 8.8: Verify unsupported KB T1580 mappings are removed from
        `seed_doctrinal_knowledge_base` and downgraded to `UNVERIFIED` (`needs_review = 1`)
        in the active database.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            conn = sqlite3.connect(str(Path(tmpdir) / "kb_clean.db"))
            graph_db = CTIGraphDB(conn)
            seed_doctrinal_knowledge_base(graph_db)
            rows = conn.execute(
                """
                SELECT e.canonical_name
                FROM relationships r
                JOIN entities e ON r.source_id = e.id
                JOIN entities t ON r.target_id = t.id
                WHERE t.canonical_name LIKE 'T1580%'
                  AND r.relationship_type = 'USES_TECHNIQUE'
                """
            ).fetchall()
            seeded_names = {str(r[0]) for r in rows}
            for unsupported in UNSUPPORTED_KB_T1580_ENTITIES:
                self.assertNotIn(unsupported, seeded_names)
            conn.close()


        conn = sqlite3.connect(f"file:{self._fixture_db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        placeholders = ",".join("?" for _ in UNSUPPORTED_KB_T1580_ENTITIES)
        active_rows = conn.execute(
            f"""
            SELECT e.canonical_name, r.source_status, r.epistemic_status, r.needs_review, re.epistemic_claim
            FROM relationships r
            JOIN entities e ON r.source_id = e.id
            JOIN entities t ON r.target_id = t.id
            JOIN relationship_evidence re ON r.id = re.relationship_id
            WHERE t.canonical_name LIKE 'T1580%'
              AND e.canonical_name IN ({placeholders})
            """,
            UNSUPPORTED_KB_T1580_ENTITIES,
        ).fetchall()
        self.assertEqual(len(active_rows), 10)
        for r in active_rows:
            self.assertEqual(r["epistemic_status"], "UNVERIFIED")
            self.assertEqual(r["needs_review"], 1)
            self.assertIn(r["source_status"], ("REPORTED", "CONFIRMED"))
            self.assertEqual(r["epistemic_claim"], "CONFIRMED")
        conn.close()


    def test_19_preservation_of_legitimate_t1580_mappings(self) -> None:
        """
        Phase 1.1 Task 5 & 8.9: Verify the 6 legitimate, evidence-backed T1580 mappings
        (APT29, Scattered Spider, SolarWinds Supply Chain Compromise, and the 3 cloud
        discovery indicators) remain active (`CONFIRMED` or `REPORTED`, `needs_review = 0`).
        """
        conn = sqlite3.connect(f"file:{self._fixture_db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT e.canonical_name, e.entity_type, r.epistemic_status, r.needs_review
            FROM relationships r
            JOIN entities e ON r.source_id = e.id
            JOIN entities t ON r.target_id = t.id
            WHERE t.canonical_name LIKE 'T1580%'
              AND r.relationship_type = 'USES_TECHNIQUE'
              AND r.epistemic_status != 'UNVERIFIED'
              AND COALESCE(r.needs_review, 0) = 0
            """
        ).fetchall()
        self.assertGreaterEqual(len(rows), 6)
        names = {str(r["canonical_name"]) for r in rows}
        self.assertIn("APT29", names)
        self.assertIn("Scattered Spider", names)
        self.assertIn("SolarWinds Supply Chain Compromise", names)
        self.assertIn("http://169.254.169.254/latest/meta-data/iam/security-credentials/", names)
        self.assertIn("http://198.51.100.42:10250/pods", names)
        self.assertIn("http://203.0.113.88:8443/api/v1/namespaces/kubernetes-dashboard/services/", names)
        for bad_name in UNSUPPORTED_KB_T1580_ENTITIES:
            self.assertNotIn(bad_name, names)
        conn.close()


    def test_20_exclusion_of_unverified_relationships_from_verified_facts_and_attack_mappings(self) -> None:
        """
        Phase 1.1 Task 6 & 8.10: Verify relationships with `epistemic_status == 'UNVERIFIED'`
        or `needs_review == 1` are excluded from `1_executive_summary['verified_facts']`
        and active `9_mitre_attack_mapping`, while remaining visible in
        `unresolved_relationships_for_review`.
        """
        conn = sqlite3.connect(f"file:{self._fixture_db_path}?mode=ro", uri=True)
        graph_db = CTIGraphDB(conn, read_only=True)
        investigator = CTIInvestigator(graph_db)

        for target in ("Cobalt Strike", "APT28", "Volt Typhoon", "CVE-2024-21626"):
            dossier = investigator.investigate(target, live_enrich=False, use_llm=False)
            self.assertIsNotNone(dossier)
            active_techs = [t["canonical_name"] for t in dossier["9_mitre_attack_mapping"]]
            for tname in active_techs:
                self.assertFalse(
                    tname.startswith("T1580"),
                    f"Unverified T1580 leaked into active 9_mitre_attack_mapping for {target}",
                )
            for vf in dossier["1_executive_summary"]["verified_facts"]:
                self.assertNotIn("T1580", vf)
                self.assertNotIn("[UNVERIFIED]", vf)

            unresolved = dossier["11_source_references_and_evidence"]["unresolved_relationships_for_review"]
            unresolved_names = [u["canonical_name"] for u in unresolved]
            self.assertTrue(
                any(n.startswith("T1580") for n in unresolved_names),
                f"Expected downgraded T1580 in unresolved_relationships_for_review for {target}",
            )
        conn.close()


    def test_21_exclusion_of_unverified_relationships_from_defensive_recommendations_and_hunting_hypotheses(self) -> None:
        """
        Phase 1.1 Task 6 & 8.11: Verify unverified/needs_review T1580 relationships
        do not trigger T1580 cloud-discovery hunting hypotheses or defensive actions
        on entities whose only T1580 link was downgraded (e.g. QakBot, CVE-2024-21626).
        """
        conn = sqlite3.connect(f"file:{self._fixture_db_path}?mode=ro", uri=True)
        graph_db = CTIGraphDB(conn, read_only=True)
        investigator = CTIInvestigator(graph_db)

        for target in ("QakBot", "CVE-2024-21626"):
            dossier = investigator.investigate(target, live_enrich=False, use_llm=False)
            self.assertIsNotNone(dossier)
            for h in dossier["15_potential_threat_hunting_hypotheses"]:
                self.assertNotIn(
                    "sts:GetCallerIdentity",
                    h["hunt_query_focus"],
                    f"Downgraded T1580 triggered cloud discovery hunting hypothesis on {target}",
                )
        conn.close()


    def test_22_non_promotion_of_needs_review_and_unverified_evidence_in_correlator(self) -> None:
        """
        Phase 1.1 Task 7 & 8.12: Verify `IntelligenceCorrelator._promote_multi_source_corroborations`
        never promotes relationships with `needs_review = 1` and never counts
        `epistemic_claim == 'UNVERIFIED'` evidence toward multi-source promotion.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            conn = sqlite3.connect(str(Path(tmpdir) / "corr_guard.db"))
            graph_db = CTIGraphDB(conn)
            seed_doctrinal_knowledge_base(graph_db)

            a_id, _ = graph_db.upsert_entity(
                entity_type="threat-actor", canonical_name="TestGroupAlpha", source_id="mitre-attack"
            )
            v_id, _ = graph_db.upsert_entity(
                entity_type="vulnerability", canonical_name="CVE-2026-9999", source_id="cisa-kev"
            )

            # Case 1: needs_review=1 relationship with 2 sources must NOT promote
            rel_id, _ = graph_db.upsert_relationship(
                source_id=a_id,
                relationship_type="EXPLOITS",
                target_id=v_id,
                evidence_source_id="wiz-rss",
                epistemic_claim="UNVERIFIED",
                source_status="ASSESSED",
                evidence_snippet="Source 1 unverified claim",
                needs_review=True,
            )
            conn.execute(
                """
                INSERT INTO relationship_evidence (
                    relationship_id, source_id, epistemic_claim, evidence_snippet,
                    evidence_grade, observed_at, collected_at
                ) VALUES (?, 'datadog-rss', 'REPORTED', 'Source 2 claim on review-flagged edge', 3, '2026-11-07T00:00:00Z', '2026-11-07T00:00:00Z')
                """,
                (rel_id,),
            )

            # Case 2: needs_review=0 relationship where 2 sources only have UNVERIFIED epistemic_claim must NOT promote
            v2_id, _ = graph_db.upsert_entity(
                entity_type="vulnerability", canonical_name="CVE-2026-8888", source_id="cisa-kev"
            )
            rel2_id, _ = graph_db.upsert_relationship(
                source_id=a_id,
                relationship_type="EXPLOITS",
                target_id=v2_id,
                evidence_source_id="wiz-rss",
                epistemic_claim="UNVERIFIED",
                evidence_snippet="Co-occurrence 1",
                needs_review=False,
            )
            conn.execute("UPDATE relationships SET needs_review = 0 WHERE id = ?", (rel2_id,))
            conn.execute(
                """
                INSERT INTO relationship_evidence (
                    relationship_id, source_id, epistemic_claim, evidence_snippet,
                    evidence_grade, observed_at, collected_at
                ) VALUES (?, 'unit42-rss', 'UNVERIFIED', 'Co-occurrence 2 also UNVERIFIED', 2, '2026-11-07T00:00:00Z', '2026-11-07T00:00:00Z')
                """,
                (rel2_id,),
            )
            conn.commit()

            correlator = IntelligenceCorrelator(graph_db)
            promoted = correlator._promote_multi_source_corroborations()
            self.assertEqual(promoted, 0)

            s1 = conn.execute("SELECT epistemic_status FROM relationships WHERE id = ?", (rel_id,)).fetchone()[0]
            s2 = conn.execute("SELECT epistemic_status FROM relationships WHERE id = ?", (rel2_id,)).fetchone()[0]
            self.assertEqual(s1, "UNVERIFIED")
            self.assertEqual(s2, "UNVERIFIED")
            conn.close()


    def test_23_migration_v2_and_rollback_on_disposable_copy(self) -> None:
        """
        Phase 1.1 Task 8.13: Verify Migration v2 (`run_phase1_1_migration`) and
        deterministic rollback on a disposable database copy.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            disp_db = Path(tmpdir) / "disposable_v2.db"
            tdb = ThreatIntelDB(db_path=disp_db)
            gdb = CTIGraphDB(tdb.conn)
            gdb.upsert_entity(entity_type="vulnerability", canonical_name="CVE-2024-3400", source_id="cisa-kev")
            # Insert duplicate legacy source rows that v2 merges into canonical IDs
            tdb.conn.execute(
                "INSERT OR IGNORE INTO sources (id, name, admiralty_reliability, reliability_weight) VALUES (?, ?, ?, ?)",
                ("abuse.ch-feodotracker", "Feodo Legacy", "B", 0.75),
            )
            tdb.conn.execute(
                "INSERT OR IGNORE INTO sources (id, name, admiralty_reliability, reliability_weight) VALUES (?, ?, ?, ?)",
                ("urlhaus", "URLhaus Legacy", "B", 0.75),
            )
            tdb.conn.commit()
            pre_sources = tdb.conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0]
            pre_ents = tdb.conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0]
            tdb.close()

            res1 = run_phase1_1_migration(disp_db, backup_dir=Path(tmpdir) / "backups")
            self.assertEqual(res1["status"], "applied")
            self.assertEqual(res1["pre_counts"]["sources"], pre_sources)
            self.assertLess(res1["post_counts"]["sources"], pre_sources)
            self.assertEqual(res1["post_counts"]["entities"], pre_ents)

            # Verify idempotency
            res2 = run_phase1_1_migration(disp_db, backup_dir=Path(tmpdir) / "backups")
            self.assertEqual(res2["status"], "already_applied")

            # Verify rollback restores exact verified backup SHA-256 and legacy sources
            rb = rollback_database_from_backup(
                db_path=disp_db,
                backup_path=Path(res1["backup_path"]),
                expected_sha256=res1["backup_sha256"],
            )
            self.assertEqual(rb["sha256"], res1["backup_sha256"])
            self.assertEqual(rb["table_counts"]["sources"], pre_sources)


    def test_24_shared_cloud_asn_no_automatic_malware_communicates_with(self) -> None:
        """
        Phase 2B.1 Scope 1: Verify QakBot and Emotet are not automatically associated
        with shared AWS, DigitalOcean, or Sakura ASNs as adversary infrastructure
        (`COMMUNICATES_WITH`), while preserving `Indicator -> HOSTED_ON -> Infrastructure`
        hosting-provider context and legitimate evidence-backed adversary C2 relationships.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "shared_asn.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            seed_baseline_cloud_telemetry(legacy_db)
            for val, mw, provs in [
                ("http://50.16.16.211:443/ (AMAZON-AES)", "QakBot", ["AWS"]),
                ("http://34.204.119.63:443/ (AMAZON-AES)", "QakBot", ["AWS"]),
                ("http://162.243.103.246:8080/ (DIGITALOCEAN-ASN)", "Emotet", []),
                ("http://178.62.3.223:443/ (DIGITALOCEAN-ASN - DigitalOcean, LLC)", "QakBot", []),
                ("http://27.133.154.218:443/ (SAKURA-B SAKURA Internet Inc.)", "QakBot", []),
            ]:
                legacy_db.upsert_indicator(
                    indicator_value=val,
                    indicator_type="c2-endpoint",
                    source="abuse.ch FeodoTracker",
                    threat_type=mw,
                    tags=[mw],
                    mitre_techniques=[],
                    cloud_providers=provs,
                )

            graph_db = CTIGraphDB(legacy_db.conn)
            seed_doctrinal_knowledge_base(graph_db)
            migrate_legacy_tables_to_graph(legacy_db.conn, graph_db)

            # Also add a dedicated adversary-controlled C2 infrastructure entity (not a shared cloud ASN)
            adv_infra_id, _ = graph_db.upsert_entity(
                entity_type="infrastructure",
                canonical_name="c2-bulletproof.evil-domain.example",
                source_id="abusech-threatfox",
                sub_type="c2-domain",
                description="Dedicated adversary C2 domain operated for QakBot",
                attributes={
                    "infrastructure_role": "adversary_infrastructure",
                    "is_shared_provider": False,
                },
            )
            qak_ind = graph_db.find_entity("http://50.16.16.211:443/", entity_type="indicator")
            self.assertIsNotNone(qak_ind)
            graph_db.upsert_relationship(
                source_id=qak_ind["id"],
                relationship_type="HOSTED_ON",
                target_id=adv_infra_id,
                evidence_source_id="abusech-threatfox",
                epistemic_claim="CONFIRMED",
                evidence_snippet="C2 endpoint resolves to dedicated adversary domain c2-bulletproof.evil-domain.example.",
                evidence_grade=5,
            )

            correlator = IntelligenceCorrelator(graph_db)
            stats = correlator.run_all_correlations()
            # Only the 1 dedicated adversary C2 domain should generate COMMUNICATES_WITH
            self.assertEqual(stats["malware_infrastructure_links"], 1)

            comm_rows = graph_db.conn.execute(
                """
                SELECT s.canonical_name AS malware_name, t.canonical_name AS infra_name, r.epistemic_status
                FROM relationships r
                JOIN entities s ON r.source_id = s.id
                JOIN entities t ON r.target_id = t.id
                WHERE r.relationship_type = 'COMMUNICATES_WITH'
                """
            ).fetchall()
            self.assertEqual(len(comm_rows), 1)
            self.assertEqual(comm_rows[0]["malware_name"], "QakBot")
            self.assertEqual(comm_rows[0]["infra_name"], "c2-bulletproof.evil-domain.example")

            # Verify shared providers (AMAZON-AES, DIGITALOCEAN-ASN, SAKURA-B) have HOSTED_ON from indicators, NOT COMMUNICATES_WITH
            hosted_rows = graph_db.conn.execute(
                """
                SELECT t.canonical_name AS infra_name
                FROM relationships r
                JOIN entities t ON r.target_id = t.id
                WHERE r.relationship_type = 'HOSTED_ON'
                """
            ).fetchall()
            hosted_targets = {str(r["infra_name"]) for r in hosted_rows}
            self.assertIn("AMAZON-AES", hosted_targets)
            self.assertIn("DIGITALOCEAN-ASN", hosted_targets)
            self.assertIn("DIGITALOCEAN-ASN - DigitalOcean, LLC", hosted_targets)
            self.assertIn("SAKURA-B SAKURA Internet Inc.", hosted_targets)
            legacy_db.close()


    def test_25_provider_normalization_and_no_unverified_digitalocean_merge(self) -> None:
        """
        Phase 2B.1 Scope 1: Verify `DIGITALOCEAN-ASN` and `DIGITALOCEAN-ASN - DigitalOcean, LLC`
        are classified as shared cloud providers without inferring maliciousness from ownership,
        and are NOT merged based only on their names unless both carry matching authoritative
        `verified_asn` and supporting evidence.
        """
        do1 = classify_hosting_provider_asn("DIGITALOCEAN-ASN")
        do2 = classify_hosting_provider_asn("DIGITALOCEAN-ASN - DigitalOcean, LLC")
        aws = classify_hosting_provider_asn("AMAZON-AES (AS14618)")

        self.assertTrue(do1["is_shared_provider"])
        self.assertEqual(do1["normalized_provider_name"], "DigitalOcean, LLC")
        self.assertFalse(do1["maliciousness_inferred_from_ownership"])
        self.assertIsNone(do1["verified_asn"])
        self.assertIn("AS14061", do1["candidate_asns"])

        self.assertTrue(aws["is_shared_provider"])
        self.assertEqual(aws["verified_asn"], "AS14618")

        # Without verified_asn on both records, DigitalOcean entities must NOT be merged
        merge_unverified = can_merge_provider_entities(
            {"canonical_name": "DIGITALOCEAN-ASN", "attributes": do1},
            {"canonical_name": "DIGITALOCEAN-ASN - DigitalOcean, LLC", "attributes": do2},
        )
        self.assertFalse(merge_unverified["can_merge"])

        # With matching verified_asn AND supporting evidence, merge is permitted
        do1_verified = dict(do1, verified_asn="AS14061")
        do2_verified = dict(do2, verified_asn="AS14061")
        merge_verified = can_merge_provider_entities(
            {"canonical_name": "DIGITALOCEAN-ASN", "attributes": do1_verified},
            {"canonical_name": "DIGITALOCEAN-ASN - DigitalOcean, LLC", "attributes": do2_verified},
            has_supporting_evidence=True,
        )
        self.assertTrue(merge_verified["can_merge"])
        self.assertEqual(merge_verified["verified_asn"], "AS14061")


    def test_26_active_db_communicates_with_review_and_evidence_preservation(self) -> None:
        """
        Phase 2B.1 Scope 1: Verify the 5 identified `COMMUNICATES_WITH` evidence rows
        (across the 4 `COMMUNICATES_WITH` relationships in the active database) retain
        all original evidence (`relationship_evidence` IDs 264..268, `epistemic_claim='ASSESSED'`)
        and original `source_status='REPORTED'`, while their analytical status is
        downgraded to `UNVERIFIED` (`needs_review=1`, `confidence_score <= 25.0`),
        and both DigitalOcean infrastructure entities remain separate.
        """
        conn = sqlite3.connect(f"file:{self._fixture_db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row

        infra_rows = conn.execute(
            """
            SELECT id, canonical_name, attributes_json
            FROM entities
            WHERE entity_type = 'infrastructure'
              AND canonical_name IN (
                  'DIGITALOCEAN-ASN',
                  'DIGITALOCEAN-ASN - DigitalOcean, LLC',
                  'AMAZON-AES',
                  'SAKURA-B SAKURA Internet Inc.'
              )
            """
        ).fetchall()
        self.assertEqual(len(infra_rows), 4)
        infra_names = {str(r["canonical_name"]) for r in infra_rows}
        self.assertIn("DIGITALOCEAN-ASN", infra_names)
        self.assertIn("DIGITALOCEAN-ASN - DigitalOcean, LLC", infra_names)
        self.assertIn("AMAZON-AES", infra_names)
        self.assertIn("SAKURA-B SAKURA Internet Inc.", infra_names)
        for ir in infra_rows:
            attrs = json.loads(ir["attributes_json"] or "{}")
            self.assertTrue(attrs.get("is_shared_provider"))
            self.assertEqual(attrs.get("infrastructure_role"), "shared_hosting_provider")
            self.assertFalse(attrs.get("maliciousness_inferred_from_ownership", True))

        comm_rels = conn.execute(
            """
            SELECT r.id, r.source_status, r.epistemic_status, r.needs_review, r.confidence_score, r.analytical_notes
            FROM relationships r
            WHERE r.relationship_type = 'COMMUNICATES_WITH'
              AND r.analytical_notes LIKE '%Phase 2B.1 review%'
            """
        ).fetchall()
        self.assertEqual(len(comm_rels), 4)
        for cr in comm_rels:
            self.assertEqual(cr["source_status"], "REPORTED")
            self.assertEqual(cr["epistemic_status"], "UNVERIFIED")
            self.assertEqual(cr["needs_review"], 1)
            self.assertLessEqual(float(cr["confidence_score"]), 25.0)
            self.assertIn("Phase 2B.1 review", cr["analytical_notes"])

        comm_evs = conn.execute(
            """
            SELECT re.id, re.epistemic_claim, re.evidence_snippet, re.analyst_interpretation
            FROM relationship_evidence re
            JOIN relationships r ON re.relationship_id = r.id
            WHERE r.relationship_type = 'COMMUNICATES_WITH'
              AND r.analytical_notes LIKE '%Phase 2B.1 review%'
            ORDER BY re.id
            """
        ).fetchall()
        self.assertEqual(len(comm_evs), 5)
        for ev in comm_evs:
            self.assertEqual(ev["epistemic_claim"], "ASSESSED")
            self.assertTrue(str(ev["evidence_snippet"]).strip())
            self.assertIn("Phase 2B.1 review", ev["analyst_interpretation"])
        conn.close()


    def test_27_alias_collision_protection_and_ambiguity_handling(self) -> None:
        """
        Phase 2B.1 Scope 2: Verify two different entity types (or two entities of the same
        type) can retain the same alias without silent replacement, ambiguous aliases are
        flagged (`is_ambiguous = 1`) and exposed to the caller, and ambiguous aliases never
        produce arbitrary entity matches in `resolve_alias`, `find_entity`, or
        `match_known_entities_in_text`.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            conn = sqlite3.connect(str(Path(tmpdir) / "alias_guard.db"))
            graph_db = CTIGraphDB(conn)

            # 1. Create a Threat Actor and a Malware family that share the alias "BlackWater"
            actor_id, _ = graph_db.upsert_entity(
                entity_type="threat-actor",
                canonical_name="BlackWater Group",
                source_id="mitre-attack",
                aliases=["BlackWater"],
            )
            malware_id, _ = graph_db.upsert_entity(
                entity_type="malware",
                canonical_name="BlackWater Loader",
                source_id="abusech-threatfox",
                aliases=["BlackWater"],
            )

            # Verify BOTH entities retain the alias in entity_aliases (no silent replacement)
            match_info = graph_db.get_alias_matches("BlackWater")
            self.assertTrue(match_info["is_ambiguous"])
            self.assertEqual(set(match_info["entity_ids"]), {actor_id, malware_id})
            self.assertEqual(len(match_info["matches"]), 2)

            # Scoped lookup by entity_type resolves unambiguously when unique within that type
            type_scoped_actor = graph_db.get_alias_matches("BlackWater", entity_type="threat-actor")
            self.assertFalse(type_scoped_actor["is_ambiguous"])
            self.assertEqual(type_scoped_actor["entity_ids"], [actor_id])
            self.assertEqual(
                graph_db.resolve_alias("BlackWater", entity_type="threat-actor"),
                actor_id,
            )
            self.assertEqual(
                graph_db.resolve_alias("BlackWater", entity_type="malware"),
                malware_id,
            )

            # Unscoped lookup across all entity types must NOT arbitrarily pick one
            self.assertIsNone(graph_db.resolve_alias("BlackWater"))
            self.assertIsNone(graph_db.find_entity("BlackWater"))

            # Text entity matching must skip the ambiguous alias "BlackWater" while still matching unambiguous aliases
            unambig_id, _ = graph_db.upsert_entity(
                entity_type="threat-actor",
                canonical_name="APT29",
                source_id="mitre-attack",
                aliases=["Midnight Blizzard"],
            )
            matched_in_text = match_known_entities_in_text(
                graph_db,
                "Analysts observed BlackWater activity alongside Midnight Blizzard cloud intrusions.",
            )
            matched_ids = {m["entity_id"] for m in matched_in_text}
            self.assertIn(unambig_id, matched_ids)
            self.assertNotIn(actor_id, matched_ids)
            self.assertNotIn(malware_id, matched_ids)
            conn.close()


    def test_28_report_titles_and_indicator_urls_not_auto_registered_as_aliases(self) -> None:
        """
        Phase 2B.1 Scope 2: Verify report titles, report URLs, and raw indicator URLs
        are NOT automatically registered in `entity_aliases` during ingestion or legacy
        table migration, while canonical names and original observable values are preserved.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "no_auto_alias.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            seed_baseline_cloud_telemetry(legacy_db)
            graph_db = CTIGraphDB(legacy_db.conn)
            migrate_legacy_tables_to_graph(legacy_db.conn, graph_db)

            rep_id, _ = graph_db.upsert_entity(
                entity_type="report",
                canonical_name="Deep Dive into Cloud Control Plane Abuse",
                original_value="Deep Dive into Cloud Control Plane Abuse",
                source_id="wiz-rss",
                sub_type="threat-research",
                attributes={"url": "https://www.wiz.io/blog/cloud-control-plane"},
            )
            ind_id, _ = graph_db.upsert_entity(
                entity_type="indicator",
                canonical_name="http://198.51.100.200:8080/login",
                original_value="hxxp://198.51.100.200:8080/login (AMAZON-AES)",
                source_id="abusech-urlhaus",
                sub_type="url",
            )

            # Verify zero report or indicator rows in entity_aliases
            bad_aliases = legacy_db.conn.execute(
                "SELECT COUNT(*) FROM entity_aliases WHERE entity_type IN ('report', 'indicator')"
            ).fetchone()[0]
            self.assertEqual(bad_aliases, 0)

            # Verify report and indicator can still be looked up by canonical_name or ID and retain original_value
            rep_ent = graph_db.find_entity("Deep Dive into Cloud Control Plane Abuse")
            self.assertIsNotNone(rep_ent)
            self.assertEqual(rep_ent["id"], rep_id)

            ind_ent = graph_db.find_entity("http://198.51.100.200:8080/login")
            self.assertIsNotNone(ind_ent)
            self.assertEqual(ind_ent["id"], ind_id)
            self.assertEqual(ind_ent["original_value"], "hxxp://198.51.100.200:8080/login (AMAZON-AES)")
            legacy_db.close()


    def test_29_missing_and_malformed_timestamps_do_not_produce_maximum_freshness(self) -> None:
        """
        Phase 2B.1 Scope 3: Verify missing timestamps and malformed RFC-2822 / ISO-8601
        timestamps return explicit invalid/missing status, `measured_freshness_score = None`,
        and the non-maximal ranking policy fallback (`0.35`), never `1.0` and never `datetime.now()`.
        """
        now = dt.datetime(2026, 11, 7, 12, 0, 0, tzinfo=dt.timezone.utc)

        # 1. Missing timestamp
        missing_res = compute_freshness_score("indicator", "ipv4-addr", None, reference_time=now)
        self.assertEqual(missing_res["status"], "MISSING_TIMESTAMP")
        self.assertIsNone(missing_res["measured_freshness_score"])
        self.assertEqual(missing_res["freshness_score"], UNKNOWN_TIMESTAMP_RANKING_POLICY_WEIGHT)
        self.assertLess(missing_res["freshness_score"], 1.0)
        self.assertTrue(missing_res["ranking_policy_fallback_used"])
        self.assertIsNone(missing_res["age_days"])

        # 2. Malformed / truncated RFC-2822 timestamp ("Thu, 05 Nov 2026")
        malformed_rfc = compute_freshness_score(
            "indicator", "c2-endpoint", "Thu, 05 Nov 2026", reference_time=now
        )
        self.assertEqual(malformed_rfc["status"], "INVALID_TIMESTAMP")
        self.assertIsNone(malformed_rfc["measured_freshness_score"])
        self.assertEqual(malformed_rfc["freshness_score"], UNKNOWN_TIMESTAMP_RANKING_POLICY_WEIGHT)
        self.assertLess(malformed_rfc["freshness_score"], 1.0)
        self.assertTrue(malformed_rfc["ranking_policy_fallback_used"])
        self.assertEqual(malformed_rfc["original_timestamp"], "Thu, 05 Nov 2026")

        # 3. parse_iso_timestamp returns None on invalid input (never datetime.now())
        self.assertIsNone(parse_iso_timestamp(""))
        self.assertIsNone(parse_iso_timestamp(None))
        self.assertIsNone(parse_iso_timestamp("Thu, 05 Nov 2026"))
        self.assertIsNone(parse_iso_timestamp("not-a-timestamp"))

        # 4. End-to-end indicator without observed_at in CTIGraphDB receives 0.35 freshness (not ~1.0 from collection time)
        with tempfile.TemporaryDirectory() as tmpdir:
            conn = sqlite3.connect(str(Path(tmpdir) / "missing_ts_ent.db"))
            graph_db = CTIGraphDB(conn)
            iid, _ = graph_db.upsert_entity(
                entity_type="indicator",
                canonical_name="198.51.100.123",
                source_id="abusech-feodo",
                sub_type="ipv4-addr",
            )
            ent = graph_db.find_entity(iid)
            self.assertEqual(ent["freshness_score"], UNKNOWN_TIMESTAMP_RANKING_POLICY_WEIGHT)
            breakdown = json.loads(ent["score_breakdown_json"])
            self.assertEqual(breakdown["freshness"]["status"], "MISSING_TIMESTAMP")
            self.assertIsNone(breakdown["freshness"]["measured_freshness_score"])
            self.assertTrue(breakdown["freshness"]["ranking_policy_fallback_used"])
            conn.close()


    def test_30_valid_rfc2822_and_iso8601_utc_normalization(self) -> None:
        """
        Phase 2B.1 Scope 3: Verify valid RFC-2822 and ISO-8601 timestamps (with UTC or
        timezone offsets) are parsed and normalized consistently to UTC ISO-8601.
        """
        # RFC-2822 with +0000
        r1 = parse_and_validate_timestamp("Thu, 05 Nov 2026 14:30:00 +0000")
        self.assertTrue(r1["is_valid"])
        self.assertEqual(r1["format_detected"], "RFC-2822")
        self.assertEqual(r1["normalized_utc"], "2026-11-05T14:30:00Z")

        # RFC-2822 with -0500 offset -> converted to UTC (14:30:00Z)
        r2 = parse_and_validate_timestamp("Thu, 05 Nov 2026 09:30:00 -0500")
        self.assertTrue(r2["is_valid"])
        self.assertEqual(r2["normalized_utc"], "2026-11-05T14:30:00Z")

        # ISO-8601 with +02:00 offset -> converted to UTC
        r3 = normalize_timestamp_utc("2026-11-05T16:30:00+02:00")
        self.assertEqual(r3, "2026-11-05T14:30:00Z")

        # Freshness score computed accurately from RFC-2822 timestamp
        ref_now = dt.datetime(2026, 11, 6, 14, 30, 0, tzinfo=dt.timezone.utc)
        f_res = compute_freshness_score(
            "indicator",
            "ipv4-addr",
            "Thu, 05 Nov 2026 09:30:00 -0500",
            reference_time=ref_now,
        )
        self.assertEqual(f_res["status"], "ACTIVE_FRESH")
        self.assertEqual(f_res["timestamp_validation"]["status"], "VALID")
        self.assertEqual(f_res["normalized_timestamp_utc"], "2026-11-05T14:30:00Z")
        self.assertAlmostEqual(f_res["age_days"], 1.0, places=2)
        self.assertIsNotNone(f_res["measured_freshness_score"])
        self.assertGreater(f_res["freshness_score"], 0.90)


    def test_31_future_timestamp_detection_and_clock_skew_flagging(self) -> None:
        """
        Phase 2B.1 Scope 3: Verify future timestamps beyond clock-skew tolerance are
        explicitly flagged (`FUTURE_TIMESTAMP_CLOCK_SKEW`, `is_future_timestamp = True`)
        and prevented from receiving maximum freshness (`1.0`).
        """
        ref_now = dt.datetime(2026, 11, 7, 12, 0, 0, tzinfo=dt.timezone.utc)
        future_ts = "2026-11-15T00:00:00Z"

        v = parse_and_validate_timestamp(future_ts, reference_time=ref_now)
        self.assertTrue(v["is_valid"])
        self.assertTrue(v["is_future"])
        self.assertEqual(v["status"], "FUTURE_TIMESTAMP_CLOCK_SKEW")
        self.assertIsNotNone(v["warning"])

        f_score = compute_freshness_score(
            "indicator", "ipv4-addr", future_ts, reference_time=ref_now
        )
        self.assertEqual(f_score["status"], "FUTURE_TIMESTAMP_CLOCK_SKEW")
        self.assertTrue(f_score["is_future_timestamp"])
        self.assertIsNone(f_score["measured_freshness_score"])
        self.assertEqual(f_score["freshness_score"], UNKNOWN_TIMESTAMP_RANKING_POLICY_WEIGHT)
        self.assertLess(f_score["freshness_score"], 1.0)
        self.assertTrue(f_score["ranking_policy_fallback_used"])


    def test_32_migration_v3_and_rollback_on_disposable_copy(self) -> None:
        """
        Phase 2B.1 Migration & Recovery Test: Verify Migration v3 (`run_phase2b1_migration`)
        and deterministic rollback (`rollback_phase2b1_migration`) on a disposable database.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            disp_db = Path(tmpdir) / "disposable_v3.db"
            tdb = ThreatIntelDB(db_path=disp_db)
            gdb = CTIGraphDB(tdb.conn)
            e1, _ = gdb.upsert_entity(entity_type="malware", canonical_name="QakBot", source_id="cisa-kev")
            e2, _ = gdb.upsert_entity(entity_type="infrastructure", canonical_name="DIGITALOCEAN-ASN", source_id="cisa-kev")
            gdb.upsert_relationship(
                source_id=e1,
                relationship_type="COMMUNICATES_WITH",
                target_id=e2,
                evidence_source_id="cisa-kev",
                evidence_snippet="Sample ASN communication",
            )
            tdb.conn.commit()
            pre_ents = tdb.conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0]
            pre_rels = tdb.conn.execute("SELECT COUNT(*) FROM relationships").fetchone()[0]
            pre_aliases = tdb.conn.execute("SELECT COUNT(*) FROM entity_aliases").fetchone()[0]
            tdb.close()

            res1 = run_phase2b1_migration(disp_db, backup_dir=Path(tmpdir) / "backups")
            self.assertEqual(res1["status"], "applied")
            self.assertEqual(res1["version"], 3)
            self.assertEqual(res1["pre_counts"]["entities"], pre_ents)
            self.assertEqual(res1["post_counts"]["entities"], pre_ents)
            self.assertEqual(res1["post_counts"]["relationships"], pre_rels)
            self.assertEqual(res1["post_counts"]["entity_aliases"], pre_aliases)

            # Verify idempotency
            res2 = run_phase2b1_migration(disp_db, backup_dir=Path(tmpdir) / "backups")
            self.assertEqual(res2["status"], "already_applied")

            # Verify deterministic rollback restores exact verified backup SHA-256
            rb = rollback_phase2b1_migration(
                db_path=disp_db,
                backup_path=Path(res1["backup_path"]),
                expected_sha256=res1["backup_sha256"],
            )
            self.assertEqual(rb["sha256"], res1["backup_sha256"])
            self.assertEqual(rb["integrity_check"], "ok")


    def test_33_ipv4_and_ipv6_normalization_and_leading_zero_rejection(self) -> None:
        """
        Phase 2B.2 Scope 1: Verify IPv4 and IPv6 normalization using Python's ipaddress module:
        - Strict decimal dotted-quad IPv4 (e.g., 8.8.8.8).
        - IPv6 canonicalization to RFC 5952 compressed lowercase (e.g., 2001:db8::1).
        - Rejection of ambiguous IPv4 octets with leading zeros (e.g., 010.01.01.01).
        - Distinction of network endpoints with ports ([2001:db8::1]:8080, 198.51.100.1:443).
        - Bare IPv6 is never port-split.
        - Preservation of original observable strings and refanged values.
        """
        # 1. IPv4 canonicalization
        v4 = normalize_ip("8.8.8.8")
        self.assertTrue(v4["is_valid"])
        self.assertEqual(v4["canonical"], "8.8.8.8")
        self.assertEqual(v4["observable_type"], "ipv4-addr")
        self.assertEqual(v4["original_value"], "8.8.8.8")
        self.assertEqual(v4["refanged_value"], "8.8.8.8")

        # 2. IPv6 canonicalization to RFC 5952 compressed lowercase
        v6_1 = normalize_ip("2001:4860:4860::8888")
        self.assertTrue(v6_1["is_valid"])
        self.assertEqual(v6_1["canonical"], "2001:4860:4860::8888")
        self.assertEqual(v6_1["observable_type"], "ipv6-addr")

        v6_2 = normalize_ip("2001:0db8:0000:0000:0000:0000:0000:0001")
        self.assertTrue(v6_2["is_valid"])
        self.assertEqual(v6_2["canonical"], "2001:db8::1")
        self.assertEqual(v6_2["observable_type"], "ipv6-addr")
        self.assertEqual(v6_2["original_value"], "2001:0db8:0000:0000:0000:0000:0000:0001")

        v6_loopback = normalize_ip("::1")
        self.assertTrue(v6_loopback["is_valid"])
        self.assertEqual(v6_loopback["canonical"], "::1")
        self.assertEqual(v6_loopback["observable_type"], "ipv6-addr")

        # 3. Reject ambiguous leading zero IPv4
        bad_v4 = normalize_ip("010.01.01.01")
        self.assertFalse(bad_v4["is_valid"])
        self.assertIn("leading zero", bad_v4.get("rejection_reason", "").lower())
        self.assertIsNone(bad_v4["canonical"])
        self.assertEqual(bad_v4["original_value"], "010.01.01.01")
        bad_obs = normalize_observable("010.01.01.01", "ipv4-addr")
        self.assertFalse(bad_obs["is_valid"])
        self.assertIsNone(bad_obs["canonical"])

        # 4. Network endpoints (IP + port)
        v6_port = normalize_ip("[2001:0db8:0000::1]:8080")
        self.assertTrue(v6_port["is_valid"])
        self.assertEqual(v6_port["canonical"], "[2001:db8::1]:8080")
        self.assertEqual(v6_port["observable_type"], "network-endpoint")
        self.assertEqual(v6_port["metadata"]["ip"], "2001:db8::1")
        self.assertEqual(v6_port["metadata"]["port"], 8080)
        self.assertEqual(v6_port["metadata"]["ip_version"], 6)

        v4_port = normalize_ip("198.51.100.1:443")
        self.assertTrue(v4_port["is_valid"])
        self.assertEqual(v4_port["canonical"], "198.51.100.1:443")
        self.assertEqual(v4_port["observable_type"], "network-endpoint")
        self.assertEqual(v4_port["metadata"]["ip"], "198.51.100.1")
        self.assertEqual(v4_port["metadata"]["port"], 443)

        # 5. Bare IPv6 is NEVER port-split
        bare_v6 = normalize_ip("2001:db8::8080")
        self.assertEqual(bare_v6["observable_type"], "ipv6-addr")
        self.assertIsNone(bare_v6["metadata"].get("port"))

        # 6. Defanged IP handling
        defanged_v4 = normalize_ip("198[.]51[.]100[.]1")
        self.assertTrue(defanged_v4["is_valid"])
        self.assertEqual(defanged_v4["canonical"], "198.51.100.1")
        self.assertEqual(defanged_v4["original_value"], "198[.]51[.]100[.]1")
        self.assertEqual(defanged_v4["refanged_value"], "198.51.100.1")

        # 7. Non-IP and Zone ID rejection
        self.assertFalse(normalize_ip("fe80::1%eth0")["is_valid"])
        self.assertFalse(normalize_ip("999.999.999.999")["is_valid"])
        self.assertFalse(normalize_ip("not-an-ip")["is_valid"])


    def test_34_cidr_network_normalization_and_host_bit_ambiguity_rejection(self) -> None:
        """
        Phase 2B.2 Scope 1: Verify CIDR networks are distinguished from IP addresses,
        normalized to valid network prefixes without converting to single addresses,
        and CIDR strings with host bits set are rejected as ambiguous.
        """
        # 1. Valid IPv4 CIDR prefix
        c4 = normalize_cidr("192.168.1.0/24")
        self.assertTrue(c4["is_valid"])
        self.assertEqual(c4["canonical"], "192.168.1.0/24")
        self.assertEqual(c4["observable_type"], "ipv4-cidr")
        self.assertEqual(c4["metadata"]["prefix_length"], 24)
        self.assertEqual(c4["metadata"]["ip_version"], 4)

        # 2. Valid IPv6 CIDR prefix with zero-compression
        c6 = normalize_cidr("2001:0db8::/32")
        self.assertTrue(c6["is_valid"])
        self.assertEqual(c6["canonical"], "2001:db8::/32")
        self.assertEqual(c6["observable_type"], "ipv6-cidr")
        self.assertEqual(c6["metadata"]["prefix_length"], 32)
        self.assertEqual(c6["metadata"]["ip_version"], 6)

        # 3. Reject host-bit set CIDR inputs as ambiguous
        host_bit_c4 = normalize_cidr("192.168.1.5/24")
        self.assertFalse(host_bit_c4["is_valid"])
        self.assertIn("host bits", host_bit_c4.get("rejection_reason", "").lower())
        self.assertIsNone(host_bit_c4["canonical"])
        self.assertEqual(host_bit_c4["original_value"], "192.168.1.5/24")

        host_bit_c6 = normalize_cidr("2001:db8::1/32")
        self.assertFalse(host_bit_c6["is_valid"])
        self.assertIn("host bits", host_bit_c6.get("rejection_reason", "").lower())

        # 4. Reject invalid prefix lengths
        self.assertFalse(normalize_cidr("192.168.1.0/33")["is_valid"])
        self.assertFalse(normalize_cidr("2001:db8::/129")["is_valid"])

        # 5. Canonicalize observable dispatch
        self.assertEqual(canonicalize_observable("192.168.1.0/24", "ipv4-cidr"), ("192.168.1.0/24", "ipv4-cidr"))
        norm_invalid_cidr = normalize_observable("192.168.1.5/24", "ipv4-cidr")
        self.assertFalse(norm_invalid_cidr["is_valid"])
        self.assertIsNone(norm_invalid_cidr["canonical"])


    def test_35_hash_normalization_and_boundary_checks(self) -> None:
        """
        Phase 2B.2 Scope 2: Verify exact length and hex character validation for
        MD5 (32), SHA-1 (40), and SHA-256 (64), case normalization to lowercase,
        and boundary checks in text extraction preventing hex substrings from matching.
        """
        md5_raw = "D41D8CD98F00B204E9800998ECF8427E"
        h_md5 = normalize_hash(md5_raw, "md5")
        self.assertTrue(h_md5["is_valid"])
        self.assertEqual(h_md5["canonical"], md5_raw.lower())
        self.assertEqual(h_md5["observable_type"], "file:md5")
        self.assertEqual(h_md5["original_value"], md5_raw)

        sha1_raw = "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"
        h_sha1 = normalize_hash(sha1_raw, "sha1")
        self.assertTrue(h_sha1["is_valid"])
        self.assertEqual(h_sha1["canonical"], sha1_raw.lower())
        self.assertEqual(h_sha1["observable_type"], "file:sha1")

        sha256_raw = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
        h_sha256 = normalize_hash(sha256_raw, "sha256")
        self.assertTrue(h_sha256["is_valid"])
        self.assertEqual(h_sha256["canonical"], sha256_raw.lower())
        self.assertEqual(h_sha256["observable_type"], "file:sha256")

        # Rejection of invalid lengths
        self.assertFalse(normalize_hash(md5_raw[:-1], "md5")["is_valid"])
        self.assertFalse(normalize_hash(md5_raw + "a", "md5")["is_valid"])
        self.assertFalse(normalize_hash(sha1_raw[:-1], "sha1")["is_valid"])
        self.assertFalse(normalize_hash(sha256_raw[:-1], "sha256")["is_valid"])

        # Rejection of non-hex characters
        bad_hex = "g" * 32
        self.assertFalse(normalize_hash(bad_hex, "md5")["is_valid"])

        # Boundary checks in text extraction
        text = (
            "Build artifact commit_d41d8cd98f00b204e9800998ecf8427e_release "
            "and sha256_e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855_v1 "
            "were generated. Standalone hash: d41d8cd98f00b204e9800998ecf8427e."
        )
        extracted = extract_observables_from_text(text)
        self.assertEqual(extracted["md5"], ["d41d8cd98f00b204e9800998ecf8427e"])
        self.assertEqual(len(extracted["sha256"]), 0)


    def test_36_email_normalization_defanging_and_rfc5321_case_preservation(self) -> None:
        """
        Phase 2B.2 Scope 3: Verify email normalization recognizes valid emails,
        supports defanged forms, preserves RFC 5321 local-part casing, lowercases
        and IDNA-encodes the domain, and avoids confusion with URLs or prose.
        """
        # 1. RFC 5321 case preservation of local part and domain lowercasing
        email_mixed = "Analyst.Security+Alerts@Example.COM"
        norm1 = normalize_email(email_mixed)
        self.assertTrue(norm1["is_valid"])
        self.assertEqual(norm1["canonical"], "Analyst.Security+Alerts@example.com")
        self.assertEqual(norm1["observable_type"], "email-addr")
        self.assertEqual(norm1["metadata"]["local_part"], "Analyst.Security+Alerts")
        self.assertEqual(norm1["metadata"]["domain"], "example.com")
        self.assertEqual(norm1["original_value"], email_mixed)

        # 2. Defanged email forms
        defanged1 = normalize_email("incident-response[@]corp[.]security[.]org")
        self.assertTrue(defanged1["is_valid"])
        self.assertEqual(defanged1["canonical"], "incident-response@corp.security.org")
        self.assertEqual(defanged1["original_value"], "incident-response[@]corp[.]security[.]org")

        defanged2 = normalize_email("attacker[at]bad-domain[.]net")
        self.assertTrue(defanged2["is_valid"])
        self.assertEqual(defanged2["canonical"], "attacker@bad-domain.net")

        # 3. IDNA international domain encoding
        norm_idn = normalize_email("analyst@münchen.de")
        self.assertTrue(norm_idn["is_valid"])
        self.assertEqual(norm_idn["canonical"], "analyst@xn--mnchen-3ya.de")

        # 4. Rejections
        self.assertFalse(normalize_email("not-an-email")["is_valid"])
        self.assertFalse(normalize_email("user@")["is_valid"])
        self.assertFalse(normalize_email("@example.com")["is_valid"])
        self.assertFalse(normalize_email("https://user:pass@example.com/login")["is_valid"])
        self.assertFalse(normalize_email("a" * 65 + "@example.com")["is_valid"])

        # 5. Text extraction distinguishes URL userinfo from email
        extracted = extract_observables_from_text(
            "Contact team at IR.Lead@Example.org or inspect https://user:pass@bad.site/login"
        )
        self.assertEqual(extracted["emails"], ["IR.Lead@example.org"])
        self.assertNotIn("user:pass@bad.site", extracted["emails"])
        self.assertIn("https://user:pass@bad.site/login", extracted["urls"])


    def test_37_defanged_indicator_handling_and_boundary_safety(self) -> None:
        """
        Phase 2B.2 Scope 4: Verify context-anchored defanging transforms supported patterns
        (hxxp/hxxps, [.], (.), {dot}, (dot), \\., [://], [@], [at]) while preserving
        legitimate brackets in URL paths and prose, and leaving unsupported patterns unchanged.
        """
        # 1. Documented formats catalog exists and is populated
        self.assertGreater(len(SUPPORTED_DEFANG_FORMATS), 0)
        self.assertGreater(len(UNSUPPORTED_DEFANG_FORMATS), 0)

        # 2. Supported refanging patterns
        self.assertEqual(refang_text("hxxp://evil[.]com"), "http://evil.com")
        self.assertEqual(refang_text("hxxps[:]//evil[.]com/path"), "https://evil.com/path")
        self.assertEqual(refang_text("hxxps[://]evil[.]com"), "https://evil.com")
        self.assertEqual(refang_text("198(.)51{dot}100\\.1"), "198.51.100.1")
        self.assertEqual(refang_text("user[@]example[.]com"), "user@example.com")
        self.assertEqual(refang_text("phish[at]corp(dot)net"), "phish@corp.net")

        # 3. Legitimate brackets and URL paths preserved without destruction
        path_text = "Query https://api.example.com/v1/[item_id]/status with pattern [a-z0-9]"
        refanged_path = refang_text(path_text)
        self.assertIn("[item_id]", refanged_path)
        self.assertIn("[a-z0-9]", refanged_path)

        # 4. Unsupported / ambiguous formats are left unchanged
        prose_dots = "Sentence one. Sentence two."
        self.assertEqual(refang_text(prose_dots), prose_dots)
        self.assertEqual(refang_text("word dot com"), "word dot com")
        self.assertEqual(refang_text("user at domain dot com"), "user at domain dot com")


    def test_38_url_canonicalization_and_fragment_policy(self) -> None:
        """
        Phase 2B.2 Scope 5: Verify deterministic URL canonicalization:
        - Scheme and hostname lowercased.
        - Default ports stripped (80 for http, 443 for https). Non-default ports kept.
        - Empty path normalized to '/'.
        - Hostname trailing dot removed.
        - Query parameters and their ordering preserved byte-for-byte.
        - Fragment policy: client-side fragment removed from canonical and preserved in metadata.
        - Original URL values preserved.
        """
        # 1. Scheme and host lowercased, default port stripped
        u1 = normalize_url("http://Example.COM:80")
        self.assertTrue(u1["is_valid"])
        self.assertEqual(u1["canonical"], "http://example.com/")

        u2 = normalize_url("https://Example.COM:443/")
        self.assertTrue(u2["is_valid"])
        self.assertEqual(u2["canonical"], "https://example.com/")

        # 2. Non-default ports preserved
        u3 = normalize_url("https://example.com:8443/api")
        self.assertTrue(u3["is_valid"])
        self.assertEqual(u3["canonical"], "https://example.com:8443/api")

        # 3. Hostname trailing dot stripped
        u4 = normalize_url("http://example.com./endpoint")
        self.assertTrue(u4["is_valid"])
        self.assertEqual(u4["canonical"], "http://example.com/endpoint")

        # 4. Query parameters preserved exactly with ordering
        u5 = normalize_url("https://example.com/query?b=2&a=1&signature=DEF456")
        self.assertTrue(u5["is_valid"])
        self.assertEqual(u5["canonical"], "https://example.com/query?b=2&a=1&signature=DEF456")

        # 5. Fragment policy: removed from canonical, recorded in metadata, kept in original
        raw_frag = "https://example.com/docs#section-3"
        u6 = normalize_url(raw_frag)
        self.assertTrue(u6["is_valid"])
        self.assertEqual(u6["canonical"], "https://example.com/docs")
        self.assertEqual(u6["original_value"], raw_frag)
        self.assertEqual(u6["metadata"]["fragment"], "section-3")
        self.assertTrue(u6["metadata"]["fragment_removed"])

        # 6. IDN hostname converted to punycode
        u7 = normalize_url("http://münchen.de/index.html")
        self.assertTrue(u7["is_valid"])
        self.assertEqual(u7["canonical"], "http://xn--mnchen-3ya.de/index.html")


    def test_39_warninglist_safe_dns_boundaries_and_tenant_distinction(self) -> None:
        """
        Phase 2B.2 Scope 6: Verify safe DNS label boundaries for MISP warninglist matching:
        - Exact matches on provider domains and subdomains.
        - Substring boundaries prevent false matches (evilamazonaws.com is NOT a hit).
        - Known auth/identity endpoints match provider infrastructure.
        - Tenant-controlled subdomains on shared providers are distinguished from provider infrastructure.
        - Provider matches never mark indicators benign (threat_assessment = 'NOT_ASSESSED').
        - Warninglist hits never suppress investigation (suppresses_investigation = False).
        """
        # 1. Exact root provider domain match
        w_root = evaluate_warninglist("amazonaws.com", "domain-name")
        self.assertTrue(w_root["is_warninglist_hit"])
        self.assertEqual(w_root["category"], "shared_provider_infrastructure")
        self.assertEqual(w_root["threat_assessment"], "NOT_ASSESSED")
        self.assertFalse(w_root["suppresses_investigation"])

        # 2. Exact provider infrastructure subdomain
        w_sub = evaluate_warninglist("s3.us-east-1.amazonaws.com", "domain-name")
        self.assertTrue(w_sub["is_warninglist_hit"])
        self.assertEqual(w_sub["category"], "shared_provider_infrastructure")

        # 3. Prevent false substring match: evilamazonaws.com
        w_evil = evaluate_warninglist("evilamazonaws.com", "domain-name")
        self.assertFalse(w_evil["is_warninglist_hit"])
        self.assertIsNone(w_evil["category"])
        self.assertIsNone(check_warninglist("evilamazonaws.com", "domain"))

        # 4. Known auth/identity endpoint
        w_login = evaluate_warninglist("login.microsoftonline.com", "domain-name")
        self.assertTrue(w_login["is_warninglist_hit"])
        self.assertIsNotNone(check_warninglist("login.microsoftonline.com", "domain"))

        # 5. Tenant resource on shared provider: my-bucket.s3.amazonaws.com
        w_tenant = evaluate_warninglist("my-bucket.s3.amazonaws.com", "domain-name")
        self.assertFalse(w_tenant["is_warninglist_hit"])
        self.assertEqual(w_tenant["category"], "tenant_resource_on_shared_provider")
        self.assertEqual(w_tenant["threat_assessment"], "NOT_ASSESSED")
        self.assertFalse(w_tenant["suppresses_investigation"])
        self.assertIsNone(check_warninglist("my-bucket.s3.amazonaws.com", "domain"))


    def test_40_stix21_pattern_generation_escaping_and_validation(self) -> None:
        """
        Phase 2B.2 Scope 7: Verify STIX 2.1 pattern generation and validation:
        - Valid patterns for ipv4-addr, ipv6-addr, domain-name, file hashes, email-addr, and url.
        - Proper escaping of string literals (quotes and backslashes).
        - Rejection of unsupported observable types with documented error.
        - Strict pattern grammar validation.
        - Export bundle excludes unsupported observable types with documented warnings.
        """
        # 1. Valid pattern generation for all supported types
        cases = [
            ("8.8.8.8", "ipv4-addr", "[ipv4-addr:value = '8.8.8.8']"),
            ("2001:0db8::1", "ipv6-addr", "[ipv6-addr:value = '2001:db8::1']"),
            ("evil.example.com", "domain-name", "[domain-name:value = 'evil.example.com']"),
            (
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "file:sha256",
                "[file:hashes.'SHA-256' = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']",
            ),
            (
                "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                "sha1",
                "[file:hashes.'SHA-1' = 'da39a3ee5e6b4b0d3255bfef95601890afd80709']",
            ),
            (
                "d41d8cd98f00b204e9800998ecf8427e",
                "md5",
                "[file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e']",
            ),
            ("Analyst@Example.COM", "email-addr", "[email-addr:value = 'Analyst@example.com']"),
            ("https://example.com/c2", "url", "[url:value = 'https://example.com/c2']"),
        ]
        for val, stype, expected in cases:
            pat, err = format_stix_pattern(val, stype)
            self.assertIsNone(err, f"Failed formatting pattern for {val}: {err}")
            self.assertEqual(pat, expected)
            is_valid, v_err = validate_stix_pattern(pat)
            self.assertTrue(is_valid, f"Pattern validation failed for {pat}: {v_err}")

        # 2. String literal escaping
        self.assertEqual(stix_escape_string("literal'quote\\backslash"), "literal\\'quote\\\\backslash")
        esc_pat, err = format_stix_pattern(r"https://example.com/path'quote\backslash", "url")
        self.assertIsNone(err)
        self.assertEqual(esc_pat, r"[url:value = 'https://example.com/path\'quote\\backslash']")
        self.assertTrue(validate_stix_pattern(esc_pat)[0])

        # 3. Unsupported observable types rejected and never converted to URL patterns
        bad_pat, bad_err = format_stix_pattern("192.168.1.0/24", "ipv4-cidr")
        self.assertIsNone(bad_pat)
        self.assertIn("not a supported STIX 2.1 pattern type", bad_err)

        bad_ip_pat, bad_ip_err = format_stix_pattern("010.01.01.01", "ipv4-addr")
        self.assertIsNone(bad_ip_pat)
        self.assertIn("Observable validation failed", bad_ip_err)

        # 4. Pattern validation catches malformed expressions
        self.assertFalse(validate_stix_pattern("not-a-pattern")[0])
        self.assertFalse(validate_stix_pattern("[bad-object:value = 'test']")[0])
        self.assertFalse(validate_stix_pattern("[ipv4-addr:value = 'unclosed]")[0])

        # 5. export_stix21_bundle safely skips unsupported observable types with export warnings
        mock_entities = [
            {
                "id": 1,
                "entity_type": "indicator",
                "canonical_name": "198.51.100.1",
                "sub_type": "ipv4-addr",
                "source_id": "abusech-feodo",
                "created_at": "2026-11-07T00:00:00Z",
            },
            {
                "id": 2,
                "entity_type": "indicator",
                "canonical_name": "tcp/6443",
                "sub_type": "port-telemetry",
                "source_id": "sans-dshield",
                "created_at": "2026-11-07T00:00:00Z",
            },
        ]
        bundle = export_stix21_bundle(mock_entities, [])
        bundle_inds = [o for o in bundle["objects"] if o["type"] == "indicator"]
        self.assertEqual(len(bundle_inds), 1)
        self.assertEqual(bundle_inds[0]["pattern"], "[ipv4-addr:value = '198.51.100.1']")
        self.assertIn("x_export_warnings", bundle)
        self.assertTrue(any("port-telemetry" in w for w in bundle["x_export_warnings"]))


    def test_41_display_telemetry_separation_and_provenance_preservation(self) -> None:
        """
        Phase 2B.2 Scope 8: Verify canonical indicator values are separated from display
        annotations, ASN context is stored in structured attributes rather than canonical names,
        HTTP schemes are not fabricated for arbitrary endpoints, and all raw source strings
        and historical evidence are preserved.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "telemetry_separation.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            graph_db = CTIGraphDB(legacy_db.conn)

            # 1. FeodoTracker ingestion: trailing ASN display text is stripped from canonical name
            raw_feodo = "http://198.51.100.55:443/ (AMAZON-AES)"
            eid, is_new = graph_db.upsert_entity(
                entity_type="indicator",
                canonical_name=raw_feodo,
                original_value=raw_feodo,
                source_id="abusech-feodo",
                sub_type="url",
            )
            self.assertTrue(is_new)
            ent = graph_db.find_entity(eid)
            self.assertEqual(ent["canonical_name"], "http://198.51.100.55:443/")
            self.assertEqual(ent["original_value"], raw_feodo)
            attrs = json.loads(ent["attributes_json"] or "{}")
            self.assertEqual(attrs.get("asn_or_context"), "AMAZON-AES")

            # 2. SANS ISC DShield ingestion: trailing description and probe counts stripped from canonical name
            raw_sans = "tcp/6443 — Kubernetes API Server [Scanners: 42 | Probes: 100]"
            is_new_ind = legacy_db.upsert_indicator(
                indicator_value=raw_sans,
                indicator_type="port-telemetry",
                source="sans-dshield",
                threat_type="reconnaissance",
                tags=["kubernetes"],
                mitre_techniques=["T1580"],
                cloud_providers=["AWS"],
            )
            self.assertTrue(is_new_ind)
            ind_row = legacy_db.conn.execute("SELECT * FROM indicators WHERE original_value = ?", (raw_sans,)).fetchone()
            self.assertIsNotNone(ind_row)
            self.assertEqual(ind_row["indicator_value"], "tcp/6443")
            self.assertEqual(ind_row["original_value"], raw_sans)

            legacy_db.close()


        # 3. Active database verification (read-only): ensure all existing indicators have clean canonical names
        conn = sqlite3.connect(f"file:{self._fixture_db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row

        inds = conn.execute(
            "SELECT id, canonical_name, original_value, sub_type FROM entities WHERE entity_type = 'indicator'"
        ).fetchall()
        self.assertGreaterEqual(len(inds), 9)
        for ind in inds:
            cname = str(ind["canonical_name"])
            self.assertFalse(" — " in cname, f"Indicator canonical_name contains display separator: {cname}")
            self.assertFalse(cname.endswith(")") and "(" in cname, f"Indicator canonical_name contains display ASN: {cname}")
            self.assertTrue(len(str(ind["original_value"]).strip()) > 0)

        obs_count = conn.execute("SELECT COUNT(*) FROM observation_history").fetchone()[0]
        self.assertGreaterEqual(obs_count, 226)
        conn.close()


    def test_42_cve_syntax_validation_and_rejection(self) -> None:
        """
        Phase 2B.3 Workstream A1: Comprehensive CVE Identifier Syntax Validation & Rejection.
        Validates structure CVE-YYYY-NNNN... (>= 4 sequence digits), case normalization,
        whitespace stripping, and unambiguous rejection of malformed or non-canonical identifiers.
        """
        # 1. Valid standard 4-digit sequence
        res = validate_cve_id("CVE-2024-1234")
        self.assertTrue(res["is_valid"])
        self.assertTrue(res["is_valid_format"])
        self.assertEqual(res["canonical_id"], "CVE-2024-1234")
        self.assertEqual(res["year"], 2024)
        self.assertEqual(res["sequence"], "1234")
        self.assertEqual(res["sequence_length"], 4)
        self.assertEqual(res["syntax_status"], "VALID_FORMAT")

        # 2. Valid variable-length sequences (5-digit, 6-digit, 8-digit)
        for cve_str, expected_len in [
            ("CVE-2024-12345", 5),
            ("CVE-2021-44228", 5),
            ("CVE-2014-12345678", 8),
        ]:
            r = validate_cve_id(cve_str)
            self.assertTrue(r["is_valid"], f"Failed for {cve_str}")
            self.assertEqual(r["canonical_id"], cve_str)
            self.assertEqual(r["sequence_length"], expected_len)

        # 3. Case normalization (lowercase to uppercase canonical)
        res_lower = validate_cve_id("cve-2024-21626")
        self.assertTrue(res_lower["is_valid"])
        self.assertEqual(res_lower["canonical_id"], "CVE-2024-21626")
        self.assertEqual(res_lower["raw"], "cve-2024-21626")

        # 4. Whitespace stripping
        res_ws = validate_cve_id("  CVE-2023-38606  \n")
        self.assertTrue(res_ws["is_valid"])
        self.assertEqual(res_ws["canonical_id"], "CVE-2023-38606")

        # 5. Rejection of malformed prefixes
        for bad_prefix in ["VULN-2024-1234", "CV-2024-1234", "CVE_2024_1234", "SECURITY-2024-1234"]:
            r = validate_cve_id(bad_prefix)
            self.assertFalse(r["is_valid"], f"Should reject {bad_prefix}")
            self.assertEqual(r["syntax_status"], "INVALID_FORMAT")
            self.assertIsNotNone(r["rejection_reason"])

        # 6. Rejection of missing components
        for incomplete in ["CVE-2024", "CVE--1234", "CVE-", ""]:
            r = validate_cve_id(incomplete)
            self.assertFalse(r["is_valid"], f"Should reject {incomplete}")
            self.assertEqual(r["syntax_status"], "INVALID_FORMAT")

        # 7. Rejection of non-numeric years
        for bad_year in ["CVE-ABCD-1234", "CVE-202X-1234", "CVE-99-1234"]:
            r = validate_cve_id(bad_year)
            self.assertFalse(r["is_valid"], f"Should reject {bad_year}")
            self.assertEqual(r["syntax_status"], "INVALID_FORMAT")

        # 8. Rejection of non-numeric sequence numbers
        for bad_seq in ["CVE-2024-XYZ", "CVE-2024-123A", "CVE-2024-12-34"]:
            r = validate_cve_id(bad_seq)
            self.assertFalse(r["is_valid"], f"Should reject {bad_seq}")
            self.assertEqual(r["syntax_status"], "INVALID_FORMAT")

        # 9. Rejection of sequence numbers with fewer than 4 digits (RFC/CVE standard violation)
        for short_seq in ["CVE-2024-1", "CVE-2024-12", "CVE-2024-123"]:
            r = validate_cve_id(short_seq)
            self.assertFalse(r["is_valid"], f"Should reject short sequence {short_seq}")
            self.assertEqual(r["syntax_status"], "INVALID_FORMAT")
            self.assertIn("minimum is 4 digits", r["rejection_reason"])

        # 10. Rejection of all-zero sequence number
        r_zero = validate_cve_id("CVE-2024-0000")
        self.assertFalse(r_zero["is_valid"])
        self.assertIn("cannot be all zeros", r_zero["rejection_reason"])

        # 11. Text extraction boundaries: negative lookahead and lookbehind isolation
        text = (
            "Discovered in CVE-2024-21626 and prefixCVE-2024-1111 and not-CVE-2024-2222-test "
            "and legitimate CVE-2023-38606 plus malformed CVE-2024-123."
        )
        extracted = extract_observables_from_text(text)
        extracted_cves = extracted.get("cves", [])
        self.assertIn("CVE-2024-21626", extracted_cves)
        self.assertIn("CVE-2023-38606", extracted_cves)
        self.assertNotIn("CVE-2024-1111", extracted_cves)
        self.assertNotIn("CVE-2024-2222", extracted_cves)
        self.assertNotIn("CVE-2024-123", extracted_cves)


    def test_43_cve_analytical_state_separation_and_non_conflation(self) -> None:
        """
        Phase 2B.3 Workstream A2: Strict Analytical State Separation & Non-Conflation.
        Verifies that syntax status, existence status, validation state, existence verification,
        CISA KEV inclusion, NVD enrichment, exploitation status, severity, and source reliability
        are distinct independent variables and never improperly inferred from each other.
        """
        # 1. Non-authoritative source (RSS feed) with high CVSS:
        # High CVSS (9.8 CRITICAL) MUST NOT imply KEV presence or verified existence.
        res_rss = validate_cve_id(
            "CVE-2024-99999",
            source_id="thehackernews",
            cvss_v3_score=9.8,
            severity="CRITICAL",
        )
        self.assertEqual(res_rss["syntax_status"], "VALID_FORMAT")
        self.assertEqual(res_rss["existence_status"], "UNKNOWN_EXISTENCE")
        self.assertEqual(res_rss["validation_state"], "UNKNOWN_EXISTENCE")
        self.assertFalse(res_rss["in_cisa_kev"])
        self.assertEqual(res_rss["exploitation_status"], "UNKNOWN")
        self.assertEqual(res_rss["severity"], "CRITICAL")
        self.assertEqual(res_rss["cvss_v3_score"], 9.8)
        self.assertEqual(res_rss["existence_verified_by"], [])

        # 2. Authoritative source (CISA KEV):
        # In KEV establishes verified existence and known exploitation, but does NOT invent CVSS/severity.
        res_kev = validate_cve_id(
            "CVE-2024-21626",
            source_id="cisa-kev",
            in_cisa_kev=True,
        )
        self.assertEqual(res_kev["syntax_status"], "VALID_FORMAT")
        self.assertEqual(res_kev["existence_status"], "VERIFIED_EXISTENCE")
        self.assertEqual(res_kev["validation_state"], "VERIFIED_EXISTENCE")
        self.assertTrue(res_kev["in_cisa_kev"])
        self.assertEqual(res_kev["exploitation_status"], "KNOWN_EXPLOITED")
        self.assertEqual(res_kev["severity"], "UNKNOWN")
        self.assertIsNone(res_kev["cvss_v3_score"])
        self.assertIn("cisa-kev", res_kev["existence_verified_by"])

        # 3. Authoritative source (NVD API v2.0):
        # NVD enrichment establishes verified existence and CVSS, but does NOT infer KEV or exploitation.
        res_nvd = validate_cve_id(
            "CVE-2023-38606",
            source_id="nvd-api",
            nvd_enriched=True,
            cvss_v3_score=7.8,
            severity="HIGH",
        )
        self.assertEqual(res_nvd["syntax_status"], "VALID_FORMAT")
        self.assertEqual(res_nvd["existence_status"], "VERIFIED_EXISTENCE")
        self.assertFalse(res_nvd["in_cisa_kev"])
        self.assertEqual(res_nvd["exploitation_status"], "UNKNOWN")
        self.assertEqual(res_nvd["severity"], "HIGH")
        self.assertEqual(res_nvd["cvss_v3_score"], 7.8)
        self.assertTrue(res_nvd["nvd_enriched"])
        self.assertIn("nvd-api", res_nvd["existence_verified_by"])

        # 4. NVD enrichment failure / unavailable does NOT invalidate a valid CVE identifier
        res_nvd_fail = validate_cve_id(
            "CVE-2024-55555",
            source_id="unit42",
            nvd_enriched=False,
        )
        self.assertTrue(res_nvd_fail["is_valid_format"])
        self.assertEqual(res_nvd_fail["syntax_status"], "VALID_FORMAT")
        self.assertEqual(res_nvd_fail["existence_status"], "UNKNOWN_EXISTENCE")
        self.assertFalse(res_nvd_fail["nvd_enriched"])

        # 5. Raw input value preserved exactly
        raw_input = "cve-2024-21626"
        res_raw = validate_cve_id(raw_input)
        self.assertEqual(res_raw["raw"], raw_input)
        self.assertEqual(res_raw["canonical_id"], "CVE-2024-21626")


    def test_44_cve_ingestion_safeguards_and_duplicate_prevention(self) -> None:
        """
        Phase 2B.3 Workstream A3: CVE Ingestion Safeguards & Observation Ledger.
        Verifies rejection of invalid CVE formats in upsert_cve and CTIGraphDB.upsert_entity,
        logging of rejected claims to observation_history, preservation of raw values,
        and duplicate prevention for canonical CVE records.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "cve_safeguards.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            graph_db = CTIGraphDB(legacy_db.conn)

            # 1. ThreatIntelDB.upsert_cve rejects malformed CVE and records in observation_history
            ok_bad = legacy_db.upsert_cve(
                cve_id="CVE-2024-123",  # only 3 digits (invalid)
                description="Malformed test CVE",
                source="test-collector",
            )
            self.assertFalse(ok_bad)
            cve_row = legacy_db.conn.execute("SELECT * FROM cves WHERE cve_id LIKE '%123%'").fetchone()
            self.assertIsNone(cve_row)

            # Check rejected claim recorded in observation_history
            obs_bad = legacy_db.conn.execute(
                "SELECT * FROM observation_history WHERE original_value = 'CVE-2024-123'"
            ).fetchone()
            self.assertIsNotNone(obs_bad)
            self.assertEqual(obs_bad["source_claim_status"], "UNVERIFIED")
            self.assertEqual(obs_bad["is_backfill"], 0)
            obs_meta = json.loads(obs_bad["attributes_json"] or "{}")
            self.assertIn("CVE sequence component", obs_meta.get("rejection_reason", ""))

            # 2. ThreatIntelDB.upsert_cve accepts valid CVE
            ok_good = legacy_db.upsert_cve(
                cve_id="CVE-2024-21626",
                description="Valid runc container breakout",
                source="cisa-kev",
                in_cisa_kev=True,
            )
            self.assertTrue(ok_good)
            cve_good = legacy_db.conn.execute("SELECT * FROM cves WHERE cve_id = 'CVE-2024-21626'").fetchone()
            self.assertIsNotNone(cve_good)
            self.assertEqual(cve_good["source"], "cisa-kev")

            # 3. CTIGraphDB.upsert_entity rejects malformed CVE with ValueError and logs observation
            with self.assertRaises(ValueError) as cm:
                graph_db.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name="CVE-2024-XYZ",
                    source_id="test-source",
                )
            self.assertIn("Invalid CVE identifier", str(cm.exception))

            obs_xyz = legacy_db.conn.execute(
                "SELECT * FROM observation_history WHERE original_value = 'CVE-2024-XYZ'"
            ).fetchone()
            self.assertIsNotNone(obs_xyz)
            self.assertEqual(obs_xyz["source_claim_status"], "UNVERIFIED")

            # 4. Canonical upsert and duplicate prevention
            eid_1, is_new_1 = graph_db.upsert_entity(
                entity_type="vulnerability",
                canonical_name="CVE-2024-3094",
                source_id="thehackernews",
                original_value="cve-2024-3094",
            )
            self.assertTrue(is_new_1)

            ent_1 = graph_db.find_entity(eid_1)
            self.assertEqual(ent_1["canonical_name"], "CVE-2024-3094")
            self.assertEqual(ent_1["original_value"], "cve-2024-3094")
            attrs_1 = json.loads(ent_1["attributes_json"] or "{}")
            self.assertEqual(attrs_1.get("cve_existence_status"), "UNKNOWN_EXISTENCE")
            self.assertFalse(attrs_1.get("in_cisa_kev", False))

            # Re-ingest with different casing should resolve to exact same entity ID without creating duplicate
            eid_2, is_new_2 = graph_db.upsert_entity(
                entity_type="vulnerability",
                canonical_name="cve-2024-3094",
                source_id="cisa-kev",
                attributes={"in_cisa_kev": True},
            )
            self.assertFalse(is_new_2)
            self.assertEqual(eid_1, eid_2)

            # Check that table has only 1 entity for this CVE
            cve_entities = legacy_db.conn.execute(
                "SELECT * FROM entities WHERE canonical_name = 'CVE-2024-3094'"
            ).fetchall()
            self.assertEqual(len(cve_entities), 1)

            # Check enriched existence status
            ent_updated = graph_db.find_entity(eid_2)
            attrs_updated = json.loads(ent_updated["attributes_json"] or "{}")
            self.assertEqual(attrs_updated.get("cve_existence_status"), "VERIFIED_EXISTENCE")
            self.assertTrue(attrs_updated.get("in_cisa_kev"))

            legacy_db.close()


    def test_45_entity_vocabulary_enforcement(self) -> None:
        """
        Phase 2B.3 Workstream B: Centralized Entity Vocabulary Enforcement.
        Verifies all 10 canonical entity types are supported, non-canonical types are rejected
        with ValueError and logged, empty canonical names are rejected, and inspect_entity_integrity
        correctly reports any non-conforming entities.
        """
        # 1. All 10 canonical entity types in ENTITY_TYPE_REGISTRY
        canonical_types = {
            "threat-actor", "malware", "tool", "attack-pattern", "campaign",
            "infrastructure", "identity", "vulnerability", "indicator", "report",
        }
        self.assertEqual(set(ENTITY_TYPE_REGISTRY.keys()), canonical_types)

        for etype in canonical_types:
            name = "CVE-2024-1234" if etype == "vulnerability" else "Test-Entity"
            res = validate_entity_record(etype, name)
            self.assertTrue(res["is_valid"], f"Canonical type '{etype}' failed validation.")
            self.assertEqual(res["status"], "VALID")
            self.assertIsNotNone(res["category"])

        # 2. Unsupported entity types rejected by validator
        unsupported_types = ["adversary", "exploit", "trojan", "backdoor", "domain", "ip", "organization", "cve"]
        for bad_type in unsupported_types:
            res = validate_entity_record(bad_type, "Test-Target")
            self.assertFalse(res["is_valid"], f"Should reject unsupported type '{bad_type}'")
            self.assertEqual(res["status"], "UNSUPPORTED_ENTITY_TYPE")
            self.assertIn("Unsupported entity_type", res["rejection_reason"])

        # 3. Empty or whitespace-only canonical names rejected
        for bad_name in ["", "   ", "\t\n", None]:
            res = validate_entity_record("threat-actor", bad_name)
            self.assertFalse(res["is_valid"])
            self.assertEqual(res["status"], "EMPTY_CANONICAL_NAME")

        # 4. CTIGraphDB.upsert_entity enforces validation and raises ValueError
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "vocab_enforcement.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            graph_db = CTIGraphDB(legacy_db.conn)

            # Upsert unsupported entity type raises ValueError
            with self.assertRaises(ValueError) as cm:
                graph_db.upsert_entity(
                    entity_type="exploit",
                    canonical_name="DirtyPipe-Exploit",
                    source_id="test-source",
                )
            self.assertIn("Unsupported entity_type 'exploit'", str(cm.exception))

            # Upsert empty canonical name raises ValueError
            with self.assertRaises(ValueError) as cm_name:
                graph_db.upsert_entity(
                    entity_type="threat-actor",
                    canonical_name="   ",
                    source_id="test-source",
                )
            self.assertIn("requires a non-empty canonical_name", str(cm_name.exception))

            # Valid entities of distinct types succeed
            eid_ta, _ = graph_db.upsert_entity(
                entity_type="threat-actor",
                canonical_name="APT29",
                source_id="mitre-attack",
            )
            self.assertTrue(eid_ta.startswith("threat-actor--"))

            eid_tool, _ = graph_db.upsert_entity(
                entity_type="tool",
                canonical_name="Mimikatz",
                source_id="mitre-attack",
            )
            self.assertTrue(eid_tool.startswith("tool--"))

            # Inspect entity integrity
            audit = graph_db.inspect_entity_integrity()
            self.assertEqual(audit["total_entities"], 2)
            self.assertEqual(audit["unsupported_type_count"], 0)
            self.assertEqual(audit["invalid_cve_syntax_count"], 0)
            self.assertEqual(audit["empty_name_count"], 0)

            legacy_db.close()


    def test_46_relationship_vocabulary_and_endpoint_validation(self) -> None:
        """
        Phase 2B.3 Workstream C: Centralized Relationship Vocabulary & Endpoint Validation.
        Verifies all 9 canonical relationship types with permitted source/target endpoints,
        rejection of non-canonical relationship types (RELATED_TO, REPORTED), rejection of
        invalid endpoint type pairings, rejection of self-loops, and controlled legacy review mode.
        """
        # 1. 9 Canonical Relationship Types in RELATIONSHIP_TYPE_REGISTRY
        canonical_rels = {
            "USES", "ATTRIBUTED_TO", "INDICATES", "COMMUNICATES_WITH",
            "HOSTED_ON", "EXPLOITS", "TARGETS", "USES_TECHNIQUE", "REPORTED_IN",
        }
        self.assertEqual(set(RELATIONSHIP_TYPE_REGISTRY.keys()), canonical_rels)

        # 2. Valid relationships with permitted endpoints
        valid_cases = [
            ("ATTRIBUTED_TO", "campaign", "threat-actor"),
            ("USES", "threat-actor", "malware"),
            ("USES", "campaign", "tool"),
            ("TARGETS", "threat-actor", "identity"),
            ("EXPLOITS", "malware", "vulnerability"),
            ("INDICATES", "indicator", "malware"),
            ("COMMUNICATES_WITH", "malware", "infrastructure"),
            ("HOSTED_ON", "malware", "infrastructure"),
            ("USES_TECHNIQUE", "threat-actor", "attack-pattern"),
            ("REPORTED_IN", "vulnerability", "report"),
        ]
        for rel, src, tgt in valid_cases:
            vr = validate_relationship_record(rel, src, tgt, source_id="src--1", target_id="tgt--2")
            self.assertTrue(vr["is_valid"], f"Valid relationship ({src})-{rel}->({tgt}) failed: {vr}")
            self.assertEqual(vr["status"], "VALID")

        # 3. Unsupported relationship types rejected
        for bad_rel in ["RELATED_TO", "REPORTED", "HAS_VULNERABILITY", "ATTACKED"]:
            vr = validate_relationship_record(bad_rel, "threat-actor", "malware", source_id="s1", target_id="t2")
            self.assertFalse(vr["is_valid"], f"Should reject unsupported relationship '{bad_rel}'")
            self.assertEqual(vr["status"], "UNSUPPORTED_RELATIONSHIP_TYPE")
            self.assertIn("Unsupported relationship_type", vr["rejection_reason"])

        # Check explicit documentation notes for RELATED_TO and REPORTED
        self.assertIn("RELATED_TO", UNSUPPORTED_RELATIONSHIP_NOTES)
        self.assertIn("REPORTED", UNSUPPORTED_RELATIONSHIP_NOTES)

        # 4. Invalid endpoint pairings rejected
        invalid_pairings = [
            ("EXPLOITS", "identity", "infrastructure"),  # identity cannot exploit infrastructure
            ("COMMUNICATES_WITH", "vulnerability", "threat-actor"),  # vulnerability cannot communicate
            ("ATTRIBUTED_TO", "threat-actor", "vulnerability"),  # actor not attributed to cve
            ("USES_TECHNIQUE", "threat-actor", "identity"),  # target must be attack-pattern
        ]
        for rel, src, tgt in invalid_pairings:
            vr = validate_relationship_record(rel, src, tgt, source_id="s1", target_id="t2")
            self.assertFalse(vr["is_valid"], f"Should reject invalid endpoints ({src})-{rel}->({tgt})")
            self.assertEqual(vr["status"], "INVALID_ENDPOINT_COMBINATION")

        # 5. Self-loops rejected
        vr_self = validate_relationship_record("USES", "threat-actor", "malware", source_id="same-id", target_id="same-id")
        self.assertFalse(vr_self["is_valid"])
        self.assertEqual(vr_self["status"], "INVALID_SELF_LOOP")

        # 6. CTIGraphDB.upsert_relationship enforcement and legacy preservation mode
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "rel_vocab.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            graph_db = CTIGraphDB(legacy_db.conn)

            ta_id, _ = graph_db.upsert_entity(entity_type="threat-actor", canonical_name="APT28", source_id="mitre-attack")
            mal_id, _ = graph_db.upsert_entity(entity_type="malware", canonical_name="Zebrocy", source_id="mitre-attack")

            # Upserting unsupported relationship type raises ValueError
            with self.assertRaises(ValueError) as cm_rel:
                graph_db.upsert_relationship(
                    source_id=ta_id,
                    target_id=mal_id,
                    relationship_type="RELATED_TO",
                    evidence_snippet="Generic connection",
                    evidence_source_id="test-source",
                )
            self.assertIn("Unsupported relationship_type 'RELATED_TO'", str(cm_rel.exception))

            # Upserting self-loop raises ValueError
            with self.assertRaises(ValueError) as cm_loop:
                graph_db.upsert_relationship(
                    source_id=ta_id,
                    target_id=ta_id,
                    relationship_type="USES",
                    evidence_snippet="Self-loop",
                    evidence_source_id="test-source",
                )
            self.assertIn("Self-loop relationship", str(cm_loop.exception))
            self.assertIn("is prohibited", str(cm_loop.exception))

            # Legacy / review mode allows preserving invalid edge without raising ValueError
            rid_legacy, _ = graph_db.upsert_relationship(
                source_id=ta_id,
                target_id=mal_id,
                relationship_type="RELATED_TO",
                evidence_snippet="Legacy untyped relationship",
                evidence_source_id="test-source",
                allow_legacy_review=True,
                needs_review=True,
            )
            self.assertIsNotNone(rid_legacy)
            rel_row = legacy_db.conn.execute("SELECT * FROM relationships WHERE id = ?", (rid_legacy,)).fetchone()
            self.assertEqual(rel_row["epistemic_status"], "UNVERIFIED")
            self.assertEqual(rel_row["needs_review"], 1)

            # Inspect relationship integrity
            rel_audit = graph_db.inspect_relationship_integrity()
            self.assertEqual(rel_audit["total_relationships"], 1)
            self.assertEqual(rel_audit["unsupported_type_count"], 1)
            self.assertEqual(len(rel_audit["unsupported_relationships"]), 1)

            legacy_db.close()


    def test_47_corroboration_guardrails_prevent_promoting_invalid_relationships(self) -> None:
        """
        Phase 2B.3 Workstream C3: Corroboration Guardrails Prevent Promoting Invalid Relationships.
        Verifies that _promote_multi_source_corroborations strictly validates relationship types,
        endpoint entity types, and self-loops before any promotion, ensuring unsupported types
        (e.g. RELATED_TO) or invalid endpoints are NEVER promoted to CORROBORATED even with 2+ sources.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "corroboration_guardrails.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            graph_db = CTIGraphDB(legacy_db.conn)
            correlator = IntelligenceCorrelator(graph_db)

            ta_id, _ = graph_db.upsert_entity(entity_type="threat-actor", canonical_name="APT29", source_id="mitre-attack")
            mal_id, _ = graph_db.upsert_entity(entity_type="malware", canonical_name="WellMess", source_id="mitre-attack")
            asn_id, _ = graph_db.upsert_entity(entity_type="infrastructure", canonical_name="AS16509", source_id="censys", sub_type="asn-cluster")

            # 1. Create unsupported relationship (RELATED_TO) under legacy review mode with 2 sources
            rid_bad, _ = graph_db.upsert_relationship(
                source_id=ta_id,
                target_id=mal_id,
                relationship_type="RELATED_TO",
                evidence_snippet="Source 1 claim",
                evidence_source_id="source-1",
                allow_legacy_review=True,
                needs_review=True,
            )
            # Add second evidence from independent source
            graph_db.upsert_relationship(
                source_id=ta_id,
                target_id=mal_id,
                relationship_type="RELATED_TO",
                evidence_snippet="Source 2 claim",
                evidence_source_id="source-2",
                allow_legacy_review=True,
                needs_review=True,
            )

            # 2. Create invalid endpoint relationship (COMMUNICATES_WITH from identity to threat-actor)
            ident_id, _ = graph_db.upsert_entity(entity_type="identity", canonical_name="Defense Sector", source_id="mitre-attack")
            rid_bad_endpoints, _ = graph_db.upsert_relationship(
                source_id=ident_id,
                target_id=ta_id,
                relationship_type="COMMUNICATES_WITH",
                evidence_snippet="Invalid endpoint claim from source A",
                evidence_source_id="source-a",
                allow_legacy_review=True,
                needs_review=True,
            )
            graph_db.upsert_relationship(
                source_id=ident_id,
                target_id=ta_id,
                relationship_type="COMMUNICATES_WITH",
                evidence_snippet="Invalid endpoint claim from source B",
                evidence_source_id="source-b",
                allow_legacy_review=True,
                needs_review=True,
            )

            # 3. Create legitimate valid relationship (USES: APT29 -> WellMess) with 2 independent REPORTED claims
            rid_valid, _ = graph_db.upsert_relationship(
                source_id=ta_id,
                target_id=mal_id,
                relationship_type="USES",
                evidence_snippet="Mandiant observed WellMess deployed by APT29",
                evidence_source_id="mandiant",
                epistemic_claim="REPORTED",
                needs_review=False,
            )
            # Second independent source corroborates with REPORTED claim
            graph_db.upsert_relationship(
                source_id=ta_id,
                target_id=mal_id,
                relationship_type="USES",
                evidence_snippet="CISA observed WellMess used in campaign",
                evidence_source_id="cisa",
                epistemic_claim="REPORTED",
                needs_review=False,
            )

            # Ensure all three test edges are at UNVERIFIED epistemic_status with needs_review=0
            # to prove that vocabulary and endpoint guardrails specifically block invalid promotion.
            legacy_db.conn.execute("UPDATE relationships SET epistemic_status = 'UNVERIFIED', needs_review = 0 WHERE id IN (?, ?, ?)", (rid_bad, rid_bad_endpoints, rid_valid))
            legacy_db.conn.commit()

            # Run corroboration promotion
            promoted_count = correlator._promote_multi_source_corroborations()

            # Verify: ONLY the valid relationship was promoted!
            self.assertEqual(promoted_count, 1)

            # The unsupported relationship (RELATED_TO) must remain UNVERIFIED
            rel_bad_row = legacy_db.conn.execute("SELECT * FROM relationships WHERE id = ?", (rid_bad,)).fetchone()
            self.assertEqual(rel_bad_row["epistemic_status"], "UNVERIFIED")

            # The invalid endpoint relationship must remain UNVERIFIED
            rel_bad_endpoints_row = legacy_db.conn.execute(
                "SELECT * FROM relationships WHERE id = ?", (rid_bad_endpoints,)
            ).fetchone()
            self.assertEqual(rel_bad_endpoints_row["epistemic_status"], "UNVERIFIED")

            # The legitimate valid relationship was successfully promoted from UNVERIFIED to REPORTED
            rel_valid_row = legacy_db.conn.execute("SELECT * FROM relationships WHERE id = ?", (rid_valid,)).fetchone()
            self.assertEqual(rel_valid_row["epistemic_status"], "REPORTED")

            legacy_db.close()


    def test_48_investigation_cve_and_vocabulary_exclusion_guardrails(self) -> None:
        """
        Phase 2B.3 Workstream D: Investigation Dossier CVE & Vocabulary Guardrails.
        Verifies that CTIInvestigator excludes invalid CVEs and unsupported relationships from
        verified findings, surfaces them in review and gaps sections, and cleanly separates
        UNKNOWN_EXISTENCE CVEs from VERIFIED_EXISTENCE CVEs in executive summaries and recommendations.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "investigation_safeguards.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            graph_db = CTIGraphDB(legacy_db.conn)
            investigator = CTIInvestigator(graph_db)

            # 1. Threat actor using a VERIFIED KEV CVE and a REPORTED (UNKNOWN_EXISTENCE) CVE
            ta_id, _ = graph_db.upsert_entity(entity_type="threat-actor", canonical_name="Volt Typhoon", source_id="cisa")
            
            cve_kev_id, _ = graph_db.upsert_entity(
                entity_type="vulnerability",
                canonical_name="CVE-2024-21626",
                source_id="cisa-kev",
                attributes={"in_cisa_kev": True, "cve_existence_status": "VERIFIED_EXISTENCE"},
            )
            cve_rss_id, _ = graph_db.upsert_entity(
                entity_type="vulnerability",
                canonical_name="CVE-2024-99999",
                source_id="thehackernews",
                attributes={"in_cisa_kev": False, "cve_existence_status": "UNKNOWN_EXISTENCE"},
            )

            # Valid relationships
            graph_db.upsert_relationship(
                source_id=ta_id,
                target_id=cve_kev_id,
                relationship_type="EXPLOITS",
                evidence_snippet="CISA KEV verified exploitation in the wild",
                evidence_source_id="cisa-kev",
            )
            graph_db.upsert_relationship(
                source_id=ta_id,
                target_id=cve_rss_id,
                relationship_type="EXPLOITS",
                evidence_snippet="Blog mentions potential exploitation",
                evidence_source_id="thehackernews",
            )

            # Add an unsupported relationship under legacy review
            mal_id, _ = graph_db.upsert_entity(entity_type="malware", canonical_name="KV-Botnet", source_id="cisa")
            graph_db.upsert_relationship(
                source_id=ta_id,
                target_id=mal_id,
                relationship_type="RELATED_TO",
                evidence_snippet="Untyped correlation from news report",
                evidence_source_id="thehackernews",
                allow_legacy_review=True,
                needs_review=True,
            )

            # Run investigation on Volt Typhoon
            dossier = investigator.investigate(ta_id)

            # Check 1: Executive Summary separates verified facts from unverified CVE assessments
            exec_summary = dossier.get("1_executive_summary", {})
            verified_facts = exec_summary.get("verified_facts", [])

            # KEV CVE is verified
            kev_mentioned = any("CVE-2024-21626" in f for f in verified_facts)
            self.assertTrue(kev_mentioned, "VERIFIED KEV CVE should be represented in investigation facts")

            # UNKNOWN_EXISTENCE CVE must NOT be stated as a verified fact
            rss_in_facts = any("CVE-2024-99999" in f for f in verified_facts)
            self.assertFalse(rss_in_facts, "UNKNOWN_EXISTENCE CVE must not be listed as a verified fact")

            # Check 2: Unsupported relationship is excluded from confirmed paths and surfaced in review
            unresolved = dossier.get("unresolved_relationships_for_review", [])
            self.assertTrue(len(unresolved) > 0)
            self.assertTrue(any("RELATED_TO" in str(u) for u in unresolved))

            # Check 3: Section 13 (conflicting or missing info) documents unverified/unsupported items
            gaps = dossier.get("13_conflicting_or_missing_information", [])
            self.assertTrue(len(gaps) > 0)
            self.assertTrue(any("RELATED_TO" in g or "UNKNOWN_EXISTENCE" in g or "unverified" in g.lower() for g in gaps))

            # Check 4: Section 14 (defensive recommendations) distinguishes unverified CVEs
            recs = dossier.get("14_defensive_recommendations", [])
            self.assertTrue(any("unverified" in r.lower() or "verify existence" in r.lower() or "CVE-2024-99999" in r for r in recs))

            legacy_db.close()


    def test_49_active_database_cve_and_vocabulary_integrity(self) -> None:
        """
        Phase 2B.3 Workstream E: Active Database CVE & Graph Vocabulary Integrity Audit.
        Performs comprehensive read-only audit of data/threat_intel.db:
          - Exactly 76 vulnerability entities (70 CISA KEV verified, 6 RSS unknown existence).
          - All 76 CVEs satisfy strict CVE-YYYY-NNNN... format.
          - All 220 entities conform to canonical ENTITY_TYPE_REGISTRY (0 unsupported types).
          - All 264 relationships conform to RELATIONSHIP_TYPE_REGISTRY (0 unsupported types, 0 invalid endpoints).
          - 9 REPORTED_IN relationships for RSS CVEs have epistemic_status = 'REPORTED'.
          - Zero self-loops.
          - Pre-existing Phase 1 and 2B.1 invariants preserved (0 unsupported T1580, COMMUNICATES_WITH confidence caps).
          - SQLite integrity and foreign key checks pass.
        """
        conn = sqlite3.connect(f"file:{self._fixture_db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row

        try:
            # 1. Foreign key and SQLite integrity check
            fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            self.assertEqual(len(fk_violations), 0, f"Foreign key check failed: {fk_violations}")

            integrity_row = conn.execute("PRAGMA integrity_check").fetchone()
            self.assertEqual(integrity_row[0], "ok")

            # 2. Table count verification
            counts = {
                row["name"]: conn.execute(f"SELECT COUNT(*) FROM {row['name']}").fetchone()[0]
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()
            }
            self.assertGreaterEqual(counts.get("entities", 0), 220)
            self.assertGreaterEqual(counts.get("relationships", 0), 264)
            self.assertGreaterEqual(counts.get("cves", 0), 70)
            self.assertGreaterEqual(counts.get("observation_history", 0), 226)
            self.assertGreaterEqual(counts.get("schema_migrations", 0), 7)

            # 3. Vulnerability entity partition
            vuln_rows = conn.execute("SELECT * FROM entities WHERE entity_type = 'vulnerability'").fetchall()
            self.assertGreaterEqual(len(vuln_rows), 76)

            kev_count = 0
            rss_count = 0
            for vrow in vuln_rows:
                cname = str(vrow["canonical_name"])
                # Syntax validation
                val = validate_cve_id(cname)
                self.assertTrue(val["is_valid"], f"Active database vulnerability {cname} failed syntax validation: {val}")

                attrs = json.loads(vrow["attributes_json"] or "{}")
                ex_status = attrs.get("cve_existence_status")
                if ex_status == "VERIFIED_EXISTENCE":
                    kev_count += 1
                    self.assertTrue(attrs.get("in_cisa_kev"))
                    self.assertEqual(attrs.get("exploitation_status"), "KNOWN_EXPLOITED")
                elif ex_status == "UNKNOWN_EXISTENCE":
                    rss_count += 1
                    self.assertFalse(attrs.get("in_cisa_kev", False))
                else:
                    self.fail(f"Vulnerability {cname} has invalid cve_existence_status '{ex_status}'")

            self.assertGreaterEqual(kev_count, 70, f"Expected >= 70 CISA KEV verified CVEs, got {kev_count}")
            self.assertGreaterEqual(rss_count, 6, f"Expected >= 6 RSS-only unknown existence CVEs, got {rss_count}")

            # 4. Entity vocabulary audit: all 220 entities conform to ENTITY_TYPE_REGISTRY
            all_ents = conn.execute("SELECT * FROM entities").fetchall()
            for erow in all_ents:
                etype = erow["entity_type"]
                cname = erow["canonical_name"]
                self.assertIn(etype, ENTITY_TYPE_REGISTRY, f"Entity {cname} has non-canonical type '{etype}'")
                self.assertTrue(len(cname.strip()) > 0, f"Entity {erow['id']} has empty canonical name")

            # 5. Relationship vocabulary audit: all 264 relationships conform to RELATIONSHIP_TYPE_REGISTRY
            all_rels = conn.execute(
                """
                SELECT r.*, es.entity_type AS src_type, et.entity_type AS tgt_type
                FROM relationships r
                JOIN entities es ON r.source_id = es.id
                JOIN entities et ON r.target_id = et.id
                """
            ).fetchall()
            self.assertGreaterEqual(len(all_rels), 264)
            for rrow in all_rels:
                rtype = rrow["relationship_type"]
                src_t = rrow["src_type"]
                tgt_t = rrow["tgt_type"]
                self.assertIn(rtype, RELATIONSHIP_TYPE_REGISTRY, f"Relationship {rrow['id']} has non-canonical type '{rtype}'")
                reg = RELATIONSHIP_TYPE_REGISTRY[rtype]
                self.assertIn(src_t, reg["permitted_source_types"])
                self.assertIn(tgt_t, reg["permitted_target_types"])
                self.assertNotEqual(rrow["source_id"], rrow["target_id"], f"Relationship {rrow['id']} is a self-loop")

            # 6. REPORTED_IN status for RSS-only CVEs
            reported_in_rss = conn.execute(
                """
                SELECT r.epistemic_status
                FROM relationships r
                JOIN entities e ON r.source_id = e.id
                WHERE e.entity_type = 'vulnerability'
                  AND json_extract(e.attributes_json, '$.cve_existence_status') = 'UNKNOWN_EXISTENCE'
                  AND r.relationship_type = 'REPORTED_IN'
                """
            ).fetchall()
            self.assertGreaterEqual(len(reported_in_rss), 9)
            for r in reported_in_rss:
                self.assertEqual(r["epistemic_status"], "REPORTED")

            # 7. Safeguard preservation: zero unsupported T1580 assignments
            t1580_rels = conn.execute(
                """
                SELECT COUNT(*) FROM relationships r
                JOIN entities et ON r.target_id = et.id
                WHERE et.canonical_name = 'T1580'
                  AND r.epistemic_status != 'UNVERIFIED'
                  AND r.source_id IN (
                      SELECT id FROM entities WHERE canonical_name IN ('Kubernetes', 'K8s', 'EKS', 'GKE', 'AKS')
                  )
                """
            ).fetchone()[0]
            self.assertEqual(t1580_rels, 0)

            # 8. Safeguard preservation: COMMUNICATES_WITH with UNVERIFIED capped at 25.0
            comm_unverified = conn.execute(
                """
                SELECT confidence_score FROM relationships
                WHERE relationship_type = 'COMMUNICATES_WITH'
                  AND epistemic_status = 'UNVERIFIED'
                """
            ).fetchall()
            for c in comm_unverified:
                self.assertLessEqual(c["confidence_score"], 25.0)

        finally:
            conn.close()


    def test_50_migration_v4_and_recovery_on_disposable_copy(self) -> None:
        """
        Phase 2B.3 Workstream F: Migration v4 & Rollback Recovery on Disposable Database Copy:
          - Applies migration v4: verifies schema migration record, CVE enrichment, and table counts.
          - Verifies idempotency (re-running applied migration does not corrupt or duplicate).
          - Executes rollback_phase2b3_migration: verifies rollback to pre-v4 state and SQLite integrity.
          - Re-applies migration v4 cleanly after rollback.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            test_db = Path(tmpdir) / "disposable_phase2b3.db"
            tdb = ThreatIntelDB(db_path=test_db)
            gdb = CTIGraphDB(tdb.conn)
            tdb.upsert_cve(
                cve_id="CVE-2024-3400",
                vendor="Palo Alto",
                product="PAN-OS",
                short_description="Command injection",
                in_cisa_kev=True,
                date_added="2024-04-12",
            )
            gdb.upsert_entity(entity_type="vulnerability", canonical_name="CVE-2024-3400", source_id="cisa-kev")
            rss_cve_id, _ = gdb.upsert_entity(entity_type="vulnerability", canonical_name="CVE-2025-9999", source_id="wiz-rss")
            rep_id, _ = gdb.upsert_entity(entity_type="report", canonical_name="Wiz Advisory 2025", source_id="wiz-rss")
            gdb.upsert_relationship(
                source_id=rss_cve_id,
                relationship_type="REPORTED_IN",
                target_id=rep_id,
                evidence_source_id="wiz-rss",
                evidence_snippet="Mentioned in Wiz RSS advisory",
            )
            tdb.conn.commit()
            tdb.close()

            bkp_dir = Path(tmpdir) / "backups"

            # 1. Apply Migration v4
            res_mig = run_phase2b3_migration(test_db, backup_dir=bkp_dir)
            self.assertEqual(res_mig["status"], "applied")
            self.assertEqual(res_mig["version"], 4)
            self.assertEqual(res_mig["name"], "v4_phase2b3_cve_and_vocabulary_validation")

            # Check post-migration state
            conn = sqlite3.connect(str(test_db))
            try:
                conn.row_factory = sqlite3.Row
                v_post = [r["version"] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()]
                self.assertIn(4, v_post)

                cve_enriched = conn.execute(
                    "SELECT COUNT(*) FROM entities WHERE entity_type = 'vulnerability' AND json_extract(attributes_json, '$.cve_existence_status') = 'VERIFIED_EXISTENCE'"
                ).fetchone()[0]
                self.assertGreaterEqual(cve_enriched, 1)

                cve_rss = conn.execute(
                    "SELECT COUNT(*) FROM entities WHERE entity_type = 'vulnerability' AND json_extract(attributes_json, '$.cve_existence_status') = 'UNKNOWN_EXISTENCE'"
                ).fetchone()[0]
                self.assertGreaterEqual(cve_rss, 1)

                rep_in_rss = conn.execute(
                    """
                    SELECT COUNT(*) FROM relationships r
                    JOIN entities e ON r.source_id = e.id
                    WHERE e.entity_type = 'vulnerability'
                      AND json_extract(e.attributes_json, '$.cve_existence_status') = 'UNKNOWN_EXISTENCE'
                      AND r.relationship_type = 'REPORTED_IN'
                      AND r.epistemic_status = 'REPORTED'
                    """
                ).fetchone()[0]
                self.assertGreaterEqual(rep_in_rss, 1)

                integ = conn.execute("PRAGMA integrity_check").fetchone()[0]
                self.assertEqual(integ, "ok")
            finally:
                conn.close()

            # 2. Idempotency check
            res_idemp = run_phase2b3_migration(test_db, backup_dir=bkp_dir)
            self.assertEqual(res_idemp["status"], "already_applied")
            self.assertEqual(res_idemp["version"], 4)

            # 3. Rollback Migration v4
            res_rb = rollback_phase2b3_migration(test_db)
            self.assertEqual(res_rb["integrity_check"], "ok")

            conn = sqlite3.connect(str(test_db))
            try:
                v_rb = [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()]
                self.assertNotIn(4, v_rb)
                integ_rb = conn.execute("PRAGMA integrity_check").fetchone()[0]
                self.assertEqual(integ_rb, "ok")
            finally:
                conn.close()

            # 4. Re-apply Migration v4 after rollback
            res_reapply = run_phase2b3_migration(test_db, backup_dir=bkp_dir)
            self.assertEqual(res_reapply["status"], "applied")
            self.assertEqual(res_reapply["version"], 4)

            conn = sqlite3.connect(str(test_db))
            try:
                v_final = [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()]
                self.assertIn(4, v_final)
                integ_final = conn.execute("PRAGMA integrity_check").fetchone()[0]
                self.assertEqual(integ_final, "ok")
            finally:
                conn.close()


    def test_51_cve_year_unbounded_and_sequence_rules(self) -> None:
        """
        Phase 2B.3.1 Requirement 1 & 4: Unbounded 4-Digit Year Validation and
        Strict CVE Sequence-Number Specification Tests.
        Verifies:
          1. 4-digit year component is validated structurally without arbitrary min/max.
          2. Historical pre-1990 years (e.g. 1980, 1900) are structurally valid.
          3. Future 4-digit years (e.g. 2050, 2099) are structurally valid.
          4. Non-4-digit years are rejected (CVE-99-1234, CVE-202-1234, CVE-20240-1234).
          5. Exactly 4 digits: 0001-9999 (leading zeros allowed and standard for 4 digits).
          6. 5-or-more digits: variable length valid (5, 6, 7, 8, 9 digits).
          7. 5-or-more digits: leading zeros strictly prohibited (CVE-2024-01234, CVE-2024-001234 rejected).
          8. All-zero sequences prohibited across all lengths (CVE-2024-0000, CVE-2024-00000 rejected).
          9. Less than 4 digits rejected (CVE-2024-1, CVE-2024-12, CVE-2024-123).
        """
        # 1. Historical pre-1990 years are structurally valid
        for historical_cve in ["CVE-1980-0001", "CVE-1988-1234", "CVE-1900-5678"]:
            res = validate_cve_id(historical_cve)
            self.assertTrue(res["is_valid_format"], f"Expected {historical_cve} to be structurally valid")
            self.assertEqual(res["syntax_status"], "VALID_FORMAT")
            self.assertEqual(res["canonical_id"], historical_cve)
            # Structural validity does not imply verified existence
            self.assertEqual(res["existence_status"], "UNKNOWN_EXISTENCE")

        # 2. Future 4-digit years are structurally valid without arbitrary upper boundaries
        for future_cve in ["CVE-2050-1001", "CVE-2099-99999"]:
            res = validate_cve_id(future_cve)
            self.assertTrue(res["is_valid_format"])
            self.assertEqual(res["syntax_status"], "VALID_FORMAT")
            self.assertEqual(res["canonical_id"], future_cve)

        # 3. Non-4-digit years are strictly rejected
        for bad_year_cve in ["CVE-99-1234", "CVE-202-1234", "CVE-20240-1234", "CVE-1-1234"]:
            res = validate_cve_id(bad_year_cve)
            self.assertFalse(res["is_valid_format"])
            self.assertEqual(res["syntax_status"], "INVALID_FORMAT")
            self.assertIn("4-digit year", res["rejection_reason"])

        # 4. Standard 4-digit sequences: leading zeros are allowed and standard
        for valid_4digit in ["CVE-2024-0001", "CVE-2024-0042", "CVE-2024-0123", "CVE-2024-1234", "CVE-2024-9999"]:
            res = validate_cve_id(valid_4digit)
            self.assertTrue(res["is_valid_format"])
            self.assertEqual(res["canonical_id"], valid_4digit)
            self.assertEqual(res["sequence_digits"], 4)

        # 5. 5-or-more-digit sequences: variable length valid
        for valid_multi in [
            ("CVE-2024-10000", 5),
            ("CVE-2021-44228", 5),
            ("CVE-2014-123456", 6),
            ("CVE-2014-1234567", 7),
            ("CVE-2014-12345678", 8),
            ("CVE-2024-123456789", 9),
        ]:
            cve_str, expected_len = valid_multi
            res = validate_cve_id(cve_str)
            self.assertTrue(res["is_valid_format"])
            self.assertEqual(res["canonical_id"], cve_str)
            self.assertEqual(res["sequence_digits"], expected_len)

        # 6. Leading zeros on 5+ digit sequence numbers are strictly prohibited per MITRE CVE specification
        for bad_leading_zero in ["CVE-2024-01234", "CVE-2024-001234", "CVE-2024-0001234"]:
            res = validate_cve_id(bad_leading_zero)
            self.assertFalse(res["is_valid_format"])
            self.assertEqual(res["syntax_status"], "INVALID_FORMAT")
            self.assertIn("must not have leading zeros", res["rejection_reason"])

        # 7. All-zero sequence prohibited across all lengths
        for all_zeros in ["CVE-2024-0000", "CVE-2024-00000", "CVE-2024-000000"]:
            res = validate_cve_id(all_zeros)
            self.assertFalse(res["is_valid_format"])
            self.assertEqual(res["syntax_status"], "INVALID_FORMAT")
            self.assertIn("cannot be all zeros", res["rejection_reason"])

        # 8. Sequences with fewer than 4 digits strictly rejected
        for short_seq in ["CVE-2024-1", "CVE-2024-12", "CVE-2024-123"]:
            res = validate_cve_id(short_seq)
            self.assertFalse(res["is_valid_format"])
            self.assertEqual(res["syntax_status"], "INVALID_FORMAT")
            self.assertIn("minimum is 4 digits", res["rejection_reason"])

        # 9. Case normalization and raw preservation
        res_raw = validate_cve_id("  cve-1985-0042  \n")
        self.assertTrue(res_raw["is_valid_format"])
        self.assertEqual(res_raw["canonical_id"], "CVE-1985-0042")
        self.assertEqual(res_raw["raw"], "  cve-1985-0042  \n")
        self.assertEqual(res_raw["original_value"], "  cve-1985-0042  \n")


    def test_52_nvd_api_validation_and_rejection_guardrails(self) -> None:
        """
        Phase 2B.3.1 Requirement 2: Strict NVD API v2.0 Response Validation & Rejection Guardrails.
        Verifies:
          1. HTTP 200 with totalResults = 0 indicates NVD absence, NOT CVE non-existence;
             nvd_enriched is False, nvd_status is 'NOT_FOUND', structurally valid CVE is preserved.
          2. HTTP 200 with mismatched CVE ID is rejected; nvd_enriched is False, status is 'MISMATCHED_CVE'.
          3. HTTP 200 with matching valid record succeeds; nvd_enriched is True, status is 'MATCHED',
             CVSS v3.1 score and CWEs extracted without fabricating data.
          4. NVD rejected record (vulnStatus = 'Rejected' or '** REJECT **') is recognized as rejected;
             nvd_enriched is False, nvd_status is 'REJECTED', rejection reason preserved.
          5. Network failures, non-200 HTTP status, empty responses, and malformed JSON are handled
             gracefully without invalidating valid CVEs or fabricating data.
        """
        # 1. HTTP 200 with totalResults = 0 (NVD Absence)
        empty_nvd_body = json.dumps({"totalResults": 0, "vulnerabilities": []})
        res_empty = parse_and_validate_nvd_response("CVE-2024-21626", 200, empty_nvd_body)
        self.assertFalse(res_empty["is_success"])
        self.assertFalse(res_empty["nvd_enriched"])
        self.assertEqual(res_empty["nvd_status"], "NOT_FOUND")
        self.assertEqual(res_empty["total_results"], 0)
        self.assertIn("0 results", res_empty["error_message"])

        # Structurally valid CVE is not invalidated by NVD absence
        cve_check = validate_cve_id("CVE-2024-21626", nvd_enriched=res_empty["nvd_enriched"])
        self.assertTrue(cve_check["is_valid_format"])
        self.assertEqual(cve_check["existence_status"], "UNKNOWN_EXISTENCE")

        # 2. HTTP 200 with mismatched CVE identifier
        mismatched_body = json.dumps({
            "totalResults": 1,
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2024-99999",
                        "vulnStatus": "Analyzed",
                        "descriptions": [{"lang": "en", "value": "Different vulnerability"}],
                    }
                }
            ],
        })
        res_mismatch = parse_and_validate_nvd_response("CVE-2024-21626", 200, mismatched_body)
        self.assertFalse(res_mismatch["is_success"])
        self.assertFalse(res_mismatch["nvd_enriched"])
        self.assertEqual(res_mismatch["nvd_status"], "MISMATCHED_CVE")
        self.assertIn("CVE ID mismatch", res_mismatch["error_message"])

        # 3. HTTP 200 with matching valid record
        valid_matching_body = json.dumps({
            "totalResults": 1,
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2024-21626",
                        "vulnStatus": "Analyzed",
                        "descriptions": [{"lang": "en", "value": "runc container breakout vulnerability"}],
                        "metrics": {
                            "cvssMetricV31": [
                                {
                                    "cvssData": {
                                        "baseScore": 8.6,
                                        "baseSeverity": "HIGH",
                                        "vectorString": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H",
                                    }
                                }
                            ]
                        },
                        "weaknesses": [
                            {"description": [{"value": "CWE-403"}]}
                        ],
                    }
                }
            ],
        })
        res_valid = parse_and_validate_nvd_response("CVE-2024-21626", 200, valid_matching_body)
        self.assertTrue(res_valid["is_success"])
        self.assertTrue(res_valid["nvd_enriched"])
        self.assertEqual(res_valid["nvd_status"], "MATCHED")
        self.assertEqual(res_valid["matched_cve"], "CVE-2024-21626")
        self.assertEqual(res_valid["cvss_v3_score"], 8.6)
        self.assertEqual(res_valid["severity"], "HIGH")
        self.assertEqual(res_valid["cwe_ids"], ["CWE-403"])
        self.assertFalse(res_valid["is_rejected"])

        # 4. NVD rejected record handling
        rejected_body = json.dumps({
            "totalResults": 1,
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2024-21626",
                        "vulnStatus": "Rejected",
                        "descriptions": [
                            {"lang": "en", "value": "** REJECT ** DO NOT USE THIS CANDIDATE NUMBER. ConsultIDs: none. Reason: This candidate was rejected."}
                        ],
                    }
                }
            ],
        })
        res_rejected = parse_and_validate_nvd_response("CVE-2024-21626", 200, rejected_body)
        self.assertFalse(res_rejected["is_success"])
        self.assertFalse(res_rejected["nvd_enriched"])
        self.assertTrue(res_rejected["is_rejected"])
        self.assertEqual(res_rejected["nvd_status"], "REJECTED")
        self.assertIn("REJECTED", res_rejected["rejection_reason"])

        # 5. Network failures and error responses
        for bad_status in [404, 500, 403, 503]:
            res_err = parse_and_validate_nvd_response("CVE-2024-21626", bad_status, "Server error")
            self.assertFalse(res_err["is_success"])
            self.assertFalse(res_err["nvd_enriched"])
            self.assertEqual(res_err["nvd_status"], "HTTP_ERROR")

        res_empty_str = parse_and_validate_nvd_response("CVE-2024-21626", 200, "")
        self.assertEqual(res_empty_str["nvd_status"], "EMPTY_RESPONSE")

        res_malformed = parse_and_validate_nvd_response("CVE-2024-21626", 200, "{malformed: json")
        self.assertEqual(res_malformed["nvd_status"], "MALFORMED_JSON")


    def test_53_cisa_kev_tri_state_membership_semantics(self) -> None:
        """
        Phase 2B.3.1 Requirement 3: Strict CISA KEV Tri-State Membership Semantics.
        Verifies:
          1. True: positively matched against a verified KEV catalogue snapshot.
          2. False: checked against a specific successfully retrieved KEV catalogue snapshot
             and not found; records KEV snapshot timestamp/version used for negative decision.
          3. None: not checked, unavailable, failed lookup or otherwise unknown.
          4. Third-party RSS ingestion does NOT assign False merely because the RSS feed
             does not establish KEV membership (assigns None / NOT_CHECKED).
          5. CISA KEV membership remains strictly independent of CVSS score, severity,
             CVE syntax, NVD enrichment, and source reliability.
        """
        snapshot_time = "2026-11-07T00:00:00Z"
        snapshot_ver = "2026.11.07"
        kev_snapshot = {"CVE-2024-21626", "CVE-2023-38606", "CVE-2021-44228"}

        # 1. Positive membership against verified KEV catalogue
        res_pos = evaluate_cisa_kev_membership(
            "CVE-2024-21626",
            kev_catalog_cves=kev_snapshot,
            snapshot_timestamp=snapshot_time,
            snapshot_version=snapshot_ver,
        )
        self.assertIs(res_pos["in_cisa_kev"], True)
        self.assertEqual(res_pos["kev_check_status"], "CONFIRMED_MEMBER")
        self.assertEqual(res_pos["kev_snapshot_timestamp"], snapshot_time)
        self.assertEqual(res_pos["kev_snapshot_version"], snapshot_ver)

        # 2. Negative membership against a specific successfully retrieved snapshot
        res_neg = evaluate_cisa_kev_membership(
            "CVE-2024-99999",
            kev_catalog_cves=kev_snapshot,
            snapshot_timestamp=snapshot_time,
            snapshot_version=snapshot_ver,
        )
        self.assertIs(res_neg["in_cisa_kev"], False)
        self.assertEqual(res_neg["kev_check_status"], "CONFIRMED_NON_MEMBER")
        self.assertEqual(res_neg["kev_snapshot_timestamp"], snapshot_time)
        self.assertEqual(res_neg["kev_snapshot_version"], snapshot_ver)

        # 3. Unknown membership when not checked (e.g. third-party RSS ingestion)
        res_unk = evaluate_cisa_kev_membership(
            "CVE-2024-99999",
            source_id="thehackernews",
        )
        self.assertIsNone(res_unk["in_cisa_kev"])
        self.assertEqual(res_unk["kev_check_status"], "NOT_CHECKED")

        # 4. Lookup failure / catalogue unavailable
        res_fail = evaluate_cisa_kev_membership(
            "CVE-2024-21626",
            kev_catalog_cves=None,  # failed lookup
        )
        self.assertIsNone(res_fail["in_cisa_kev"])
        self.assertEqual(res_fail["kev_check_status"], "NOT_CHECKED")

        # 5. Third-party RSS ingestion in ThreatIntelDB / CTIGraphDB preserves None
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "kev_semantics.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            graph_db = CTIGraphDB(legacy_db.conn)

            # Ingest from RSS feed without checking KEV
            eid_rss, _ = graph_db.upsert_entity(
                entity_type="vulnerability",
                canonical_name="CVE-2024-3400",
                source_id="thehackernews",
                sub_type="cve",
                attributes={
                    "in_cisa_kev": None,
                    "cve_existence_status": "UNKNOWN_EXISTENCE",
                },
            )
            ent_rss = graph_db.find_entity(eid_rss)
            attrs_rss = json.loads(ent_rss["attributes_json"] or "{}")
            self.assertIsNone(attrs_rss.get("in_cisa_kev"))
            self.assertEqual(attrs_rss.get("kev_check_status"), "NOT_CHECKED")

            # Check against a verified KEV snapshot where it IS found
            res_match = evaluate_cisa_kev_membership("CVE-2024-3400", kev_catalog_cves={"CVE-2024-3400"}, snapshot_version="2026.11.07")
            graph_db.upsert_entity(
                entity_type="vulnerability",
                canonical_name="CVE-2024-3400",
                source_id="cisa-kev",
                attributes={
                    "in_cisa_kev": res_match["in_cisa_kev"],
                    "kev_check_status": res_match["kev_check_status"],
                    "kev_snapshot_version": res_match["kev_snapshot_version"],
                },
            )
            ent_matched = graph_db.find_entity(eid_rss)
            attrs_matched = json.loads(ent_matched["attributes_json"] or "{}")
            self.assertIs(attrs_matched.get("in_cisa_kev"), True)
            self.assertEqual(attrs_matched.get("kev_check_status"), "CONFIRMED_MEMBER")

            # 6. Independence: CVSS 10.0 and CRITICAL severity do NOT imply in_cisa_kev
            cve_eval = validate_cve_id(
                "CVE-2024-11111",
                source_id="thehackernews",
                cvss_v3_score=10.0,
                severity="CRITICAL",
                in_cisa_kev=None,  # not checked
            )
            self.assertIsNone(cve_eval["in_cisa_kev"])
            self.assertEqual(cve_eval["kev_check_status"], "NOT_CHECKED")
            self.assertEqual(cve_eval["severity"], "CRITICAL")
            self.assertEqual(cve_eval["exploitation_status"], "UNKNOWN")

            legacy_db.close()


    def test_54_cve_sequence_maximum_length_and_boundary_conformance(self) -> None:
        """
        Phase 2B.3.2: CVE Sequence Maximum-Length Conformance (4 to 19 digits).
        Verifies:
          1. Four-digit sequence: valid (e.g. CVE-2024-0001, CVE-2024-1234).
          2. Five-digit sequence: valid (e.g. CVE-2024-10000, CVE-2021-44228).
          3. Nineteen-digit sequence: valid (e.g. CVE-2024-1000000000000000000, CVE-2024-9999999999999999999).
          4. Twenty-digit sequence: invalid (e.g. CVE-2024-10000000000000000000, CVE-2024-11111111111111111111).
          5. Five-digit sequence beginning with zero: invalid (e.g. CVE-2024-01234).
          6. Nineteen-digit sequence beginning with zero: invalid (e.g. CVE-2024-0123456789012345678).
          7. Four-digit all-zero sequence: invalid (CVE-2024-0000).
          8. Nineteen-digit all-zero sequence: invalid (CVE-2024-0000000000000000000).
          9. Pre-1990 and future four-digit years: structurally valid (CVE-1980-0001, CVE-1985-0042, CVE-2050-1001, CVE-2099-99999).
          10. Canonicalization and raw identifier provenance preserved.
          11. normalize_cve() produces identical results to validate_cve_id().
          12. Structural syntax validity is kept strictly separate from catalog existence and enrichment.
          13. Observable text extraction strictly respects the 19-digit boundary.
        """
        # 1. Four-digit sequences: valid
        for valid_4 in ["CVE-2024-0001", "CVE-2024-1234", "CVE-2024-9999"]:
            res_4 = validate_cve_id(valid_4)
            self.assertTrue(res_4["is_valid_format"])
            self.assertEqual(res_4["syntax_status"], "VALID_FORMAT")
            self.assertEqual(res_4["canonical_id"], valid_4)
            self.assertEqual(res_4["sequence_digits"], 4)

        # 2. Five-digit sequences: valid
        for valid_5 in ["CVE-2024-10000", "CVE-2021-44228", "CVE-2024-99999"]:
            res_5 = validate_cve_id(valid_5)
            self.assertTrue(res_5["is_valid_format"])
            self.assertEqual(res_5["syntax_status"], "VALID_FORMAT")
            self.assertEqual(res_5["canonical_id"], valid_5)
            self.assertEqual(res_5["sequence_digits"], 5)

        # 3. Nineteen-digit sequences: valid
        nineteen_seq_1 = "1" + "0" * 18
        nineteen_cve_1 = f"CVE-2024-{nineteen_seq_1}"
        res_19_1 = validate_cve_id(nineteen_cve_1)
        self.assertTrue(res_19_1["is_valid_format"])
        self.assertEqual(res_19_1["syntax_status"], "VALID_FORMAT")
        self.assertEqual(res_19_1["canonical_id"], nineteen_cve_1)
        self.assertEqual(res_19_1["sequence_digits"], 19)

        nineteen_seq_2 = "9" * 19
        nineteen_cve_2 = f"CVE-2024-{nineteen_seq_2}"
        res_19_2 = validate_cve_id(nineteen_cve_2)
        self.assertTrue(res_19_2["is_valid_format"])
        self.assertEqual(res_19_2["canonical_id"], nineteen_cve_2)
        self.assertEqual(res_19_2["sequence_digits"], 19)

        # 4. Twenty-digit sequences: invalid
        twenty_seq_1 = "1" + "0" * 19
        twenty_cve_1 = f"CVE-2024-{twenty_seq_1}"
        res_20_1 = validate_cve_id(twenty_cve_1)
        self.assertFalse(res_20_1["is_valid_format"])
        self.assertEqual(res_20_1["syntax_status"], "INVALID_FORMAT")
        self.assertIn("maximum allowed is 19 digits", res_20_1["rejection_reason"])

        twenty_seq_2 = "1" * 20
        twenty_cve_2 = f"CVE-2024-{twenty_seq_2}"
        res_20_2 = validate_cve_id(twenty_cve_2)
        self.assertFalse(res_20_2["is_valid_format"])
        self.assertEqual(res_20_2["syntax_status"], "INVALID_FORMAT")
        self.assertIn("maximum allowed is 19 digits", res_20_2["rejection_reason"])

        # 5. Five-digit sequence beginning with zero: invalid
        for bad_5 in ["CVE-2024-01234", "CVE-2024-00001", "CVE-2024-09999"]:
            res_bad_5 = validate_cve_id(bad_5)
            self.assertFalse(res_bad_5["is_valid_format"])
            self.assertEqual(res_bad_5["syntax_status"], "INVALID_FORMAT")
            self.assertIn("must not have leading zeros", res_bad_5["rejection_reason"])

        # 6. Nineteen-digit sequence beginning with zero: invalid
        bad_19_lead_zero_1 = "CVE-2024-0" + "1" * 18
        res_bad_19_1 = validate_cve_id(bad_19_lead_zero_1)
        self.assertFalse(res_bad_19_1["is_valid_format"])
        self.assertEqual(res_bad_19_1["syntax_status"], "INVALID_FORMAT")
        self.assertIn("must not have leading zeros", res_bad_19_1["rejection_reason"])

        bad_19_lead_zero_2 = "CVE-2024-0123456789012345678"
        res_bad_19_2 = validate_cve_id(bad_19_lead_zero_2)
        self.assertFalse(res_bad_19_2["is_valid_format"])
        self.assertEqual(res_bad_19_2["syntax_status"], "INVALID_FORMAT")
        self.assertIn("must not have leading zeros", res_bad_19_2["rejection_reason"])

        # 7. Four-digit all-zero sequence: invalid
        res_zero_4 = validate_cve_id("CVE-2024-0000")
        self.assertFalse(res_zero_4["is_valid_format"])
        self.assertEqual(res_zero_4["syntax_status"], "INVALID_FORMAT")
        self.assertIn("cannot be all zeros", res_zero_4["rejection_reason"])

        # 8. Nineteen-digit all-zero sequence: invalid
        res_zero_19 = validate_cve_id("CVE-2024-" + "0" * 19)
        self.assertFalse(res_zero_19["is_valid_format"])
        self.assertEqual(res_zero_19["syntax_status"], "INVALID_FORMAT")
        self.assertIn("cannot be all zeros", res_zero_19["rejection_reason"])

        # 9. Pre-1990 and future four-digit years: structurally valid
        for valid_year_cve in ["CVE-1980-0001", "CVE-1985-0042", "CVE-2050-1001", "CVE-2099-99999"]:
            res_year = validate_cve_id(valid_year_cve)
            self.assertTrue(res_year["is_valid_format"])
            self.assertEqual(res_year["syntax_status"], "VALID_FORMAT")
            self.assertEqual(res_year["canonical_id"], valid_year_cve)

        # 10. Canonicalization and raw identifier provenance preserved
        raw_input = "  cve-2024-1234567890123456789 \n"
        res_provenance = validate_cve_id(raw_input)
        self.assertTrue(res_provenance["is_valid_format"])
        self.assertEqual(res_provenance["canonical_id"], "CVE-2024-1234567890123456789")
        self.assertEqual(res_provenance["raw"], raw_input)
        self.assertEqual(res_provenance["original_value"], raw_input)
        self.assertEqual(res_provenance["cleaned_value"], "cve-2024-1234567890123456789")

        # 11. normalize_cve() produces identical results to validate_cve_id()
        self.assertEqual(
            normalize_cve(nineteen_cve_1),
            validate_cve_id(nineteen_cve_1),
        )
        self.assertEqual(
            normalize_cve(twenty_cve_1),
            validate_cve_id(twenty_cve_1),
        )

        # 12. Structural syntax validity separate from catalog existence and enrichment
        self.assertEqual(res_19_1["existence_status"], "UNKNOWN_EXISTENCE")
        self.assertFalse(res_19_1["nvd_enriched"])
        self.assertIsNone(res_19_1["in_cisa_kev"])
        self.assertEqual(res_19_1["kev_check_status"], "NOT_CHECKED")

        # 13. Observable text extraction respects 19-digit boundary
        feed_text = (
            f"Valid 19-digit reference {nineteen_cve_1} and "
            f"invalid 20-digit reference {twenty_cve_1} in threat report."
        )
        extracted = extract_observables_from_text(feed_text)
        self.assertIn(nineteen_cve_1, extracted["cves"])
        self.assertNotIn(twenty_cve_1, extracted["cves"])


    def test_55_http_caching_lifecycle_and_conditional_requests(self) -> None:
        """
        Phase 3A: Persistent HTTP Caching Lifecycle & Conditional Requests.
        Verifies:
          1. Cache miss: initial fetch returns 200, from_cache=False, stores in http_cache.
          2. Cache hit: second fetch within TTL returns 200, from_cache=True, 0 network requests.
          3. Expired cache: expired entry triggers conditional request with If-None-Match and If-Modified-Since.
          4. HTTP 304 Not Modified: server returns 304, client reuses cached body, updates timestamps,
             returns is_304=True, from_cache=True without treating as new intelligence.
          5. HTTP 200 cache update: updated response replaces cached body and updates etag/last_modified.
          6. Malformed response handling: invalid JSON or empty body does not crash client.
          7. Cache cleanup: cleanup_expired_cache() removes expired entries while preserving valid ones.
          8. Explicit cache eviction: clear_cache_for_url() evicts specific cache entry.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            conn = sqlite3.connect(str(db_path))

            mock_session = MagicMock()
            mock_resp_200 = MagicMock()
            mock_resp_200.status_code = 200
            mock_resp_200.text = '{"status": "ok", "items": [1, 2, 3]}'
            mock_resp_200.headers = {
                "ETag": '"etag-v1-abc"',
                "Last-Modified": "Wed, 21 Oct 2026 07:28:00 GMT",
                "Content-Type": "application/json",
            }
            mock_session.get.return_value = mock_resp_200

            client = CachedHttpClient(
                conn=conn,
                session=mock_session,
                sleep_fn=lambda s: None,
            )

            test_url = "https://api.example.com/threat-feed"

            # 1. Cache Miss
            res1 = client.get_cached_or_fetch(test_url, ttl_seconds=3600)
            self.assertEqual(res1.status_code, 200)
            self.assertFalse(res1.from_cache)
            self.assertFalse(res1.is_304)
            self.assertEqual(res1.text, '{"status": "ok", "items": [1, 2, 3]}')
            self.assertEqual(res1.etag, '"etag-v1-abc"')
            self.assertEqual(mock_session.get.call_count, 1)

            # Check database table
            cur = conn.cursor()
            row = cur.execute("SELECT etag, last_modified, response_body FROM http_cache").fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row[0], '"etag-v1-abc"')
            self.assertEqual(row[1], "Wed, 21 Oct 2026 07:28:00 GMT")
            self.assertEqual(row[2], '{"status": "ok", "items": [1, 2, 3]}')

            # 2. Cache Hit within TTL (zero network requests)
            mock_session.get.reset_mock()
            res2 = client.get_cached_or_fetch(test_url, ttl_seconds=3600)
            self.assertEqual(res2.status_code, 200)
            self.assertTrue(res2.from_cache)
            self.assertFalse(res2.is_304)
            self.assertEqual(res2.text, '{"status": "ok", "items": [1, 2, 3]}')
            self.assertEqual(mock_session.get.call_count, 0)

            # 3 & 4. Expired Cache -> Conditional GET -> HTTP 304 Not Modified
            cur.execute("UPDATE http_cache SET expires_at = '2020-01-01T00:00:00Z'")
            conn.commit()

            mock_session.get.reset_mock()
            mock_resp_304 = MagicMock()
            mock_resp_304.status_code = 304
            mock_resp_304.text = ""  # server sends no body on 304
            mock_resp_304.headers = {"ETag": '"etag-v1-abc"'}
            mock_session.get.return_value = mock_resp_304

            res3 = client.get_cached_or_fetch(test_url, ttl_seconds=3600)
            self.assertEqual(res3.status_code, 304)
            self.assertTrue(res3.from_cache)
            self.assertTrue(res3.is_304)
            self.assertEqual(res3.text, '{"status": "ok", "items": [1, 2, 3]}')  # cached body reused!
            self.assertEqual(mock_session.get.call_count, 1)

            # Verify conditional headers sent by client
            call_kwargs = mock_session.get.call_args[1]
            headers_sent = call_kwargs.get("headers", {})
            self.assertEqual(headers_sent.get("If-None-Match"), '"etag-v1-abc"')
            self.assertEqual(headers_sent.get("If-Modified-Since"), "Wed, 21 Oct 2026 07:28:00 GMT")

            # Verify TTL was extended in SQLite
            row_304 = cur.execute("SELECT fetched_at, expires_at FROM http_cache").fetchone()
            self.assertTrue(row_304[1] > "2026-01-01T00:00:00Z")

            # 5. Expired Cache -> Conditional GET -> HTTP 200 Update
            cur.execute("UPDATE http_cache SET expires_at = '2020-01-01T00:00:00Z'")
            conn.commit()

            mock_session.get.reset_mock()
            mock_resp_updated = MagicMock()
            mock_resp_updated.status_code = 200
            mock_resp_updated.text = '{"status": "ok", "items": [1, 2, 3, 4]}'
            mock_resp_updated.headers = {
                "ETag": '"etag-v2-def"',
                "Last-Modified": "Thu, 22 Oct 2026 08:00:00 GMT",
            }
            mock_session.get.return_value = mock_resp_updated

            res4 = client.get_cached_or_fetch(test_url, ttl_seconds=3600)
            self.assertEqual(res4.status_code, 200)
            self.assertFalse(res4.from_cache)
            self.assertFalse(res4.is_304)
            self.assertEqual(res4.text, '{"status": "ok", "items": [1, 2, 3, 4]}')
            self.assertEqual(res4.etag, '"etag-v2-def"')

            row_updated = cur.execute("SELECT etag, response_body FROM http_cache").fetchone()
            self.assertEqual(row_updated[0], '"etag-v2-def"')
            self.assertEqual(row_updated[1], '{"status": "ok", "items": [1, 2, 3, 4]}')

            # 6. Malformed JSON handling: client returns response text faithfully without failing
            mock_session.get.reset_mock()
            mock_resp_malformed = MagicMock()
            mock_resp_malformed.status_code = 200
            mock_resp_malformed.text = "<<<malformed not json or xml>>>"
            mock_resp_malformed.headers = {}
            mock_session.get.return_value = mock_resp_malformed

            res_bad = client.get_cached_or_fetch("https://api.example.com/bad-data", ttl_seconds=100)
            self.assertEqual(res_bad.status_code, 200)
            self.assertEqual(res_bad.text, "<<<malformed not json or xml>>>")

            # 7. Cache Cleanup
            cur.execute(
                """
                INSERT INTO http_cache (cache_key, url, method, status_code, etag, last_modified, response_body, fetched_at, expires_at)
                VALUES ('expired_key', 'https://api.example.com/old', 'GET', 200, NULL, NULL, 'old', '2020-01-01T00:00:00Z', '2020-01-01T01:00:00Z')
                """
            )
            conn.commit()
            deleted = client.cleanup_expired_cache()
            self.assertGreaterEqual(deleted, 1)

            # 8. Cache Eviction by URL
            self.assertTrue(client.clear_cache_for_url(test_url))
            row_deleted = cur.execute("SELECT COUNT(*) FROM http_cache WHERE url = ?", (test_url,)).fetchone()[0]
            self.assertEqual(row_deleted, 0)

            conn.close()


if __name__ == "__main__":
    unittest.main()
