"""
Unit & Integration Tests for Daily Threat Enrichment, Anti-Repetition Editorial Ledger,
and Local Ollama 2-Stage Daily News Publisher (`cloud_sentinel.py daily-news`).
"""

from __future__ import annotations

import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import cloud_sentinel
from cti.collectors import MultiSourceCollector
from cti.daily_news import (
    DailyNewsPublisher,
    check_material_delta,
    cluster_daily_candidates,
    ensure_news_tables,
    extract_topic_tokens,
    is_similar_topic,
    list_published_history,
    run_daily_enrichment,
)
from cti.database import CTIGraphDB


def _utc_iso(hours_ago: int = 1) -> str:
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours_ago)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _fake_http_response(status_code: int, payload: dict) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = payload
    resp.text = json.dumps(payload)
    return resp


class TestDailyNewsPublisher(unittest.TestCase):
    def _new_graph_db(self, tmpdir: str, name: str = "daily_news.db"):
        db_path = Path(tmpdir) / name
        base_db = cloud_sentinel.ThreatIntelDB(db_path=db_path)
        graph_db = CTIGraphDB(base_db.conn)
        return base_db, graph_db, db_path

    def test_01_same_day_cross_source_clustering(self) -> None:
        raw = [
            {
                "story_id": "art_1",
                "item_key": "article:hash1",
                "item_type": "article_url",
                "category": "advisory",
                "title": "Wiz: Fortinet FortiOS SSL-VPN Heap Overflow Exploited in Wild (CVE-2026-9999)",
                "summary": "Unauthenticated heap overflow in FortiOS SSL-VPN observed targeting cloud gateways.",
                "published_at": _utc_iso(2),
                "sources": ["wiz-rss"],
                "source_urls": ["https://wiz.io/blog/fortios-9999"],
                "url_hashes": ["hash1"],
                "cves": ["CVE-2026-9999"],
                "mitre_techniques": ["T1190"],
                "cloud_providers": ["AWS"],
                "entities": ["FortiOS"],
                "item_keys": ["article:hash1"],
                "snapshot_metrics": {},
            },
            {
                "story_id": "cve_2026_9999",
                "item_key": "cve:CVE-2026-9999",
                "item_type": "cve",
                "category": "vulnerability",
                "title": "CVE-2026-9999: Fortinet FortiOS SSL-VPN Out-of-Bounds Write",
                "summary": "Heap-based buffer overflow in Fortinet FortiOS allows RCE.",
                "published_at": _utc_iso(1),
                "vendor": "Fortinet",
                "product": "FortiOS",
                "required_action": "Apply FortiOS 7.4.6 immediately.",
                "cvss_v3_score": 9.8,
                "epss_score": 0.91,
                "in_cisa_kev": True,
                "sources": ["cisa-kev"],
                "source_urls": ["https://nvd.nist.gov/vuln/detail/CVE-2026-9999"],
                "url_hashes": [],
                "cves": ["CVE-2026-9999"],
                "mitre_techniques": [],
                "cloud_providers": [],
                "entities": [],
                "item_keys": ["cve:CVE-2026-9999"],
                "snapshot_metrics": {"in_cisa_kev": True, "epss_score": 0.91},
            },
            {
                "story_id": "art_2",
                "item_key": "article:hash2",
                "item_type": "article_url",
                "category": "advisory",
                "title": "Unit 42: Mass Exploitation of FortiOS SSL-VPN Heap Overflow Against Gateways",
                "summary": "Attackers leverage FortiOS SSL-VPN heap overflow in cloud perimeter appliances.",
                "published_at": _utc_iso(1),
                "sources": ["unit42-rss"],
                "source_urls": ["https://unit42.paloaltonetworks.com/fortios-sslvpn"],
                "url_hashes": ["hash2"],
                "cves": [],
                "mitre_techniques": ["T1078.004"],
                "cloud_providers": ["Azure"],
                "entities": [],
                "item_keys": ["article:hash2"],
                "snapshot_metrics": {},
            },
        ]

        clusters = cluster_daily_candidates(raw)
        # All three should merge into ONE unified cluster via CVE + topic token similarity
        self.assertEqual(len(clusters), 1)
        merged = clusters[0]
        self.assertEqual(set(merged["sources"]), {"wiz-rss", "cisa-kev", "unit42-rss"})
        self.assertEqual(len(merged["source_urls"]), 3)
        self.assertIn("CVE-2026-9999", merged["cves"])
        self.assertEqual(merged["vendor"], "Fortinet")
        self.assertTrue(merged["in_cisa_kev"])
        self.assertGreaterEqual(merged["editorial_score"], 85.0)

        # Disjoint CVEs with identical CWE boilerplate wording must stay separate clusters
        disjoint_raw = [
            {
                "story_id": "cve_a",
                "item_key": "cve:CVE-2026-123890",
                "item_type": "cve",
                "category": "vulnerability",
                "title": "CVE-2026-123890: VMware vCenter Authentication Bypass Using an Alternate Path or Channel",
                "summary": "VMware vCenter SRP-6a flaw.",
                "cves": ["CVE-2026-123890"],
                "sources": ["cisa-kev"],
            },
            {
                "story_id": "cve_b",
                "item_key": "cve:CVE-2026-19490",
                "item_type": "cve",
                "category": "vulnerability",
                "title": "CVE-2026-19490: Citrix NetScaler Authentication Bypass Using an Alternate Path or Channel",
                "summary": "Citrix NetScaler ADC flaw.",
                "cves": ["CVE-2026-19490"],
                "sources": ["cisa-kev"],
            },
        ]
        self.assertEqual(len(cluster_daily_candidates(disjoint_raw)), 2)

    def test_02_zero_repetition_exact_and_fuzzy_across_days(self) -> None:
        # Verify similarity detector catches paraphrased headlines on same topic
        tok_a = extract_topic_tokens("Akira Ransomware Exploits Cisco AnyConnect ASA Credentials")
        tok_b = extract_topic_tokens("New Report: Akira Ransomware Targets Cisco ASA AnyConnect VPNs")
        self.assertTrue(is_similar_topic(tok_a, tok_b))

        with tempfile.TemporaryDirectory() as tmp:
            base_db, gdb, _ = self._new_graph_db(tmp)
            try:
                now_ts = _utc_iso(1)
                # Insert Day 1 story + distinct backup story B
                base_db.conn.execute(
                    """
                    INSERT INTO articles (url, url_hash, source, title, published_at, summary, mitre_techniques, cloud_providers, extracted_cves, first_seen_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "https://wiz.io/blog/akira-cisco-asa",
                        "hash_akira_1",
                        "Wiz Cloud Threat Research",
                        "Akira Ransomware Exploits Cisco AnyConnect ASA Credentials",
                        now_ts,
                        "Akira ransomware operators target Cisco AnyConnect ASA VPN appliances without MFA.",
                        '["T1133"]',
                        '["Multi-Cloud"]',
                        '[]',
                        now_ts,
                    ),
                )
                base_db.conn.execute(
                    """
                    INSERT INTO articles (url, url_hash, source, title, published_at, summary, mitre_techniques, cloud_providers, extracted_cves, first_seen_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "https://securitylabs.datadoghq.com/k8s-kubelet",
                        "hash_k8s_1",
                        "Datadog Security Labs",
                        "Kubernetes Kubelet Anonymous Read-Only Port Abuse in Managed Clusters",
                        _utc_iso(2),
                        "Misconfigured Kubelet port 10255 allows pod metadata leakage in EKS and GKE.",
                        '["T1552.007"]',
                        '["Kubernetes"]',
                        '[]',
                        now_ts,
                    ),
                )
                base_db.conn.commit()

                pub = DailyNewsPublisher(gdb)
                # Day 1: publish single story (Akira/Cisco) while keeping K8s story queued
                d1 = pub.run_daily_pipeline(
                    days=1,
                    max_candidates=1,
                    use_llm=False,
                    enrich_candidates=False,
                )
                self.assertEqual(d1["status"], "PUBLISHED")
                first_title = d1["headline"]
                self.assertIn("Akira", first_title)

                # Simulate another outlet reporting a paraphrased version of the Akira/Cisco story on Day 2
                base_db.conn.execute(
                    """
                    INSERT INTO articles (url, url_hash, source, title, published_at, summary, mitre_techniques, cloud_providers, extracted_cves, first_seen_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "https://unit42.paloaltonetworks.com/akira-asa-vpn-2",
                        "hash_akira_2",
                        "Palo Alto Unit 42",
                        "New Report: Akira Ransomware Targets Cisco ASA AnyConnect VPNs",
                        _utc_iso(0),
                        "Follow-up blog on Akira ransomware targeting Cisco AnyConnect ASA VPN credentials.",
                        '["T1133"]',
                        '["Multi-Cloud"]',
                        '[]',
                        now_ts,
                    ),
                )
                base_db.conn.commit()

                d2 = pub.run_daily_pipeline(days=1, use_llm=False, enrich_candidates=False)
                self.assertEqual(d2["status"], "PUBLISHED")
                self.assertNotEqual(d2["headline"], first_title)
                # Ensure the paraphrased repeat was suppressed
                suppressed_titles = [s["title"] for s in d2["suppressed_duplicates"]]
                self.assertTrue(any("Akira" in t or "Kubernetes" in t for t in suppressed_titles))

                # Day 3: nothing new left -> NO_NEW_STORIES, zero repetition
                d3 = pub.run_daily_pipeline(days=1, use_llm=False, enrich_candidates=False)
                self.assertEqual(d3["status"], "NO_NEW_STORIES")
                self.assertEqual(d3["candidates_evaluated"], 0)
                self.assertGreaterEqual(len(d3["suppressed_duplicates"]), 2)
            finally:
                base_db.close()

    def test_03_material_delta_requalifies_live_feed_only_on_surge(self) -> None:
        # Pure delta checks
        self.assertIsNone(
            check_material_delta(
                {"active_ip_count": 400, "overlap_count": 0},
                {"active_ip_count": 405, "overlap_count": 0},
            )
        )
        surge_reason = check_material_delta(
            {"active_ip_count": 400, "overlap_count": 0},
            {"active_ip_count": 590, "overlap_count": 0},
        )
        self.assertIsNotNone(surge_reason)
        self.assertIn("+47.5%", surge_reason)

        kev_reason = check_material_delta(
            {"in_cisa_kev": False, "epss_score": 0.1},
            {"in_cisa_kev": True, "epss_score": 0.12},
        )
        self.assertIn("KEV", kev_reason)

        with tempfile.TemporaryDirectory() as tmp:
            base_db, gdb, _ = self._new_graph_db(tmp)
            try:
                ensure_news_tables(gdb.conn)
                now_ts = _utc_iso(1)
                tool_id, _ = gdb.upsert_entity(
                    entity_type="tool",
                    canonical_name="ARTEX",
                    sub_type="ai-offensive-agent",
                    source_id="threatbook-artex",
                    observed_at=now_ts,
                    attributes={
                        "feed_source": "threatbook-artex",
                        "last_feed_updated": now_ts,
                        "active_ioc_count": 400,
                        "endpoint_count": 450,
                    },
                )
                pub = DailyNewsPublisher(gdb)
                r1 = pub.run_daily_pipeline(days=1, use_llm=False, enrich_candidates=False)
                self.assertEqual(r1["status"], "PUBLISHED")
                self.assertIn("ARTEX", r1["headline"])

                # Update ARTEX modestly (+5 IPs -> should stay suppressed)
                gdb.upsert_entity(
                    entity_type="tool",
                    canonical_name="ARTEX",
                    sub_type="ai-offensive-agent",
                    source_id="threatbook-artex",
                    observed_at=_utc_iso(0),
                    attributes={"last_feed_updated": _utc_iso(0), "active_ioc_count": 405},
                )
                r2 = pub.run_daily_pipeline(days=1, use_llm=False, enrich_candidates=False)
                self.assertEqual(r2["status"], "NO_NEW_STORIES")

                # Surge ARTEX (+190 IPs, +47.5% -> re-qualifies with material_update_reason!)
                gdb.upsert_entity(
                    entity_type="tool",
                    canonical_name="ARTEX",
                    sub_type="ai-offensive-agent",
                    source_id="threatbook-artex",
                    observed_at=_utc_iso(0),
                    attributes={"last_feed_updated": _utc_iso(0), "active_ioc_count": 590},
                )
                r3 = pub.run_daily_pipeline(days=1, use_llm=False, enrich_candidates=False)
                self.assertEqual(r3["status"], "PUBLISHED")
                self.assertIn("surged", r3["lead_story"]["material_update_reason"])
            finally:
                base_db.close()

    def test_04_daily_enrichment_targets_only_fresh_unseen_entities(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_db, gdb, _ = self._new_graph_db(tmp)
            try:
                ensure_news_tables(gdb.conn)
                now_ts = _utc_iso(1)
                old_ts = _utc_iso(24 * 10)

                gdb.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name="CVE-2026-1111",
                    source_id="cisa-kev",
                    observed_at=now_ts,
                )
                gdb.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name="CVE-2026-2222",
                    source_id="cisa-kev",
                    observed_at=now_ts,
                    attributes={"nvd_checked_at": now_ts},  # Already checked <24h ago
                )
                gdb.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name="CVE-2020-0001",
                    source_id="cisa-kev",
                    observed_at=old_ts,  # Outside 1-day window
                )

                # Mark CVE-2026-3333 already published
                gdb.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name="CVE-2026-3333",
                    source_id="cisa-kev",
                    observed_at=now_ts,
                )
                cur = gdb.conn.execute(
                    """
                    INSERT INTO published_news_editions (edition_date, created_at, headline, lead_story_key, category, markdown_body)
                    VALUES ('2026-12-01', ?, 'Already Published', 'cve:CVE-2026-3333', 'vulnerability', '# Old')
                    """,
                    (now_ts,),
                )
                gdb.conn.execute(
                    """
                    INSERT INTO published_story_items (edition_id, item_key, item_type, role, title, cve_id, published_at)
                    VALUES (?, 'cve:CVE-2026-3333', 'cve', 'lead', 'Old', 'CVE-2026-3333', ?)
                    """,
                    (cur.lastrowid, now_ts),
                )
                gdb.conn.commit()

                mock_col = MagicMock(spec=MultiSourceCollector)
                enriched_names = []

                def fake_enrich(ent):
                    enriched_names.append(ent["canonical_name"])
                    return [f"Enriched {ent['canonical_name']}"]

                mock_col.enrich_entity_on_demand.side_effect = fake_enrich

                notes = run_daily_enrichment(gdb, mock_col, days=1, max_enrich=5)
                self.assertEqual(enriched_names, ["CVE-2026-1111"])
                self.assertEqual(notes, ["Enriched CVE-2026-1111"])

                # Running again same day must skip CVE-2026-1111 due to stamped daily_enriched_at
                enriched_names.clear()
                run_daily_enrichment(gdb, mock_col, days=1, max_enrich=5)
                self.assertEqual(enriched_names, [])
            finally:
                base_db.close()

    def test_05_two_stage_local_ollama_selection_and_article_draft(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_db, gdb, _ = self._new_graph_db(tmp)
            try:
                now_ts = _utc_iso(1)
                gdb.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name="CVE-2026-7777",
                    source_id="cisa-kev",
                    observed_at=now_ts,
                    description="Critical pre-auth RCE in Palo Alto PAN-OS GlobalProtect.",
                    attributes={
                        "vendor": "Palo Alto Networks",
                        "product": "PAN-OS",
                        "cvss_v3_score": 9.9,
                        "epss_score": 0.94,
                        "in_cisa_kev": True,
                    },
                )
                gdb.upsert_entity(
                    entity_type="report",
                    canonical_name="Datadog Observes IAM Role Enumeration Burst",
                    source_id="datadog-rss",
                    observed_at=now_ts,
                    attributes={
                        "url": "https://securitylabs.datadoghq.com/iam-burst",
                        "summary": "Cloud reconnaissance activity targeting AWS STS tokens.",
                    },
                )

                posted = []

                def fake_get(url, **kwargs):
                    return _fake_http_response(200, {"models": [{"name": "qwen3:8b"}]})

                def fake_post(url, **kwargs):
                    posted.append((url, kwargs["json"]))
                    if len(posted) == 1:
                        # Stage 1 editorial JSON selection with <think> block
                        return _fake_http_response(
                            200,
                            {
                                "message": {
                                    "content": (
                                        "<think>Compare PAN-OS KEV 9.9 vs IAM blog.</think>\n"
                                        + json.dumps(
                                            {
                                                "lead_story_id": "cve_cve_2026_7777",
                                                "secondary_story_ids": [],
                                                "selection_rationale": "CVSS 9.9 CISA KEV pre-auth RCE in PAN-OS demands immediate action.",
                                                "editorial_angle": "Urgent perimeter firewall patching alert",
                                                "skipped_reasons": {},
                                            }
                                        )
                                    )
                                }
                            },
                        )
                    # Stage 2 news article drafting
                    return _fake_http_response(
                        200,
                        {
                            "message": {
                                "content": (
                                    "<think>Drafting strictly from verified PAN-OS KEV JSON.</think>\n\n"
                                    "# Critical Palo Alto PAN-OS Pre-Auth RCE (CVE-2026-7777) Added to CISA KEV\n"
                                    "*Telemetry shows high exploit probability (EPSS 0.94) for CVSS 9.9 GlobalProtect flaw.*\n\n"
                                    "## What Happened\n"
                                    "CISA flagged CVE-2026-7777 affecting Palo Alto Networks PAN-OS.\n\n"
                                    "## Technical Breakdown\n"
                                    "CVSS v3 is 9.9 with EPSS 0.94.\n\n"
                                    "## Defender Actions & Remediation\n"
                                    "Patch PAN-OS immediately and restrict management exposure.\n\n"
                                    "## Verified Sources\n"
                                    "- https://nvd.nist.gov/vuln/detail/CVE-2026-7777"
                                )
                            }
                        },
                    )

                pub = DailyNewsPublisher(gdb)
                with patch("cti.llm_analyst.requests.get", side_effect=fake_get), patch(
                    "cti.llm_analyst.requests.post", side_effect=fake_post
                ):
                    # First preview with dry_run=True -> must NOT persist into ledger
                    dry_res = pub.run_daily_pipeline(
                        days=1,
                        use_llm=True,
                        dry_run=True,
                        enrich_candidates=False,
                    )
                    self.assertEqual(dry_res["status"], "DRY_RUN")
                    self.assertIsNone(dry_res["edition_id"])
                    self.assertEqual(len(list_published_history(gdb.conn)), 0)

                    # Second run without dry_run -> persists edition #1 cleanly
                    posted.clear()
                    live_res = pub.run_daily_pipeline(
                        days=1,
                        use_llm=True,
                        dry_run=False,
                        enrich_candidates=False,
                    )

                self.assertEqual(live_res["status"], "PUBLISHED")
                self.assertEqual(live_res["edition_id"], 1)
                self.assertEqual(live_res["selection"]["selection_mode"], "llm")
                self.assertEqual(live_res["llm_metadata"]["model"], "qwen3:8b")
                self.assertTrue(live_res["llm_metadata"]["local_private"])
                self.assertIn("CVE-2026-7777", live_res["headline"])
                self.assertIn("## Defender Actions & Remediation", live_res["markdown"])
                self.assertEqual(len(list_published_history(gdb.conn)), 1)
            finally:
                base_db.close()

    def test_06_llm_malformed_json_selection_falls_back_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_db, gdb, _ = self._new_graph_db(tmp)
            try:
                now_ts = _utc_iso(1)
                gdb.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name="CVE-2026-8888",
                    source_id="cisa-kev",
                    observed_at=now_ts,
                    description="Active RCE flaw in Envoy Proxy.",
                    attributes={"vendor": "CNCF", "product": "Envoy", "cvss_v3_score": 9.1, "in_cisa_kev": True},
                )

                call_idx = {"n": 0}

                def fake_post(url, **kwargs):
                    call_idx["n"] += 1
                    if call_idx["n"] == 1:
                        # Stage 1 emits prose instead of valid JSON
                        return _fake_http_response(
                            200,
                            {"message": {"content": "I recommend choosing CVE-2026-8888 today."}},
                        )
                    return _fake_http_response(
                        200,
                        {
                            "message": {
                                "content": "# Envoy Proxy Critical Flaw CVE-2026-8888\n\n## What Happened\nActive flaw in Envoy CVE-2026-8888."
                            }
                        },
                    )

                pub = DailyNewsPublisher(gdb)
                with patch("cti.llm_analyst.requests.post", side_effect=fake_post):
                    res = pub.run_daily_pipeline(
                        days=1,
                        use_llm=True,
                        llm_model="qwen3",
                        enrich_candidates=False,
                    )

                self.assertEqual(res["status"], "PUBLISHED")
                self.assertEqual(res["selection"]["selection_mode"], "deterministic_fallback")
                self.assertEqual(res["lead_story"]["cves"], ["CVE-2026-8888"])
                self.assertIn("CVE-2026-8888", res["markdown"])
            finally:
                base_db.close()

    def test_07_cli_daily_news_end_to_end_and_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_db, gdb, db_path = self._new_graph_db(tmp, "cli_news.db")
            # Default source table count invariant before any lazy custom writes
            self.assertEqual(gdb.conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0], 24)

            now_ts = _utc_iso(1)
            gdb.upsert_entity(
                entity_type="vulnerability",
                canonical_name="CVE-2026-5001",
                source_id="cisa-kev",
                observed_at=now_ts,
                description="High severity flaw in AWS IAM Authenticator.",
                attributes={"vendor": "AWS", "product": "IAM Authenticator", "cvss_v3_score": 8.8, "in_cisa_kev": True},
            )
            gdb.upsert_entity(
                entity_type="report",
                canonical_name="Microsoft Advisory on Entra OAuth Token Replay",
                source_id="microsoft-rss",
                observed_at=_utc_iso(2),
                attributes={
                    "url": "https://microsoft.com/security/oauth-replay",
                    "summary": "Entra OAuth refresh token replay mitigated via CAE.",
                },
            )
            base_db.close()

            md1 = Path(tmp) / "day1.md"
            out1 = Path(tmp) / "day1.json"
            hist_json = Path(tmp) / "history.json"

            # Day 1 offline deterministic CLI execution (--max-candidates 1 so Day 2 story stays queued)
            rc1 = cloud_sentinel.main(
                [
                    "daily-news",
                    "--db",
                    str(db_path),
                    "--offline",
                    "--no-llm",
                    "--max-candidates",
                    "1",
                    "--markdown",
                    str(md1),
                    "--output",
                    str(out1),
                ]
            )
            self.assertEqual(rc1, 0)
            self.assertTrue(md1.exists())
            self.assertTrue(out1.exists())
            d1_saved = json.loads(out1.read_text(encoding="utf-8"))
            self.assertEqual(d1_saved["status"], "PUBLISHED")
            self.assertIn("CVE-2026-5001", md1.read_text(encoding="utf-8"))

            # Day 2 advances automatically to Story B without repeating CVE-2026-5001
            out2 = Path(tmp) / "day2.json"
            rc2 = cloud_sentinel.main(
                [
                    "daily-news",
                    "--db",
                    str(db_path),
                    "--offline",
                    "--no-llm",
                    "--output",
                    str(out2),
                ]
            )
            self.assertEqual(rc2, 0)
            d2_saved = json.loads(out2.read_text(encoding="utf-8"))
            self.assertEqual(d2_saved["status"], "PUBLISHED")
            self.assertIn("Entra OAuth", d2_saved["headline"])
            self.assertGreaterEqual(len(d2_saved["suppressed_duplicates"]), 1)

            # `--history` returns both editions cleanly and DB has 0 FK violations
            rc_hist = cloud_sentinel.main(
                ["daily-news", "--db", str(db_path), "--history", "--output", str(hist_json)]
            )
            self.assertEqual(rc_hist, 0)
            hist_data = json.loads(hist_json.read_text(encoding="utf-8"))
            self.assertEqual(len(hist_data), 2)

            check_conn = cloud_sentinel.ThreatIntelDB(db_path=db_path)
            try:
                self.assertEqual(len(check_conn.conn.execute("PRAGMA foreign_key_check").fetchall()), 0)
            finally:
                check_conn.close()


if __name__ == "__main__":
    unittest.main()
