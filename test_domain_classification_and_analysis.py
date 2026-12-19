#!/usr/bin/env python3
"""
Tests covering intelligence domain classification, independent per-domain ingestion,
isolated per-domain analysis, local LLM domain briefings, and CLI integration.
"""

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import cloud_sentinel
from cti.collectors import EXTENDED_RSS_FEEDS, LAZY_RESEARCH_SOURCES
from cti.database import CTIGraphDB
from cti.domains import (
    DOMAIN_ORDER,
    INTEL_DOMAINS,
    analyze_domain,
    classify_intel_domains,
    normalize_domain_id,
    parse_domain_list,
    summarize_all_domains,
    sync_domain_feeds,
)
from cti.http_client import CachedHttpClient

_PROOFPOINT_RSS = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Proofpoint Threat Insight</title>
  <item>
    <title>TA577 Spoofs DMARC for BEC and M365 Inbox Rule Theft</title>
    <link>https://www.proofpoint.com/us/blog/threat-insight/ta577-bec</link>
    <pubDate>Tue, 01 Dec 2026 10:00:00 GMT</pubDate>
    <description>Business email compromise campaign targeting Microsoft 365 Exchange Online mailboxes with spoofed DMARC.</description>
  </item>
</channel></rss>"""

_COFENSE_RSS = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Cofense Threat Intelligence</title>
  <item>
    <title>Credential Harvesting Phishing Kit Targets Enterprise Webmail</title>
    <link>https://cofense.com/blog/cred-harvest-kit</link>
    <pubDate>Tue, 01 Dec 2026 11:00:00 GMT</pubDate>
    <description>Active phishing lure with malicious HTML smuggling attachment.</description>
  </item>
</channel></rss>"""

_OWASP_GENAI_RSS = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>OWASP GenAI</title>
  <item>
    <title>Indirect Prompt Injection Attacks Against MCP Server Agents</title>
    <link>https://genai.owasp.org/2026/12/01/mcp-prompt-injection/</link>
    <pubDate>Tue, 01 Dec 2026 09:00:00 GMT</pubDate>
    <description>Demonstrates tool hijacking via Model Context Protocol servers and poisoned RAG chunks.</description>
  </item>
</channel></rss>"""

_EMBRACE_RSS = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Embrace The Red</title>
  <item>
    <title>Zero-Click Copilot Agent Data Exfiltration via Markdown Image</title>
    <link>https://embracethered.com/blog/posts/2026/copilot-exfil/</link>
    <pubDate>Tue, 01 Dec 2026 08:00:00 GMT</pubDate>
    <description>Indirect prompt injection triggers unauthorized LLM tool invocation.</description>
  </item>
</channel></rss>"""

_EMPTY_RSS = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Empty Feed</title></channel></rss>"""


class TestDomainClassificationAndAnalysis(unittest.TestCase):
    def test_01_domain_aliases_registry_and_baseline_sources(self) -> None:
        self.assertEqual(len(DOMAIN_ORDER), 7)
        self.assertEqual(set(INTEL_DOMAINS.keys()), set(DOMAIN_ORDER))
        mem_conn = sqlite3.connect(":memory:")
        try:
            CTIGraphDB(mem_conn)
            base_cnt = mem_conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0]
            self.assertEqual(int(base_cnt), 24)
        finally:
            mem_conn.close()

        for sid in ("proofpoint-rss", "cofense-rss", "owasp-genai-rss", "embracethered-rss", "trailofbits-rss"):
            self.assertIn(sid, LAZY_RESEARCH_SOURCES)
            self.assertTrue(any(src_id == sid for src_id, _ in EXTENDED_RSS_FEEDS.values()))

        self.assertEqual(normalize_domain_id("cves"), "cve")
        self.assertEqual(normalize_domain_id("Cloud_Intel"), "cloud")
        self.assertEqual(normalize_domain_id("email-security"), "email")
        self.assertEqual(normalize_domain_id("phishing-attacks"), "phishing")
        self.assertEqual(normalize_domain_id("network_security"), "network")
        self.assertEqual(normalize_domain_id("ai-security"), "ai")
        self.assertEqual(normalize_domain_id("supplychain"), "supply-chain")
        self.assertIsNone(normalize_domain_id("nonexistent-domain"))

        self.assertEqual(parse_domain_list("all"), list(DOMAIN_ORDER))
        self.assertEqual(
            parse_domain_list("email-security, phishing_attacks, supplychain, email"),
            ["email", "phishing", "supply-chain"],
        )
        with self.assertRaises(ValueError):
            parse_domain_list("bogus-domain")

    def test_02_hybrid_classification_dedicates_and_multi_topic(self) -> None:
        # Dedicated single-domain sources
        self.assertEqual(
            classify_intel_domains(text="45.1.2.3:8080", source_id="threatbook-artex", entity_type="indicator"),
            ["ai"],
        )
        self.assertEqual(
            classify_intel_domains(text="https://evil-login.example/auth", source_id="openphish", entity_type="indicator"),
            ["phishing"],
        )
        self.assertEqual(
            classify_intel_domains(text="CVE-2026-1000", source_id="cisa-kev", entity_type="vulnerability"),
            ["cve"],
        )
        self.assertEqual(
            classify_intel_domains(text="198.51.100.1", source_id="tor-exit-list", entity_type="indicator"),
            ["network"],
        )

        # Multi-topic research feeds classify strictly by matched content
        ms_email_phish = classify_intel_domains(
            text="TA555 runs BEC with spoofed DMARC and AiTM phishing against Microsoft 365 O365",
            source_id="microsoft-rss",
            entity_type="report",
        )
        self.assertEqual(ms_email_phish, ["email", "phishing"])

        wiz_cloud_supply = classify_intel_domains(
            text="Malicious PyPI package steals AWS IAM credentials in GitHub Actions CI/CD",
            source_id="wiz-rss",
            entity_type="report",
        )
        self.assertEqual(wiz_cloud_supply, ["cloud", "supply-chain"])

        # Generic multi-topic advisory falls back cleanly to its primary domain
        fallback_net = classify_intel_domains(
            text="Monthly threat landscape retrospective",
            source_id="mandiant-rss",
            entity_type="report",
        )
        self.assertEqual(fallback_net, ["network"])

    def test_03_independent_per_domain_ingestion_email_and_ai(self) -> None:
        requested_urls = []

        def fake_get(url, **kwargs):
            requested_urls.append(url)
            resp = MagicMock()
            resp.headers = {}
            resp.status_code = 200
            if "proofpoint.com" in url:
                resp.text = _PROOFPOINT_RSS
            elif "cofense.com" in url:
                resp.text = _COFENSE_RSS
            elif "spamhaus.org" in url:
                resp.text = '{"cidr": "203.0.113.0/24", "sblid": "SBL999999", "rir": "arin"}\n'
            elif "genai.owasp.org" in url:
                resp.text = _OWASP_GENAI_RSS
            elif "embracethered.com" in url:
                resp.text = _EMBRACE_RSS
            elif "stix-atlas.json" in url:
                resp.text = json.dumps(
                    {
                        "type": "bundle",
                        "objects": [
                            {
                                "type": "attack-pattern",
                                "name": "LLM Prompt Injection",
                                "external_references": [
                                    {"external_id": "AML.T0051", "url": "https://atlas.mitre.org/techniques/AML.T0051"}
                                ],
                            }
                        ],
                    }
                )
            elif "ARTEX.txt" in url:
                resp.text = "203.0.113.77:4444\n"
            elif "CSAI.txt" in url:
                resp.text = "198.51.100.88:9001\n"
            else:
                resp.text = _EMPTY_RSS
            return resp

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "domain_ingest.db"
            tdb = cloud_sentinel.ThreatIntelDB(db_path=db_path)
            try:
                gdb = CTIGraphDB(tdb.conn)
                mock_session = MagicMock()
                mock_session.proxies = {}
                mock_session.get.side_effect = fake_get
                http = CachedHttpClient(
                    tdb.conn,
                    session=mock_session,
                    dns_resolver=lambda h: ["93.184.216.34"],
                    sleep_fn=lambda s: None,
                )

                # 1. Sync ONLY email domain (no Spamhaus L3 netblocks or unrelated domains)
                email_res = sync_domain_feeds(
                    tdb, gdb, http, domains=["email"], force_refresh=True
                )
                self.assertEqual(email_res["domains"], ["email"])
                self.assertGreaterEqual(email_res["total_ingested"], 2)  # Proofpoint + Cofense
                self.assertTrue(any("proofpoint.com" in u for u in requested_urls))
                self.assertTrue(any("cofense.com" in u for u in requested_urls))
                self.assertFalse(any("spamhaus.org" in u for u in requested_urls))
                # Must NEVER hit unrelated domains like Tor, OpenPhish, ARTEX, or CISA KEV
                self.assertFalse(any("openphish" in u or "ARTEX" in u or "known_exploited" in u or "torproject" in u for u in requested_urls))

                # 1b. Spamhaus DROP belongs strictly to network domain
                requested_urls.clear()
                net_res = sync_domain_feeds(
                    tdb, gdb, http, domains=["network"], force_refresh=True
                )
                self.assertEqual(net_res["domains"], ["network"])
                self.assertTrue(any("spamhaus.org" in u for u in requested_urls))

                # Check persisted domain tags on Proofpoint report
                row = tdb.conn.execute(
                    "SELECT attributes_json FROM entities WHERE canonical_name LIKE 'TA577 Spoofs DMARC%'"
                ).fetchone()
                self.assertIsNotNone(row)
                attrs = json.loads(row["attributes_json"])
                self.assertIn("email", attrs["intel_domains"])

                # 2. Sync ONLY ai domain cleanly (ThreatBook ARTEX/CSAI is strictly opt-in)
                requested_urls.clear()
                ai_res = sync_domain_feeds(
                    tdb, gdb, http, domains=["ai"], force_refresh=True
                )
                self.assertEqual(ai_res["domains"], ["ai"])
                self.assertGreaterEqual(ai_res["total_ingested"], 3)  # MITRE ATLAS + 2 AI blog posts (no ARTEX/CSAI)
                self.assertFalse(any("ARTEX.txt" in u or "CSAI.txt" in u for u in requested_urls))
                self.assertTrue(any("stix-atlas.json" in u for u in requested_urls))
                self.assertTrue(any("genai.owasp.org" in u for u in requested_urls))
                self.assertTrue(any("embracethered.com" in u for u in requested_urls))
                self.assertFalse(any("proofpoint.com" in u or "openphish" in u or "known_exploited" in u for u in requested_urls))

                # 2b. Explicit opt-in include_agentic_iocs=True fetches ARTEX/CSAI
                requested_urls.clear()
                ai_opt_res = sync_domain_feeds(
                    tdb, gdb, http, domains=["ai"], force_refresh=True, include_agentic_iocs=True
                )
                self.assertEqual(ai_opt_res["domains"], ["ai"])
                self.assertTrue(any("ARTEX.txt" in u for u in requested_urls))
                self.assertTrue(any("CSAI.txt" in u for u in requested_urls))
            finally:
                tdb.close()

    def test_04_isolated_per_domain_analysis_and_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "domain_analyze.db"
            tdb = cloud_sentinel.ThreatIntelDB(db_path=db_path)
            try:
                gdb = CTIGraphDB(tdb.conn)
                # 1. CVE domain
                gdb.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name="CVE-2026-4100",
                    source_id="cisa-kev",
                    sub_type="cve",
                    attributes={"severity": "critical", "cvss_v3_score": 9.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "in_cisa_kev": True, "vendor": "Acme", "epss_score": 0.91},
                )
                # 2. Cloud domain
                gdb.upsert_entity(
                    entity_type="cloud-principal",
                    canonical_name="ProdAdminRole",
                    source_id="aws-cloudtrail",
                    provider="aws",
                    sub_type="iam-role",
                )
                # 3. Email domain
                gdb.register_source("proofpoint-rss", "Proofpoint Threat Insight", "B", source_type="research-report")
                gdb.upsert_entity(
                    entity_type="report",
                    canonical_name="Vendor Email Compromise (VEC) Using Spoofed DMARC and OAuth Inbox Rules",
                    source_id="proofpoint-rss",
                    sub_type="threat-research",
                    tags=["domain:email"],
                    attributes={"intel_domains": ["email"], "url": "https://www.proofpoint.com/example-vec"},
                )
                # 4. Phishing domain
                gdb.register_source("openphish", "OpenPhish", "B", source_type="malware_feed")
                gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="https://login-verify.example-phish.xyz/auth",
                    source_id="openphish",
                    sub_type="url",
                    attributes={"phishing_source": "openphish"},
                )
                # 5. Network domain
                gdb.register_source("tor-exit-list", "Tor Bulk Exit List", "B", source_type="network_feed")
                gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="192.0.2.55",
                    source_id="tor-exit-list",
                    sub_type="ipv4-addr",
                    attributes={"is_anonymizer": True, "anonymizer_type": "tor-exit", "asn_or_context": "AS64512"},
                )
                # 6. AI domain
                gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="198.51.100.44:7777",
                    source_id="threatbook-artex",
                    sub_type="network-endpoint",
                    attributes={"agentic_tool": "ARTEX"},
                )
                # 7. Supply-chain domain
                gdb.register_source("safedep-rss", "SafeDep", "B", source_type="research-report")
                gdb.upsert_entity(
                    entity_type="report",
                    canonical_name="Malicious npm Package Exfiltrates Environment Tokens in GitHub Actions",
                    source_id="safedep-rss",
                    sub_type="threat-research",
                    tags=["domain:supply-chain"],
                    attributes={"intel_domains": ["supply-chain"], "url": "https://safedep.io/blog/malicious-npm"},
                )
                tdb.conn.commit()
            finally:
                tdb.close()

            ro_gdb = CTIGraphDB.open_readonly(db_path)
            try:
                matrix = summarize_all_domains(ro_gdb, days=30)
                by_id = {row["domain"]: row for row in matrix["domains"]}
                self.assertEqual(by_id["cve"]["vulnerabilities"], 1)
                self.assertGreaterEqual(by_id["cloud"]["total_entities"], 1)
                self.assertEqual(by_id["email"]["reports"], 1)
                self.assertEqual(by_id["phishing"]["indicators"], 1)
                self.assertGreaterEqual(by_id["network"]["indicators"], 1)
                self.assertEqual(by_id["ai"]["indicators"], 1)
                self.assertEqual(by_id["supply-chain"]["reports"], 1)

                # Check isolation & domain-specific KPIs across all 7 domains
                cve_rep = analyze_domain(ro_gdb, "cve")
                self.assertEqual(cve_rep["domain_metrics"]["kev_count"], 1)
                self.assertEqual(cve_rep["domain_metrics"]["zero_click_network_unauth_count"], 1)
                self.assertEqual(cve_rep["summary"]["indicators"], 0)

                email_rep = analyze_domain(ro_gdb, "email-security")
                self.assertEqual(email_rep["domain"], "email")
                self.assertEqual(email_rep["summary"]["reports"], 1)
                self.assertEqual(email_rep["summary"]["indicators"], 0)
                self.assertIn("BEC / Vendor Email Compromise", email_rep["domain_metrics"]["theme_breakdown"])

                phish_rep = analyze_domain(ro_gdb, "phishing")
                self.assertEqual(phish_rep["domain_metrics"]["phishing_indicators_count"], 1)
                self.assertEqual(phish_rep["domain_metrics"]["by_feed_source"]["openphish"], 1)
                self.assertIn("login-verify.example-phish.xyz", [h["host"] for h in phish_rep["domain_metrics"]["top_hosts"]])

                net_rep = analyze_domain(ro_gdb, "network")
                self.assertEqual(net_rep["domain_metrics"]["anonymizer_indicators"], 1)

                ai_rep = analyze_domain(ro_gdb, "ai")
                self.assertEqual(ai_rep["domain_metrics"]["threatbook_artex_iocs"], 1)
                self.assertIn("198.51.100.44:7777", ai_rep["briefing_markdown"])
                self.assertNotIn("login-verify.example-phish.xyz", ai_rep["briefing_markdown"])

                sc_rep = analyze_domain(ro_gdb, "supplychain")
                self.assertEqual(sc_rep["domain"], "supply-chain")
                self.assertIn("npm", sc_rep["domain_metrics"]["ecosystem_breakdown"])
                self.assertIn("## Actionable Defender Controls", sc_rep["briefing_markdown"])
            finally:
                ro_gdb.conn.close()

    def test_05_llm_domain_briefing_with_mocked_ollama(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "domain_llm.db"
            tdb = cloud_sentinel.ThreatIntelDB(db_path=db_path)
            try:
                gdb = CTIGraphDB(tdb.conn)
                gdb.register_source("owasp-genai-rss", "OWASP GenAI", "B", source_type="research-report")
                gdb.upsert_entity(
                    entity_type="report",
                    canonical_name="Indirect Prompt Injection Against MCP Tools",
                    source_id="owasp-genai-rss",
                    sub_type="threat-research",
                    tags=["domain:ai"],
                    attributes={"intel_domains": ["ai"], "url": "https://genai.owasp.org/feed/"},
                )
                tdb.conn.commit()
            finally:
                tdb.close()

            ro_gdb = CTIGraphDB.open_readonly(db_path)
            try:
                fake_tags = MagicMock(status_code=200)
                fake_tags.json.return_value = {"models": [{"name": "qwen3:8b"}]}
                fake_chat = MagicMock(status_code=200)
                fake_chat.json.return_value = {
                    "message": {
                        "content": (
                            "# AI Security — Intelligence Briefing\n"
                            "*Grounded AI domain summary.*\n\n"
                            "## Domain Threat Landscape\nIndirect Prompt Injection Against MCP Tools observed in `owasp-genai-rss`.\n\n"
                            "## Key Findings & Priority Signals\n- Indirect Prompt Injection Against MCP Tools.\n\n"
                            "## Actionable Defender Controls\n- Sandbox MCP tool execution.\n\n"
                            "## Verified Sources\n- https://genai.owasp.org/feed/\n"
                        )
                    }
                }
                with patch("cti.llm_analyst.requests.get", return_value=fake_tags), patch(
                    "cti.llm_analyst.requests.post", return_value=fake_chat
                ):
                    rep = analyze_domain(ro_gdb, "ai", use_llm=True, llm_provider="ollama", llm_model="qwen3:8b")

                self.assertEqual(rep["llm_analysis"]["status"], "OK")
                self.assertTrue(rep["llm_analysis"]["local_private"])
                self.assertIn("Indirect Prompt Injection Against MCP Tools", rep["briefing_markdown"])
            finally:
                ro_gdb.conn.close()

    def test_06_cli_sync_and_analyze_integration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "cli_domains.db"
            sync_json = Path(tmp) / "sync_email.json"
            matrix_json = Path(tmp) / "matrix.json"
            analyze_json = Path(tmp) / "email_report.json"
            analyze_md = Path(tmp) / "email_report.md"

            def fake_get(url, **kwargs):
                resp = MagicMock()
                resp.headers = {}
                resp.status_code = 200
                if "proofpoint.com" in url:
                    resp.text = _PROOFPOINT_RSS
                elif "cofense.com" in url:
                    resp.text = _COFENSE_RSS
                else:
                    resp.text = _EMPTY_RSS
                return resp

            mock_session = MagicMock()
            mock_session.proxies = {}
            mock_session.get.side_effect = fake_get

            # Mock CachedHttpClient creation inside cloud_sentinel so no real network runs
            orig_client = cloud_sentinel.CachedHttpClient

            def client_factory(conn, **kwargs):
                return orig_client(
                    conn,
                    session=mock_session,
                    dns_resolver=lambda h: ["93.184.216.34"],
                    sleep_fn=lambda s: None,
                )

            with patch.object(cloud_sentinel, "CachedHttpClient", side_effect=client_factory):
                rc1 = cloud_sentinel.main(
                    ["--db", str(db_path), "sync", "--domain", "email", "--refresh-feeds", "-o", str(sync_json)]
                )
            self.assertEqual(rc1, 0)
            sync_data = json.loads(sync_json.read_text(encoding="utf-8"))
            self.assertEqual(sync_data["domains"], ["email"])
            self.assertEqual(sync_data["total_ingested"], 2)

            rc2 = cloud_sentinel.main(["--db", str(db_path), "analyze", "all", "-o", str(matrix_json)])
            self.assertEqual(rc2, 0)
            matrix_data = json.loads(matrix_json.read_text(encoding="utf-8"))
            self.assertEqual(len(matrix_data["domains"]), 7)

            rc3 = cloud_sentinel.main(
                [
                    "--db", str(db_path),
                    "analyze",
                    "--domain", "email",
                    "-o", str(analyze_json),
                    "--markdown", str(analyze_md),
                ]
            )
            self.assertEqual(rc3, 0)
            rep_data = json.loads(analyze_json.read_text(encoding="utf-8"))
            self.assertEqual(rep_data["domain"], "email")
            self.assertEqual(rep_data["summary"]["reports"], 2)
            self.assertIn("TA577 Spoofs DMARC", analyze_md.read_text(encoding="utf-8"))

    def test_07_central_write_time_domain_invariant_all_sources(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            gdb = CTIGraphDB(conn)
            for sid, name, rtype in (
                ("safedep-rss", "SafeDep", "research-report"),
                ("openphish", "OpenPhish", "malware_feed"),
                ("tor-exit-list", "Tor Exit", "network_feed"),
                ("proofpoint-rss", "Proofpoint", "research-report"),
            ):
                gdb.register_source(sid, name, "B", source_type=rtype)

            cases = [
                ("safedep-rss", "report", "Malicious npm package loader", "", "supply-chain"),
                ("openphish", "indicator", "https://phish-demo.example/login", "url", "phishing"),
                ("threatbook-artex", "indicator", "198.51.100.33:4444", "network-endpoint", "ai"),
                ("cisa-kev", "vulnerability", "CVE-2026-8888", "cve", "cve"),
                ("aws-cloudtrail", "cloud-principal", "AdminDeployRole", "iam-role", "cloud"),
                ("tor-exit-list", "indicator", "192.0.2.88", "ipv4-addr", "network"),
                ("proofpoint-rss", "report", "BEC Spoofing Advisory", "", "email"),
            ]
            for sid, etype, cname, stype, expected_primary in cases:
                eid, _ = gdb.upsert_entity(
                    entity_type=etype,
                    canonical_name=cname,
                    source_id=sid,
                    sub_type=stype,
                    provider="aws" if etype == "cloud-principal" else None,
                )
                ent = conn.execute("SELECT attributes_json FROM entities WHERE id = ?", (eid,)).fetchone()
                attrs = json.loads(ent[0])
                self.assertEqual(attrs.get("primary_domain"), expected_primary)
                self.assertIn(expected_primary, attrs.get("intel_domains") or [])

                obs = conn.execute(
                    "SELECT tags_json FROM entity_observations WHERE entity_id = ? AND source_id = ?",
                    (eid, sid),
                ).fetchone()
                self.assertIn(f"domain:{expected_primary}", json.loads(obs[0]))
        finally:
            conn.close()

    def test_08_multi_source_domain_accumulation(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            gdb = CTIGraphDB(conn)
            gdb.register_source("tor-exit-list", "Tor Exit", "B", source_type="network_feed")
            eid1, _ = gdb.upsert_entity(
                entity_type="indicator",
                canonical_name="203.0.113.155",
                source_id="tor-exit-list",
                sub_type="ipv4-addr",
            )
            eid2, _ = gdb.upsert_entity(
                entity_type="indicator",
                canonical_name="203.0.113.155",
                source_id="threatbook-artex",
                sub_type="ipv4-addr",
                attributes={"agentic_tool": "ARTEX"},
            )
            self.assertEqual(eid1, eid2)
            attrs = json.loads(
                conn.execute("SELECT attributes_json FROM entities WHERE id = ?", (eid1,)).fetchone()[0]
            )
            self.assertEqual(attrs["primary_domain"], "network")
            self.assertEqual(attrs["intel_domains"], ["network", "ai"])

            tags_tor = json.loads(
                conn.execute(
                    "SELECT tags_json FROM entity_observations WHERE entity_id = ? AND source_id = 'tor-exit-list'",
                    (eid1,),
                ).fetchone()[0]
            )
            self.assertIn("domain:network", tags_tor)
        finally:
            conn.close()

    def test_09_idempotent_domain_backfill_and_hygiene_index(self) -> None:
        from cti.hygiene import repair_database_hygiene

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "legacy_backfill.db"
            tdb = cloud_sentinel.ThreatIntelDB(db_path=db_path)
            try:
                gdb = CTIGraphDB(tdb.conn)
                gdb.register_source("safedep-rss", "SafeDep", "B", source_type="research-report")
                eid, _ = gdb.upsert_entity(
                    entity_type="report",
                    canonical_name="Legacy SafeDep Advisory Before Domain Tags",
                    source_id="safedep-rss",
                    sub_type="threat-research",
                )
                # Strip intel_domains/primary_domain and domain:* tags directly to simulate legacy DB state
                attrs = json.loads(
                    tdb.conn.execute("SELECT attributes_json FROM entities WHERE id = ?", (eid,)).fetchone()[0]
                )
                attrs.pop("intel_domains", None)
                attrs.pop("primary_domain", None)
                tdb.conn.execute("UPDATE entities SET attributes_json = ? WHERE id = ?", (json.dumps(attrs), eid))
                tdb.conn.execute("UPDATE entity_observations SET tags_json = '[\"safedep\"]' WHERE entity_id = ?", (eid,))
                hist_before = tdb.conn.execute("SELECT COUNT(*) FROM observation_history").fetchone()[0]
                tdb.conn.commit()
            finally:
                tdb.close()

            rep1 = repair_database_hygiene(db_path)
            self.assertEqual(rep1["status"], "REPAIRED")
            self.assertEqual(rep1["post_fk_violations"], 0)
            self.assertGreaterEqual(rep1["backfilled_domains"]["entities_updated"], 1)
            self.assertGreaterEqual(rep1["backfilled_domains"]["observations_updated"], 1)

            conn_chk = sqlite3.connect(str(db_path))
            try:
                attrs_after = json.loads(
                    conn_chk.execute("SELECT attributes_json FROM entities WHERE id = ?", (eid,)).fetchone()[0]
                )
                self.assertEqual(attrs_after["primary_domain"], "supply-chain")
                self.assertEqual(attrs_after["intel_domains"], ["supply-chain"])
                obs_tags = json.loads(
                    conn_chk.execute("SELECT tags_json FROM entity_observations WHERE entity_id = ?", (eid,)).fetchone()[0]
                )
                self.assertIn("domain:supply-chain", obs_tags)
                idx = conn_chk.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_entities_primary_domain'"
                ).fetchone()
                self.assertIsNotNone(idx)
                hist_after = conn_chk.execute("SELECT COUNT(*) FROM observation_history").fetchone()[0]
                self.assertEqual(hist_before, hist_after)
            finally:
                conn_chk.close()

            # Second repair run must be strictly idempotent
            rep2 = repair_database_hygiene(db_path)
            self.assertEqual(rep2["backfilled_domains"]["entities_updated"], 0)
            self.assertEqual(rep2["backfilled_domains"]["observations_updated"], 0)

    def test_10_trusted_feed_host_allowlist_guardrail(self) -> None:
        from cti.cve_intel import CISA_KEV_URL, CIRCL_CVE_V5_DETAIL_URL, CIRCL_RECENT_CVELISTV5_URL, FIRST_EPSS_URL, NVD_V2_BASE_URL
        from cti.collectors import THREATBOOK_AGENTIC_FEEDS
        from cti.domains import TRUSTED_FEED_HOSTS, validate_trusted_feed_url
        from cti.routing_and_ranking import (
            CLOUDFLARE_RADAR_ASN_URL,
            CLOUDFLARE_RADAR_BGP_HIJACKS_URL,
            CLOUDFLARE_RADAR_BGP_LEAKS_URL,
            CLOUDFLARE_RADAR_DOMAIN_RANK_URL,
            CLOUDFLARE_URLSCANNER_SEARCH_URL,
            RIPESTAT_NETWORK_INFO_URL,
            RIPESTAT_RPKI_VALIDATION_URL,
            TRANCO_DOMAIN_RANK_URL,
        )
        from cti.threat_feeds import (
            ABUSEIPDB_CHECK_URL,
            BGPVIEW_IP_URL,
            C2_TRACKER_ALL_CSV_URL,
            CIRCL_PDNS_URL,
            EMERGING_THREATS_COMPROMISED_URL,
            EXTENDED_FEED_SOURCES,
            FIREHOL_LEVEL1_URL,
            GHSA_CRITICAL_FEED_URL,
            GHSA_MALWARE_FEED_URL,
            GITHUB_ADVISORIES_URL,
            K8S_OFFICIAL_CVE_FEED_URL,
            MITRE_ATLAS_STIX_URL,
            MNEMONIC_PDNS_URL,
            NUCLEI_CVE_INDEX_URL,
            OPENPHISH_FEED_URL,
            OSV_QUERY_URL,
            OSV_VULN_URL,
            PHISHSTATS_API_URL,
            RANSOMWARE_LIVE_RECENT_URL,
            SECURITYTRAILS_DOMAIN_PDNS_URL,
            SPAMHAUS_DROP_JSON_URL,
            SSLBL_IP_CSV_URL,
            SSLBL_JA3_CSV_URL,
            TOR_BULK_EXIT_URL,
            URLHAUS_RECENT_JSON_URL,
            URLSCAN_SEARCH_URL,
            VULNCHECK_KEV_URL,
        )

        urls_to_check = []
        for _, (_, url) in EXTENDED_RSS_FEEDS.items():
            urls_to_check.append(url)
        for _, (_, _, _, url, _) in LAZY_RESEARCH_SOURCES.items():
            urls_to_check.append(url)
        for _, (_, _, _, url, _) in EXTENDED_FEED_SOURCES.items():
            urls_to_check.append(url)
        for _, info in THREATBOOK_AGENTIC_FEEDS.items():
            urls_to_check.append(info["url"])
        urls_to_check.extend(
            [
                CISA_KEV_URL,
                CIRCL_CVE_V5_DETAIL_URL,
                CIRCL_RECENT_CVELISTV5_URL,
                FIRST_EPSS_URL,
                NVD_V2_BASE_URL,
                CLOUDFLARE_RADAR_ASN_URL,
                CLOUDFLARE_RADAR_BGP_HIJACKS_URL,
                CLOUDFLARE_RADAR_BGP_LEAKS_URL,
                CLOUDFLARE_RADAR_DOMAIN_RANK_URL,
                CLOUDFLARE_URLSCANNER_SEARCH_URL,
                RIPESTAT_NETWORK_INFO_URL,
                RIPESTAT_RPKI_VALIDATION_URL,
                TRANCO_DOMAIN_RANK_URL,
                ABUSEIPDB_CHECK_URL,
                BGPVIEW_IP_URL,
                C2_TRACKER_ALL_CSV_URL,
                CIRCL_PDNS_URL,
                EMERGING_THREATS_COMPROMISED_URL,
                FIREHOL_LEVEL1_URL,
                GHSA_CRITICAL_FEED_URL,
                GHSA_MALWARE_FEED_URL,
                GITHUB_ADVISORIES_URL,
                K8S_OFFICIAL_CVE_FEED_URL,
                MITRE_ATLAS_STIX_URL,
                MNEMONIC_PDNS_URL,
                NUCLEI_CVE_INDEX_URL,
                OPENPHISH_FEED_URL,
                OSV_QUERY_URL,
                OSV_VULN_URL,
                PHISHSTATS_API_URL,
                RANSOMWARE_LIVE_RECENT_URL,
                SECURITYTRAILS_DOMAIN_PDNS_URL,
                SPAMHAUS_DROP_JSON_URL,
                SSLBL_IP_CSV_URL,
                SSLBL_JA3_CSV_URL,
                TOR_BULK_EXIT_URL,
                URLHAUS_RECENT_JSON_URL,
                URLSCAN_SEARCH_URL,
                VULNCHECK_KEV_URL,
            ]
        )

        self.assertGreater(len(TRUSTED_FEED_HOSTS), 50)
        for u in urls_to_check:
            ok, err = validate_trusted_feed_url(u)
            self.assertTrue(ok, f"Registered URL failed trusted host check: {err}")

        # Negative checks: unapproved hosts and insecure schemes MUST be rejected
        ok_bad_host, err_bad_host = validate_trusted_feed_url("https://untrusted-c2-exfil.example/feed.xml")
        self.assertFalse(ok_bad_host)
        self.assertIn("untrusted feed host", err_bad_host.lower())

        ok_http, err_http = validate_trusted_feed_url("http://safedep.io/rss.xml")
        self.assertFalse(ok_http)
        self.assertIn("https required", err_http.lower())

    def test_11_http_client_runtime_trusted_hosts_enforcement(self) -> None:
        from cti.domains import TRUSTED_FEED_HOSTS

        conn = sqlite3.connect(":memory:")
        try:
            mock_session = MagicMock()
            mock_session.proxies = {}
            mock_session.headers = {}
            mock_session.cookies = None
            mock_session.auth = None

            client = CachedHttpClient(
                conn,
                session=mock_session,
                trusted_hosts=TRUSTED_FEED_HOSTS,
                dns_resolver=lambda host: ["93.184.216.34"],
                max_retries=0,
            )

            # 1. Untrusted initial host MUST be blocked without issuing any HTTP request
            res_untrusted = client.get_cached_or_fetch("https://evil.example/feed.json")
            self.assertEqual(res_untrusted.status_code, 0)
            self.assertIn("blocked untrusted feed host", (res_untrusted.error or "").lower())
            self.assertEqual(mock_session.get.call_count, 0)

            # 2. HTTP scheme downgrade MUST be blocked even on an approved host
            res_http = client.get_cached_or_fetch("http://www.cisa.gov/feed.json")
            self.assertEqual(res_http.status_code, 0)
            self.assertIn("https required", (res_http.error or "").lower())
            self.assertEqual(mock_session.get.call_count, 0)

            # 3. Cross-origin redirect from trusted host to untrusted host MUST be blocked
            redir_resp = MagicMock()
            redir_resp.status_code = 302
            redir_resp.headers = {"Location": "https://evil.example/dropper.json"}
            redir_resp.text = ""
            mock_session.get.return_value = redir_resp

            res_redir = client.get_cached_or_fetch(
                "https://www.cisa.gov/sites/default/files/redirect-test.json"
            )
            self.assertEqual(res_redir.status_code, 0)
            self.assertIn("blocked unsafe redirect destination", (res_redir.error or "").lower())
            self.assertEqual(mock_session.get.call_count, 1)

            # 4. Valid HTTPS fetch to a trusted host succeeds
            mock_session.get.reset_mock()
            ok_resp = MagicMock()
            ok_resp.status_code = 200
            ok_resp.headers = {"Content-Type": "application/json"}
            ok_resp.text = '{"vulnerabilities": []}'
            mock_session.get.return_value = ok_resp

            res_ok = client.get_cached_or_fetch(
                "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
            )
            self.assertEqual(res_ok.status_code, 200)
            self.assertIn("vulnerabilities", res_ok.text)
            self.assertEqual(mock_session.get.call_count, 1)
        finally:
            conn.close()

    def test_12_web_ui_domain_filtering_and_workspace_template(self) -> None:
        import io
        from cti.web_ui import CloudSentinelUIServer, build_graph_payload

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "ui_domains.db"
            tdb = cloud_sentinel.ThreatIntelDB(db_path=db_path)
            try:
                gdb = CTIGraphDB(tdb.conn)
                gdb.register_source("ghsa-malware", "GHSA Malware", "B", source_type="feed")
                gdb.register_source("openphish", "OpenPhish", "B", source_type="feed")
                gdb.register_source("proofpoint-rss", "Proofpoint", "B", source_type="research-report")

                gdb.upsert_entity(
                    entity_type="malware",
                    canonical_name="evil-npm-stealer-pkg",
                    source_id="ghsa-malware",
                    sub_type="npm-malware",
                    attributes={"ecosystem": "npm", "url": "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz"},
                )
                gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="https://login-check.phish-demo.invalid/auth",
                    source_id="openphish",
                    sub_type="phishing-url",
                )
                gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="spoof-dmarc@mail-bec-demo.invalid",
                    source_id="proofpoint-rss",
                    sub_type="email-sender",
                    description="BEC DMARC spoofing lure targeting Exchange Online",
                )
                tdb.conn.commit()
            finally:
                tdb.close()

            ro_gdb = CTIGraphDB.open_readonly(db_path)
            try:
                sc_payload = build_graph_payload(ro_gdb, domains=["supply-chain"])
                self.assertEqual(sc_payload["domains"], ["supply-chain"])
                self.assertEqual(len(sc_payload["nodes"]), 1)
                self.assertEqual(sc_payload["nodes"][0]["canonical_name"], "evil-npm-stealer-pkg")
                self.assertEqual(sc_payload["nodes"][0]["primary_domain"], "supply-chain")
                self.assertIn("supply-chain", sc_payload["nodes"][0]["intel_domains"])
            finally:
                ro_gdb.conn.close()

            def _dispatch(srv: CloudSentinelUIServer, path: str):
                handler_cls = srv.create_handler()
                h = handler_cls.__new__(handler_cls)
                h.path = path
                h.headers = {}
                h.rfile = io.BytesIO(b"")
                h.wfile = io.BytesIO()
                status_box = {"code": None}

                def _send_response(code, message=None):
                    status_box["code"] = int(code)

                h.send_response = _send_response
                h.send_header = lambda k, v: None
                h.end_headers = lambda: None
                h.do_GET()
                return status_box["code"], h.wfile.getvalue().decode("utf-8")

            srv = CloudSentinelUIServer(db_path, port=0, allow_writable=False)
            code, raw = _dispatch(srv, "/api/graph?domain=phishing")
            self.assertEqual(code, 200)
            phish_graph = json.loads(raw)
            self.assertEqual(phish_graph["domains"], ["phishing"])
            self.assertEqual(
                [n["canonical_name"] for n in phish_graph["nodes"]],
                ["https://login-check.phish-demo.invalid/auth"],
            )

            # Verify workspace.html has domain chips & still zero mustache double-braces
            tpl_path = Path(__file__).resolve().parent / "cti" / "templates" / "workspace.html"
            html_src = tpl_path.read_text(encoding="utf-8")
            self.assertIn('id="domainFilters"', html_src)
            for dom in DOMAIN_ORDER:
                self.assertIn(f'data-domain="{dom}"', html_src)
            self.assertNotIn("{{", html_src)
            self.assertNotIn("}}", html_src)

    def test_13_daily_news_per_domain_filtering(self) -> None:
        import datetime as dt
        from cti.daily_news import DailyNewsPublisher, collect_daily_news_candidates

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "daily_domains.db"
            now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            tdb = cloud_sentinel.ThreatIntelDB(db_path=db_path)
            try:
                gdb = CTIGraphDB(tdb.conn)
                tdb.conn.execute(
                    """
                    INSERT INTO articles (url_hash, title, source, url, published_at, first_seen_at, summary, extracted_cves, mitre_techniques, cloud_providers)
                    VALUES (?, ?, ?, ?, ?, ?, ?, '[]', '[]', '[]')
                    """,
                    (
                        "h_safedep_001",
                        "Malicious npm Package Exfiltrates CI Tokens via Postinstall Script",
                        "safedep-rss",
                        "https://safedep.io/blog/npm-postinstall-stealer",
                        now_iso,
                        now_iso,
                        "SafeDep research uncovered a supply-chain attack in npm packages using malicious dependencies.",
                    ),
                )
                tdb.conn.execute(
                    """
                    INSERT INTO articles (url_hash, title, source, url, published_at, first_seen_at, summary, extracted_cves, mitre_techniques, cloud_providers)
                    VALUES (?, ?, ?, ?, ?, ?, ?, '[]', '[]', '[]')
                    """,
                    (
                        "h_proofpoint_001",
                        "TA577 Spoofs DMARC for Executive BEC Wire Fraud",
                        "proofpoint-rss",
                        "https://www.proofpoint.com/us/blog/threat-insight/ta577-dmarc-bec",
                        now_iso,
                        now_iso,
                        "Proofpoint tracked an email security BEC campaign abusing DMARC misconfigurations.",
                    ),
                )
                tdb.conn.commit()

                sc_cands = collect_daily_news_candidates(gdb, days=7, domain="supply-chain")
                self.assertEqual(sc_cands["domains"], ["supply-chain"])
                sc_titles = [c["title"] for c in sc_cands["candidates"]]
                self.assertTrue(any("npm Package" in t for t in sc_titles))
                self.assertFalse(any("DMARC" in t for t in sc_titles))

                pub = DailyNewsPublisher(gdb)
                ed = pub.run_daily_pipeline(
                    days=7, domain="supply-chain", use_llm=False, dry_run=True
                )
                self.assertEqual(ed["status"], "DRY_RUN")
                self.assertEqual(ed["domains"], ["supply-chain"])
                self.assertIn("SUPPLY-CHAIN", ed["headline"])
                self.assertIn("npm Package", ed["headline"])
            finally:
                tdb.close()

    def test_14_cli_domain_scoped_export_search_dashboard_and_horus_entrypoint(self) -> None:
        import contextlib
        import io
        import os
        import horus_intel

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "horus_cli.db"
            stix_out = Path(tmp) / "supply_chain.stix.json"
            html_out = Path(tmp) / "supply_chain.html"

            tdb = cloud_sentinel.ThreatIntelDB(db_path=db_path)
            try:
                gdb = CTIGraphDB(tdb.conn)
                gdb.register_source("safedep-rss", "SafeDep", "B", source_type="research-report")
                gdb.register_source("ghsa-malware", "GHSA Malware", "B", source_type="feed")
                gdb.register_source("openphish", "OpenPhish", "B", source_type="feed")
                gdb.register_source("proofpoint-rss", "Proofpoint", "B", source_type="research-report")

                pkg_id, _ = gdb.upsert_entity(
                    entity_type="malware",
                    canonical_name="shai-hulud-npm-worm",
                    source_id="ghsa-malware",
                    sub_type="npm-malware",
                    attributes={"ecosystem": "npm", "intel_domains": ["supply-chain"]},
                )
                rep_id, _ = gdb.upsert_entity(
                    entity_type="report",
                    canonical_name="SafeDep Shai-Hulud Supply-Chain Analysis",
                    source_id="safedep-rss",
                    sub_type="threat-research",
                    attributes={"intel_domains": ["supply-chain"], "url": "https://safedep.io/shai-hulud"},
                )
                gdb.upsert_relationship(
                    source_id=pkg_id,
                    relationship_type="REPORTED_IN",
                    target_id=rep_id,
                    evidence_source_id="safedep-rss",
                    epistemic_claim="REPORTED",
                    evidence_snippet="SafeDep analyzed shai-hulud-npm-worm",
                )
                ph_id, _ = gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="https://phish-login.demo.invalid/signin",
                    source_id="openphish",
                    sub_type="phishing-url",
                    attributes={"intel_domains": ["phishing"]},
                )
                em_id, _ = gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="ceo-spoof@bec-demo.invalid",
                    source_id="proofpoint-rss",
                    sub_type="email-sender",
                    attributes={"intel_domains": ["email"]},
                )
                gdb.upsert_relationship(
                    source_id=pkg_id,
                    relationship_type="COMMUNICATES_WITH",
                    target_id=ph_id,
                    evidence_source_id="openphish",
                    epistemic_claim="REPORTED",
                    evidence_snippet="Cross-domain link for filter verification",
                )
                _ = em_id
                tdb.conn.commit()
            finally:
                tdb.close()

            # 1. Domain-scoped STIX 2.1 export
            rc_exp = horus_intel.main(
                ["--db", str(db_path), "--offline", "export", "--domain", "supply-chain", "-o", str(stix_out)]
            )
            self.assertEqual(rc_exp, 0)
            bundle = json.loads(stix_out.read_text(encoding="utf-8"))
            stix_dump = json.dumps(bundle)
            self.assertIn("shai-hulud-npm-worm", stix_dump)
            self.assertNotIn("phish-login.demo.invalid", stix_dump)
            self.assertNotIn("bec-demo.invalid", stix_dump)

            # 2. Domain-scoped search
            buf = io.StringIO()
            with patch.dict(os.environ, {"COLUMNS": "240"}):
                with contextlib.redirect_stdout(buf):
                    rc_srch = horus_intel.main(
                        ["--db", str(db_path), "--offline", "search", "--domain", "phishing", "demo.invalid"]
                    )
            self.assertEqual(rc_srch, 0)
            srch_json = json.loads(buf.getvalue())
            self.assertEqual(srch_json["domains"], ["phishing"])
            self.assertEqual(srch_json["count"], 1)
            self.assertIn("phish-login.demo.invalid", srch_json["entities"][0]["canonical_name"])

            # 3. Domain-scoped dashboard
            with contextlib.redirect_stdout(io.StringIO()):
                rc_dash = horus_intel.main(
                    ["--db", str(db_path), "--offline", "dashboard", "--domain", "email"]
                )
            self.assertEqual(rc_dash, 0)

            # 4. Domain-scoped UI standalone HTML export
            rc_ui = horus_intel.main(
                ["--db", str(db_path), "--offline", "ui", "--domain", "supply-chain", "--html", str(html_out)]
            )
            self.assertEqual(rc_ui, 0)
            html_content = html_out.read_text(encoding="utf-8")
            self.assertIn("HORUS-INTEL", html_content)
            self.assertIn('"supply-chain"', html_content)
            self.assertIn("shai-hulud-npm-worm", html_content)

    def test_15_daily_news_domain_sql_prefilter_and_report_ordering_no_starvation(self) -> None:
        import contextlib
        import datetime as dt
        import io
        import horus_intel
        from cti.daily_news import collect_daily_news_candidates

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "daily_starvation.db"
            out_json = Path(tmp) / "daily_sc.json"
            now = dt.datetime.now(dt.timezone.utc)
            now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
            fresh_iso = (now - dt.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
            old_iso = (now - dt.timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")

            tdb = cloud_sentinel.ThreatIntelDB(db_path=db_path)
            try:
                gdb = CTIGraphDB(tdb.conn)
                gdb.register_source("wiz-rss", "Wiz Research", "B", source_type="research-report")
                gdb.register_source("circl-cve-v5", "CIRCL CVE", "B", source_type="feed")
                gdb.register_source("ghsa-malware", "GHSA Malware", "B", source_type="feed")

                # 1. 160 old re-observed RSS reports with NULL last_observed_at and refreshed last_seen_at
                old_ids = []
                for idx in range(160):
                    eid, _ = gdb.upsert_entity(
                        entity_type="report",
                        canonical_name=f"Old Cloud Research Advisory #{idx}",
                        source_id="wiz-rss",
                        sub_type="threat-research",
                        observed_at=old_iso,
                        attributes={"published_at": old_iso, "intel_domains": ["cloud"]},
                    )
                    old_ids.append(eid)
                for eid in old_ids:
                    tdb.conn.execute(
                        """
                        UPDATE entities
                        SET last_observed_at = NULL,
                            first_reported_at = ?,
                            first_seen_at = ?,
                            last_seen_at = ?
                        WHERE id = ?
                        """,
                        (old_iso, old_iso, now_iso, eid),
                    )

                # 2. >150 recent non-supply-chain CVEs that would starve a global LIMIT 150
                for idx in range(160):
                    gdb.upsert_entity(
                        entity_type="vulnerability",
                        canonical_name=f"CVE-2026-{90000 + idx}",
                        source_id="circl-cve-v5",
                        observed_at=fresh_iso,
                        description="Unrelated router memory corruption vulnerability",
                        attributes={"intel_domains": ["cve"]},
                    )

                # 3. 2 fresh supply-chain GHSA malware advisories within 24h
                gdb.upsert_entity(
                    entity_type="report",
                    canonical_name="GHSA-6M44-5JWH-4WWP: Malware in @demo/npm-transfer-stealer",
                    source_id="ghsa-malware",
                    sub_type="threat-research",
                    observed_at=(now - dt.timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    description="Malicious npm package exfiltrates credentials on install.",
                    attributes={
                        "published_at": (now - dt.timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "intel_domains": ["supply-chain"],
                        "url": "https://github.com/advisories/GHSA-6M44-5JWH-4WWP",
                    },
                )
                gdb.upsert_entity(
                    entity_type="report",
                    canonical_name="GHSA-VMMC-X74G-99G3: Malware in vite-plugin-bar-plus",
                    source_id="ghsa-malware",
                    sub_type="threat-research",
                    observed_at=fresh_iso,
                    description="Malicious npm package targeting Vite build pipelines.",
                    attributes={
                        "published_at": fresh_iso,
                        "intel_domains": ["supply-chain"],
                        "url": "https://github.com/advisories/GHSA-VMMC-X74G-99G3",
                    },
                )
                tdb.conn.commit()

                cands = collect_daily_news_candidates(gdb, days=1, domain="supply-chain")
                titles = [c["title"] for c in cands["candidates"]]
                self.assertGreaterEqual(len(titles), 2)
                self.assertTrue(any("GHSA-6M44-5JWH-4WWP" in t for t in titles))
                self.assertTrue(any("GHSA-VMMC-X74G-99G3" in t for t in titles))
                self.assertFalse(any("Old Cloud Research Advisory" in t for t in titles))
                self.assertFalse(any("CVE-2026-900" in t for t in titles))
            finally:
                tdb.close()

            with contextlib.redirect_stdout(io.StringIO()):
                rc = horus_intel.main(
                    [
                        "--db",
                        str(db_path),
                        "--offline",
                        "daily-news",
                        "--domain",
                        "supply-chain",
                        "--days",
                        "1",
                        "--no-llm",
                        "--dry-run",
                        "-o",
                        str(out_json),
                    ]
                )
            self.assertEqual(rc, 0)
            edition = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(edition["status"], "DRY_RUN")
            self.assertEqual(edition["domains"], ["supply-chain"])
            self.assertGreaterEqual(edition["candidates_evaluated"], 2)
            self.assertIn("GHSA-", edition["headline"])

    def test_16_strict_cybersecurity_source_to_domain_correlation(self) -> None:
        from cti.domains import backfill_entity_domains
        from cti.threat_feeds import (
            sync_ghsa_critical_cve_feed,
            sync_ghsa_malware_feed,
            sync_msrc_updates_feed,
            sync_redhat_cve_feed,
            sync_spamhaus_drop_feed,
        )

        conn = sqlite3.connect(":memory:")
        try:
            gdb = CTIGraphDB(conn)

            # 1. CISA KEV CVE enriched with OSV / reviewed GHSA / EPSS / NVD stays strictly in ['cve']
            kev_id, _ = gdb.upsert_entity(
                entity_type="vulnerability",
                canonical_name="CVE-2026-99001",
                source_id="cisa-kev",
                sub_type="cve",
                description="Remote code execution in enterprise router firmware.",
                attributes={"cve_id": "CVE-2026-99001"},
            )
            gdb.upsert_entity(
                entity_type="vulnerability",
                canonical_name="CVE-2026-99001",
                source_id="osv-dev",
                sub_type="cve",
                attributes={"osv_id": "GHSA-aaaa-bbbb-cccc", "ecosystem": "Go"},
            )
            gdb.upsert_entity(
                entity_type="vulnerability",
                canonical_name="CVE-2026-99001",
                source_id="github-advisory",
                sub_type="cve",
                attributes={"ghsa_ids": ["GHSA-aaaa-bbbb-cccc"]},
            )
            attrs_kev = json.loads(
                conn.execute("SELECT attributes_json FROM entities WHERE id = ?", (kev_id,)).fetchone()[0]
            )
            self.assertEqual(attrs_kev["intel_domains"], ["cve"])
            self.assertNotIn("supply-chain", attrs_kev["intel_domains"])

            # 2. Mock HTTP responses for Red Hat, MSRC, Spamhaus DROP, GHSA Critical CVEs, GHSA Malware
            def fake_get(url, **kwargs):
                resp = MagicMock()
                resp.headers = {}
                resp.status_code = 200
                if "redhat.com" in url:
                    resp.text = json.dumps([
                        {
                            "CVE": "CVE-2026-88001",
                            "severity": "important",
                            "cvss3_score": 8.1,
                            "bugzilla_description": "Heap buffer overflow in Linux kernel networking stack.",
                            "public_date": "2026-12-01T10:00:00Z",
                        }
                    ])
                elif "api.msrc.microsoft.com" in url:
                    resp.text = json.dumps({
                        "value": [
                            {
                                "ID": "2026-Dec",
                                "DocumentTitle": "December 2026 Security Updates",
                                "CurrentReleaseDate": "2026-12-01T08:00:00Z",
                                "Severity": "Critical",
                            }
                        ]
                    })
                elif "spamhaus.org" in url:
                    resp.text = '{"cidr": "198.51.100.0/24", "sblid": "SBL123456", "rir": "arin"}\n'
                elif "type=reviewed" in url:
                    resp.text = json.dumps([
                        {
                            "ghsa_id": "GHSA-7C2R-JHM9-43VF",
                            "cve_id": "CVE-2026-88002",
                            "summary": "TLS signature validation bypass in enterprise proxy library",
                            "description": "Improper certificate signature verification.",
                            "severity": "critical",
                            "published_at": "2026-12-01T12:00:00Z",
                            "vulnerabilities": [{"package": {"ecosystem": "go", "name": "dtls-lib"}}],
                        }
                    ])
                elif "type=malware" in url:
                    resp.text = json.dumps([
                        {
                            "ghsa_id": "GHSA-6M44-5JWH-4WWP",
                            "summary": "Malicious npm package steals CI tokens",
                            "description": "Malware in npm postinstall hook.",
                            "severity": "critical",
                            "published_at": "2026-12-01T13:00:00Z",
                            "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "evil-stealer"}}],
                        }
                    ])
                else:
                    resp.text = "{}"
                return resp

            mock_session = MagicMock()
            mock_session.proxies = {}
            mock_session.headers = {}
            mock_session.cookies = None
            mock_session.auth = None
            mock_session.get.side_effect = fake_get

            http = CachedHttpClient(
                conn,
                session=mock_session,
                dns_resolver=lambda h: ["93.184.216.34"],
                sleep_fn=lambda s: None,
            )

            sync_redhat_cve_feed(gdb, http, force_refresh=True)
            sync_msrc_updates_feed(gdb, http, force_refresh=True)
            sync_spamhaus_drop_feed(gdb, http, force_refresh=True)
            sync_ghsa_critical_cve_feed(gdb, http, force_refresh=True)
            sync_ghsa_malware_feed(gdb, http, force_refresh=True)

            def _doms(name_like: str):
                row = conn.execute(
                    "SELECT attributes_json FROM entities WHERE canonical_name LIKE ?",
                    (name_like,),
                ).fetchone()
                self.assertIsNotNone(row, f"Missing entity matching {name_like}")
                return json.loads(row[0])["intel_domains"]

            self.assertEqual(_doms("CVE-2026-88001"), ["cve"])
            self.assertEqual(_doms("MSRC 2026-Dec%"), ["cve"])
            self.assertEqual(_doms("198.51.100.0/24"), ["network"])
            self.assertEqual(_doms("GHSA-7C2R-JHM9-43VF%"), ["cve"])
            self.assertEqual(_doms("CVE-2026-88002"), ["cve"])
            self.assertEqual(_doms("GHSA-6M44-5JWH-4WWP%"), ["supply-chain"])
            self.assertEqual(_doms("npm:evil-stealer"), ["supply-chain"])

            # 3. Simulate stale legacy domain pollution and confirm backfill_entity_domains cleans it idempotently
            bad_attrs = json.loads(
                conn.execute("SELECT attributes_json FROM entities WHERE id = ?", (kev_id,)).fetchone()[0]
            )
            bad_attrs["intel_domains"] = ["cve", "supply-chain"]
            conn.execute("UPDATE entities SET attributes_json = ? WHERE id = ?", (json.dumps(bad_attrs), kev_id))
            conn.execute(
                "UPDATE entity_observations SET tags_json = ? WHERE entity_id = ?",
                (json.dumps(["domain:cve", "domain:supply-chain"]), kev_id),
            )
            conn.commit()

            rep1 = backfill_entity_domains(conn)
            self.assertGreaterEqual(rep1["entities_updated"], 1)
            self.assertGreaterEqual(rep1["observations_updated"], 1)
            cleaned_attrs = json.loads(
                conn.execute("SELECT attributes_json FROM entities WHERE id = ?", (kev_id,)).fetchone()[0]
            )
            self.assertEqual(cleaned_attrs["intel_domains"], ["cve"])
            cleaned_obs_tags = json.loads(
                conn.execute("SELECT tags_json FROM entity_observations WHERE entity_id = ?", (kev_id,)).fetchone()[0]
            )
            self.assertEqual(cleaned_obs_tags, ["domain:cve"])

            # Second pass must be a no-op
            rep2 = backfill_entity_domains(conn)
            self.assertEqual(rep2["entities_updated"], 0)
            self.assertEqual(rep2["observations_updated"], 0)
        finally:
            conn.close()

    def test_17_enriched_email_domain_classification_and_expired_indicator_filtering(self) -> None:
        from cti.domains import analyze_domain, classify_intel_domains

        doms_report = classify_intel_domains(
            text="Roundcube webmail exploit with HTML smuggling and BIMI/DMARC bypass",
            source_id="cisa-kev",
            entity_type="report",
        )
        self.assertIn("email", doms_report)

        doms_aitm = classify_intel_domains(
            text="https://login-check.demo.invalid/office365",
            source_id="openphish",
            entity_type="indicator",
            sub_type="url",
            tags=["phishing", "openphish", "aitm-candidate"],
            attributes={"aitm_phishing_candidate": True},
        )
        self.assertIn("phishing", doms_aitm)
        self.assertIn("email", doms_aitm)

        with tempfile.TemporaryDirectory() as tmp:
            tdb = cloud_sentinel.ThreatIntelDB(db_path=Path(tmp) / "email_snr.db")
            try:
                gdb = CTIGraphDB(tdb.conn)
                gdb.upsert_entity(
                    entity_type="report",
                    canonical_name="Zimbra Webmail Mailbox Harvesting Campaign",
                    source_id="mitre-attack",
                    published_at="2026-12-01T00:00:00Z",
                    collected_at="2026-12-01T00:00:00Z",
                )
                gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="203.0.113.249",
                    sub_type="ipv4-addr",
                    source_id="mitre-attack",
                    attributes={"lifecycle_state": "expired", "intel_domains": ["email"]},
                )
                tdb.conn.commit()
                rep = analyze_domain(gdb, "email", days=30)
                self.assertEqual(rep["summary"]["reports"], 1)
                self.assertEqual(rep["summary"]["indicators"], 0)
                self.assertEqual(rep["summary"]["expired_bulk_indicators"], 1)
            finally:
                tdb.close()


if __name__ == "__main__":
    unittest.main()
