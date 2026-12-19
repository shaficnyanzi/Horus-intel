#!/usr/bin/env python3
"""
Tests covering Feodo/MSRC/RedHat keyless feeds, 304/404 feed resilience,
YARA detection compiler (`cti.detections`), and Batch IOC Triage (`cti.triage`).
"""

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

import cloud_sentinel
from cti.collectors import EXTENDED_RSS_FEEDS
from cti.database import CTIGraphDB
from cti.detections import SUPPORTED_DETECTION_FORMATS, compile_detections, compile_yara_for_observables
from cti.domains import analyze_domain, sync_domain_feeds, validate_trusted_feed_url
from cti.http_client import CachedHttpClient
from cti.investigator import CTIInvestigator
from cti.threat_feeds import (
    C2_TRACKER_ALL_CSV_URL,
    FEODO_TRACKER_JSON_URL,
    MSRC_CVRF_UPDATES_URL,
    REDHAT_CVE_FEED_URL,
    sync_c2_framework_trackers,
    sync_emerging_threats_feed,
    sync_feodo_tracker_feed,
    sync_ghsa_malware_feed,
    sync_kubernetes_cve_feed,
    sync_mitre_atlas_feed,
    sync_msrc_updates_feed,
    sync_redhat_cve_feed,
    sync_spamhaus_drop_feed,
)
from cti.triage import extract_triage_observables, main as triage_main, triage_observables

_EMPTY_RSS = '<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>Empty</title></channel></rss>'


def _make_mock_http(conn: sqlite3.Connection, route_fn):
    session = MagicMock()
    session.proxies = {}
    session.get.side_effect = route_fn
    return CachedHttpClient(
        conn,
        session=session,
        dns_resolver=lambda h: ["93.184.216.34"],
        sleep_fn=lambda s: None,
    )


def _mock_resp(payload, *, status_code: int = 200):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = {}
    if isinstance(payload, (dict, list)):
        resp.text = json.dumps(payload)
        resp.json.return_value = payload
    else:
        resp.text = str(payload)
    return resp


class TestFeedsYaraAndTriage(unittest.TestCase):
    def test_01_feodo_msrc_and_redhat_keyless_feeds(self) -> None:
        feodo_payload = [
            {
                "ip_address": "162.243.103.246",
                "port": 8080,
                "status": "offline",
                "as_name": "DIGITALOCEAN-ASN",
                "country": "US",
                "first_seen": "2026-11-01 10:00:00",
                "last_online": "2026-11-30",
                "malware": "Emotet",
            },
            {
                "ip_address": "10.10.0.5",
                "port": 443,
                "malware": "PrivateFiltered",
            },
        ]
        msrc_payload = {
            "value": [
                {
                    "ID": "2026-Nov",
                    "Alias": "2026-Nov",
                    "DocumentTitle": "November 2026 Security Updates",
                    "CurrentReleaseDate": "2026-11-12T08:00:00Z",
                    "CvrfUrl": "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Nov",
                }
            ]
        }
        redhat_payload = [
            {
                "CVE": "CVE-2026-141523",
                "severity": "important",
                "public_date": "2026-12-01T20:40:10Z",
                "bugzilla_description": "Kernel privilege escalation via netfilter",
                "CWE": "CWE-787",
                "cvss3_score": "8.4",
                "cvss3_scoring_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                "resource_url": "https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2026-141523.json",
            }
        ]

        def route(url, **kw):
            if "feodotracker" in url:
                return _mock_resp(feodo_payload)
            if "msrc.microsoft.com" in url:
                return _mock_resp(msrc_payload)
            if "redhat.com" in url:
                return _mock_resp(redhat_payload)
            return _mock_resp("", status_code=404)

        conn = sqlite3.connect(":memory:")
        try:
            gdb = CTIGraphDB(conn)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0], 24)
            http = _make_mock_http(conn, route)

            f_res = sync_feodo_tracker_feed(gdb, http)
            m_res = sync_msrc_updates_feed(gdb, http)
            r_res = sync_redhat_cve_feed(gdb, http)

            self.assertEqual(f_res["ingested"], 1)
            self.assertEqual(m_res["ingested"], 1)
            self.assertEqual(r_res["ingested"], 1)
            self.assertIsNotNone(gdb.find_entity("Emotet"))
            self.assertIsNotNone(gdb.find_entity("162.243.103.246"))
            self.assertIsNotNone(gdb.find_entity("CVE-2026-141523"))
            self.assertEqual(
                analyze_domain(gdb, "network")["domain_metrics"]["feodo_c2_indicators"],
                1,
            )
            self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])
        finally:
            conn.close()

    def test_02_http_304_not_modified_and_c2_tracker_retirement_clean(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            gdb = CTIGraphDB(conn)
            http_304 = _make_mock_http(conn, lambda url, **kw: _mock_resp("", status_code=304))

            for res in (
                sync_spamhaus_drop_feed(gdb, http_304),
                sync_emerging_threats_feed(gdb, http_304),
                sync_mitre_atlas_feed(gdb, http_304),
                sync_kubernetes_cve_feed(gdb, http_304),
                sync_ghsa_malware_feed(gdb, http_304),
                sync_feodo_tracker_feed(gdb, http_304),
                sync_msrc_updates_feed(gdb, http_304),
                sync_redhat_cve_feed(gdb, http_304),
            ):
                self.assertEqual(res["status"], 304)
                self.assertTrue(res.get("not_modified"))
                self.assertIsNone(res.get("error"))

            http_404 = _make_mock_http(conn, lambda url, **kw: _mock_resp("Not Found", status_code=404))
            c2_res = sync_c2_framework_trackers(gdb, http_404)
            self.assertEqual(c2_res["status"], 404)
            self.assertTrue(c2_res.get("upstream_retired"))
            self.assertIsNone(c2_res.get("error"))
        finally:
            conn.close()

    def test_03_domain_sync_fixes_and_trusted_allowlist(self) -> None:
        for url in (
            FEODO_TRACKER_JSON_URL,
            MSRC_CVRF_UPDATES_URL,
            REDHAT_CVE_FEED_URL,
            EXTENDED_RSS_FEEDS["AWS Security Bulletins"][1],
            EXTENDED_RSS_FEEDS["SANS ISC Threat Diary"][1],
        ):
            ok, err = validate_trusted_feed_url(url)
            self.assertTrue(ok, f"Expected trusted URL '{url}': {err}")

        aws_rss = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>AWS Security Bulletins</title>
  <item>
    <title>AWS-2026-011: IAM Identity Center Hardening</title>
    <link>https://aws.amazon.com/security/security-bulletins/AWS-2026-011/</link>
    <pubDate>Tue, 01 Dec 2026 12:00:00 GMT</pubDate>
    <description>Guidance for AWS IAM roles and EKS workloads.</description>
  </item>
</channel></rss>"""
        sans_rss = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>SANS ISC Diary</title>
  <item>
    <title>SSH Port 22 Scanning Spike Observed</title>
    <link>https://isc.sans.edu/diary/31002</link>
    <pubDate>Tue, 01 Dec 2026 14:00:00 GMT</pubDate>
    <description>Botnet SSH brute-force activity detected against edge firewalls.</description>
  </item>
</channel></rss>"""
        et_txt = "185.220.101.44\n"

        def route(url, **kw):
            if "aws.amazon.com" in url:
                return _mock_resp(aws_rss)
            if "isc.sans.edu" in url:
                return _mock_resp(sans_rss)
            if "rules.emergingthreats.net" in url:
                return _mock_resp(et_txt)
            if "official-cve-feed" in url:
                return _mock_resp({"items": []})
            if any(k in url for k in ("rss", "xml", "atom", "feed")):
                return _mock_resp(_EMPTY_RSS)
            if url == C2_TRACKER_ALL_CSV_URL:
                return _mock_resp("", status_code=404)
            return _mock_resp([])

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "dom_fixes.db"
            tdb = cloud_sentinel.ThreatIntelDB(db_path=db_path)
            try:
                gdb = CTIGraphDB(tdb.conn)
                http = _make_mock_http(tdb.conn, route)
                res = sync_domain_feeds(tdb, gdb, http, domains=["cloud", "network"], force_refresh=True)
                self.assertFalse(any("sync_threatfox_iocs" in e for e in res["errors"]))
                self.assertGreaterEqual(analyze_domain(gdb, "cloud")["domain_metrics"]["aws_bulletins"], 1)
                self.assertEqual(analyze_domain(gdb, "network")["domain_metrics"]["emerging_threats_ips"], 1)
                self.assertIsNotNone(gdb.find_entity("SSH Port 22 Scanning Spike Observed"))
            finally:
                tdb.close()

    def test_04_yara_compiler_in_compile_detections(self) -> None:
        self.assertIn("yara", SUPPORTED_DETECTION_FORMATS)
        sample_sha256 = "a" * 64
        sample_md5 = "b" * 32

        yara_standalone = compile_yara_for_observables(
            "Solar_Agent",
            ips=["198.51.100.77", "8.8.8.8"],
            domains=["c2.bad-infra.example", "github.com"],
            hashes=[sample_sha256, sample_md5],
            packages=["evil-npm-pkg"],
            tags=["attack.t1071"],
        )
        self.assertIn('import "hash"', yara_standalone)
        self.assertIn("rule HorusIntel_Solar_Agent", yara_standalone)
        self.assertIn(f'hash.sha256(0, filesize) == "{sample_sha256}"', yara_standalone)
        self.assertIn(f'hash.md5(0, filesize) == "{sample_md5}"', yara_standalone)
        self.assertIn("198.51.100.77", yara_standalone)
        self.assertNotIn("8.8.8.8", yara_standalone)
        self.assertIn("c2.bad-infra.example", yara_standalone)

        conn = sqlite3.connect(":memory:")
        try:
            gdb = CTIGraphDB(conn)
            gdb.register_source("emerging-threats", "Emerging Threats", "B", source_type="network_feed")
            aid, _ = gdb.upsert_entity(
                entity_type="threat-actor",
                canonical_name="Velvet Lynx",
                source_id="wiz-rss",
            )
            iid, _ = gdb.upsert_entity(
                entity_type="indicator",
                canonical_name="203.0.113.45",
                sub_type="ipv4-addr",
                source_id="emerging-threats",
            )
            gdb.upsert_relationship(
                source_id=aid,
                relationship_type="COMMUNICATES_WITH",
                target_id=iid,
                evidence_source_id="wiz-rss",
                epistemic_claim="CONFIRMED",
                evidence_snippet="C2 host",
            )
            gdb.upsert_relationship(
                source_id=iid,
                relationship_type="INDICATES",
                target_id=aid,
                evidence_source_id="wiz-rss",
                epistemic_claim="CONFIRMED",
                evidence_snippet="Indicator links to actor",
            )

            assessment = CTIInvestigator(gdb).investigate("Velvet Lynx")
            det = compile_detections(assessment)
            self.assertIn("yara", det["rules"])
            self.assertIn("203.0.113.45", det["rules"]["yara"])
            self.assertIn("rule HorusIntel_Velvet_Lynx", det["rules"]["yara"])
        finally:
            conn.close()

    def test_05_batch_ioc_triage_extraction_cidr_containment_and_cli(self) -> None:
        sha256_unknown = "c" * 64
        raw_blob = (
            f"Alert dump: hxxps://evil-phish[.]example/login, C2 162[.]243[.]103[.]246, "
            f"DROP member 45.134.26.42, private 10.0.0.5, benign DNS 8.8.8.8, "
            f"exploit CVE-2026-50001, GHSA-cfgh-jmpq-rvwx, sha256 {sha256_unknown}"
        )
        obs = extract_triage_observables(raw_blob)
        self.assertIn("162.243.103.246", obs["ipv4"])
        self.assertIn("45.134.26.42", obs["ipv4"])
        self.assertNotIn("10.0.0.5", obs["ipv4"])
        self.assertIn("evil-phish.example", obs["domain"])
        self.assertEqual(obs["cve"], ["CVE-2026-50001"])
        self.assertEqual(obs["ghsa"], ["GHSA-CFGH-JMPQ-RVWX"])
        self.assertEqual(obs["hash"], [sha256_unknown])

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "triage.db"
            tdb = cloud_sentinel.ThreatIntelDB(db_path=db_path)
            try:
                gdb = CTIGraphDB(tdb.conn)
                gdb.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name="CVE-2026-50001",
                    sub_type="cve",
                    source_id="cisa-kev",
                    attributes={"in_cisa_kev": True, "cvss_v3_score": 9.8, "intel_domains": ["cve"]},
                )
                gdb.register_source("spamhaus-drop", "Spamhaus DROP", "A", source_type="network_feed")
                gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="45.134.26.0/24",
                    sub_type="ipv4-cidr",
                    source_id="spamhaus-drop",
                    attributes={"is_spamhaus_drop": True, "intel_domains": ["email", "network"]},
                )
                gdb.register_source("openphish", "OpenPhish", "B", source_type="malware_feed")
                gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="https://evil-phish.example/login",
                    sub_type="url",
                    source_id="openphish",
                    attributes={"intel_domains": ["phishing"]},
                )
                tdb.conn.commit()
            finally:
                tdb.close()

            ro = CTIGraphDB.open_readonly(db_path)
            try:
                res = triage_observables(ro, raw_blob, include_yara=True)
            finally:
                ro.conn.close()

            by_obs = {f["observable"]: f for f in res["findings"]}
            self.assertEqual(by_obs["CVE-2026-50001"]["verdict"], "CRITICAL")
            self.assertEqual(by_obs["45.134.26.42"]["verdict"], "HIGH")
            self.assertIn("45.134.26.0/24", by_obs["45.134.26.42"]["rationale"])
            self.assertEqual(by_obs["https://evil-phish.example/login"]["verdict"], "HIGH")
            self.assertEqual(by_obs["8.8.8.8"]["verdict"], "ALLOWLISTED")
            self.assertEqual(by_obs[sha256_unknown]["verdict"], "UNMATCHED")
            self.assertIn("45.134.26.42", res["yara_rule"])

            # Verify CLI entrypoint runs cleanly with zero warnings
            ioc_file = Path(tmp) / "iocs.txt"
            ioc_file.write_text("45.134.26.42\nCVE-2026-50001\n", encoding="utf-8")
            rc = triage_main([str(ioc_file), "--db", str(db_path), "--json", "--yara"])
            self.assertEqual(rc, 0)

    def test_06_openssf_malicious_packages_and_advisory_ioc_extraction(self) -> None:
        from cti.collectors import MultiSourceCollector
        from cti.threat_feeds import (
            OSV_BULK_MODIFIED_CSV_URL,
            OSV_SUPPLY_CHAIN_ECOSYSTEMS,
            sync_openssf_malicious_packages_feed,
        )

        # 1. All 5 OSV ecosystem bulk URLs must pass TRUSTED_FEED_HOSTS allowlist
        for eco in OSV_SUPPLY_CHAIN_ECOSYSTEMS:
            ok, err = validate_trusted_feed_url(OSV_BULK_MODIFIED_CSV_URL.format(ecosystem=eco))
            self.assertTrue(ok, f"OSV bulk URL for {eco} failed allowlist check: {err}")

        sample_hash = "b" * 64

        def fake_route(url, **kw):
            resp = MagicMock()
            resp.headers = {}
            resp.status_code = 200
            if "npm/modified_id.csv" in url:
                resp.text = (
                    "2026-12-02T20:30:04Z,GHSA-non-mal-cve\n"
                    "2026-12-02T20:29:00Z,MAL-2026-99001\n"
                )
            elif "PyPI/modified_id.csv" in url:
                resp.text = "2026-12-02T19:00:00Z,MAL-2026-99002\n"
            elif "modified_id.csv" in url:
                resp.status_code = 304
                resp.text = ""
            elif "vulns/MAL-2026-99001" in url:
                resp.text = json.dumps({
                    "id": "MAL-2026-99001",
                    "summary": "Malicious npm stealer package evil-postinstall",
                    "details": (
                        "Installs drop payload from https://c2-drop.invalid/stage.sh and "
                        f"exfiltrates secrets to 45.134.26.77 with SHA256 {sample_hash}. "
                        "Reference package page: https://www.npmjs.com/package/evil-postinstall "
                        "and repo https://github.com/ossf/malicious-packages."
                    ),
                    "published": "2026-12-02T20:00:00Z",
                    "affected": [{"package": {"ecosystem": "npm", "name": "evil-postinstall"}}],
                    "references": [{"type": "REPORT", "url": "https://github.com/ossf/malicious-packages/issues/1"}],
                })
            elif "vulns/MAL-2026-99002" in url:
                resp.text = json.dumps({
                    "id": "MAL-2026-99002",
                    "summary": "Malicious PyPI package py-exfil-agent targeting ollama workflows",
                    "details": "Beacons to https://beacon-ai.invalid/collect on install.",
                    "published": "2026-12-02T19:00:00Z",
                    "affected": [{"package": {"ecosystem": "PyPI", "name": "py-exfil-agent"}}],
                })
            elif "type=malware" in url:
                resp.text = json.dumps([
                    {
                        "ghsa_id": "GHSA-9Q5J-7M2C-4X2V",
                        "summary": "Malicious npm package stage-helper",
                        "description": "Drops loader from https://ghsa-c2.invalid/loader.bin (45.134.26.55).",
                        "severity": "critical",
                        "published_at": "2026-12-02T18:00:00Z",
                        "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "stage-helper"}}],
                    }
                ])
            elif "safedep.io/rss.xml" in url:
                resp.text = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>SafeDep Research</title>
  <item>
    <title>Malicious PyPI wheel contacts dropper.safedep-test.invalid</title>
    <link>https://safedep.io/blog/malicious-wheel-test</link>
    <pubDate>Tue, 02 Dec 2026 17:00:00 GMT</pubDate>
    <description>Exfiltrates tokens to https://c2.safedep-test.invalid/exfil and 45.134.26.88.</description>
  </item>
</channel></rss>"""
            else:
                resp.status_code = 404
                resp.text = ""
            return resp

        conn = sqlite3.connect(":memory:")
        try:
            gdb = CTIGraphDB(conn)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0], 24)
            http = _make_mock_http(conn, fake_route)

            # A. OpenSSF Malicious Packages feed
            osv_res = sync_openssf_malicious_packages_feed(gdb, http, force_refresh=True)
            self.assertEqual(osv_res["status"], 200)
            self.assertEqual(osv_res["ingested"], 2)
            self.assertEqual(osv_res["malware_linked"], 2)
            self.assertGreaterEqual(osv_res["indicators_linked"], 4)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM sources WHERE id = 'openssf-malicious-packages'").fetchone()[0], 1)

            # Non-MAL GHSA entry from CSV must NOT be pulled by OpenSSF malware parser
            self.assertIsNone(gdb.find_entity("GHSA-non-mal-cve"))
            # Attacker IOCs must be ingested, benign hosts must be ignored
            self.assertIsNotNone(gdb.find_entity("https://c2-drop.invalid/stage.sh", entity_type="indicator"))
            self.assertIsNotNone(gdb.find_entity("45.134.26.77", entity_type="indicator"))
            self.assertIsNotNone(gdb.find_entity(sample_hash, entity_type="indicator"))
            self.assertIsNone(gdb.find_entity("https://www.npmjs.com/package/evil-postinstall", entity_type="indicator"))
            self.assertIsNone(gdb.find_entity("github.com", entity_type="indicator"))

            # B. GHSA malware IOC extraction
            ghsa_res = sync_ghsa_malware_feed(gdb, http, force_refresh=True)
            self.assertEqual(ghsa_res["ingested"], 1)
            self.assertGreaterEqual(ghsa_res["indicators_linked"], 2)
            self.assertIsNotNone(gdb.find_entity("https://ghsa-c2.invalid/loader.bin", entity_type="indicator"))

            # C. SafeDep RSS IOC extraction
            col = MultiSourceCollector(gdb, http)
            sd_cnt, sd_notes = col.sync_extended_research_feeds(only_sources=["safedep-rss"], force_refresh=True)
            self.assertEqual(sd_cnt, 1, f"Unexpected SafeDep notes: {sd_notes}")
            self.assertIsNotNone(gdb.find_entity("https://c2.safedep-test.invalid/exfil", entity_type="indicator"))
            self.assertIsNotNone(gdb.find_entity("45.134.26.88", entity_type="indicator"))

            # D. Supply-chain isolated analysis now surfaces real extracted indicators
            sc_analysis = analyze_domain(gdb, "supply-chain")
            self.assertGreater(sc_analysis["summary"]["indicators"], 0)
            self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])

            # E. HTTP 304 handling across all ecosystems
            http_304 = _make_mock_http(conn, lambda u, **kw: MagicMock(status_code=304, headers={}, text=""))
            res_304 = sync_openssf_malicious_packages_feed(gdb, http_304, force_refresh=True)
            self.assertEqual(res_304["status"], 304)
            self.assertTrue(res_304.get("not_modified"))
        finally:
            conn.close()

    def test_07_horus_intel_cli_triage_subcommand_and_modular_exports(self) -> None:
        import contextlib
        import io
        import os
        from unittest.mock import patch
        import horus_intel
        from cti import cli_handlers, database as db_mod, db_migrations

        # 1. Verify cti.db_migrations modular extraction & backward-compatible re-exports
        for sym in (
            "MIGRATION_V3_VERSION",
            "MIGRATION_V10_VERSION",
            "run_phase2b1_migration",
            "rollback_phase2b1_migration",
            "run_phase4b3_4_migration",
            "rollback_phase4b3_4_migration",
        ):
            self.assertIs(getattr(db_mod, sym), getattr(db_migrations, sym))
        self.assertTrue(callable(cli_handlers.dispatch_action))

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "horus_triage.db"
            out_json = Path(tmp) / "triage_out.json"
            ioc_file = Path(tmp) / "soc_alert.txt"
            ioc_file.write_text("Alert IOC: 45.134.26.99\nCVE-2026-70001\n", encoding="utf-8")

            tdb = cloud_sentinel.ThreatIntelDB(db_path=db_path)
            try:
                gdb = CTIGraphDB(tdb.conn)
                gdb.register_source("abusech-threatfox", "ThreatFox", "A", source_type="malware_feed")
                gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="45.134.26.99",
                    sub_type="ipv4-addr",
                    source_id="abusech-threatfox",
                    attributes={"intel_domains": ["network"]},
                )
                gdb.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name="CVE-2026-70001",
                    sub_type="cve",
                    source_id="cisa-kev",
                    attributes={"in_cisa_kev": True, "cvss_v3_score": 9.8, "intel_domains": ["cve"]},
                )
                tdb.conn.commit()
            finally:
                tdb.close()

            # 2. Inline IOC triage with --yara and --json via horus_intel.main
            buf = io.StringIO()
            with patch.dict(os.environ, {"COLUMNS": "240"}):
                with contextlib.redirect_stdout(buf):
                    rc1 = horus_intel.main(
                        [
                            "--db", str(db_path),
                            "--offline",
                            "triage",
                            "45.134.26.99 CVE-2026-70001",
                            "--yara",
                            "--json",
                            "-o", str(out_json),
                        ]
                    )
            self.assertEqual(rc1, 0)
            rep1 = json.loads(buf.getvalue())
            self.assertEqual(rep1["verdict_counts"]["CRITICAL"], 1)
            self.assertEqual(rep1["verdict_counts"]["HIGH"], 1)
            self.assertIn("45.134.26.99", rep1["yara_rule"])
            self.assertTrue(out_json.exists())

            # 3. File-based triage with --enrich mocked cleanly
            with patch(
                "cti.collectors.MultiSourceCollector.enrich_entity_on_demand",
                return_value=["Mocked enrichment hit"],
            ):
                with contextlib.redirect_stdout(io.StringIO()):
                    rc2 = horus_intel.main(
                        [
                            "--db", str(db_path),
                            "triage",
                            str(ioc_file),
                            "--enrich",
                            "--json",
                        ]
                    )
            self.assertEqual(rc2, 0)

    def test_08_repeat_observation_dedup_and_db_hygiene_compact(self) -> None:
        import contextlib
        import io

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "dedup_compact.db"
            tdb = cloud_sentinel.ThreatIntelDB(db_path=db_path)
            try:
                gdb = CTIGraphDB(tdb.conn)
                gdb.register_source("osv-dev", "OSV.dev", "A", source_type="advisory")

                # 1. Repeat identical CTIGraphDB.upsert_entity should not bloat observation_history
                eid, is_new = gdb.upsert_entity(
                    entity_type="indicator",
                    sub_type="package",
                    canonical_name="npm:evil-pkg",
                    source_id="osv-dev",
                    tags=["supply-chain"],
                    attributes={"cvss": 8.5, "intel_domains": ["supply-chain"]},
                    first_observed_at="2026-11-01T00:00:00Z",
                    last_observed_at="2026-11-02T00:00:00Z",
                    evidence_reference="https://osv.dev/GHSA-1111-2222-3333",
                )
                self.assertTrue(is_new)
                self.assertEqual(len(gdb.get_observation_history(entity_id=eid)), 1)

                # Identical repeat call (e.g. second feed sync of unchanged advisory)
                gdb.upsert_entity(
                    entity_type="indicator",
                    sub_type="package",
                    canonical_name="npm:evil-pkg",
                    source_id="osv-dev",
                    tags=["supply-chain"],
                    attributes={"cvss": 8.5, "intel_domains": ["supply-chain"]},
                    first_observed_at="2026-11-01T00:00:00Z",
                    last_observed_at="2026-11-02T00:00:00Z",
                    evidence_reference="https://osv.dev/GHSA-1111-2222-3333",
                )
                self.assertEqual(len(gdb.get_observation_history(entity_id=eid)), 1)

                # Material change (new tag + newer timestamp) must append a second provenance row
                gdb.upsert_entity(
                    entity_type="indicator",
                    sub_type="package",
                    canonical_name="npm:evil-pkg",
                    source_id="osv-dev",
                    tags=["supply-chain", "actively-exploited"],
                    attributes={"cvss": 9.8, "intel_domains": ["supply-chain"]},
                    last_observed_at="2026-11-05T00:00:00Z",
                )
                self.assertEqual(len(gdb.get_observation_history(entity_id=eid)), 2)

                # 2. Legacy ThreatIntelDB.upsert_indicator repeat dedup
                tdb.upsert_indicator(
                    indicator_value="198.51.100.88",
                    indicator_type="ip",
                    threat_type="c2",
                    source="abusech-urlhaus",
                    tags=["botnet"],
                    mitre_techniques=[],
                    cloud_providers=[],
                    observed_at="2026-11-01T12:00:00Z",
                )
                tdb.upsert_indicator(
                    indicator_value="198.51.100.88",
                    indicator_type="ip",
                    threat_type="c2",
                    source="abusech-urlhaus",
                    tags=["botnet"],
                    mitre_techniques=[],
                    cloud_providers=[],
                    observed_at="2026-11-01T12:00:00Z",
                )
                ind_row = tdb.conn.execute(
                    "SELECT COUNT(*) FROM observation_history WHERE normalized_value = '198.51.100.88'"
                ).fetchone()
                self.assertEqual(ind_row[0], 1)

                tdb.upsert_indicator(
                    indicator_value="198.51.100.88",
                    indicator_type="ip",
                    threat_type="c2",
                    source="abusech-urlhaus",
                    tags=["botnet", "new-campaign"],
                    mitre_techniques=[],
                    cloud_providers=[],
                    observed_at="2026-11-03T12:00:00Z",
                )
                ind_row2 = tdb.conn.execute(
                    "SELECT COUNT(*) FROM observation_history WHERE normalized_value = '198.51.100.88'"
                ).fetchone()
                self.assertEqual(ind_row2[0], 2)

                # 3. Verify append-only triggers remain strictly enforced
                with self.assertRaises(sqlite3.DatabaseError):
                    tdb.conn.execute("UPDATE observation_history SET source_name = 'tamper'")
                with self.assertRaises(sqlite3.DatabaseError):
                    tdb.conn.execute("DELETE FROM observation_history")

                # 4. Stage large expired + active http_cache rows for compaction test
                _ = cloud_sentinel.CachedHttpClient(tdb.conn)
                large_payload = "X" * (250 * 1024)
                with tdb.conn:
                    tdb.conn.execute(
                        """
                        INSERT OR REPLACE INTO http_cache (
                            cache_key, url, method, status_code, etag, last_modified,
                            response_body, fetched_at, expires_at
                        ) VALUES (?, ?, 'GET', 200, NULL, NULL, ?, '2020-01-01T00:00:00Z', '2020-01-02T00:00:00Z')
                        """,
                        ("expired-large-key", "https://example.invalid/old", large_payload),
                    )
                    tdb.conn.execute(
                        """
                        INSERT OR REPLACE INTO http_cache (
                            cache_key, url, method, status_code, etag, last_modified,
                            response_body, fetched_at, expires_at
                        ) VALUES (?, ?, 'GET', 200, '"v1"', NULL, '{"ok":true}', '2098-12-31T00:00:00Z', '2099-01-01T00:00:00Z')
                        """,
                        ("fresh-key", "https://example.invalid/fresh"),
                    )
                tdb.conn.commit()
            finally:
                tdb.close()

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cloud_sentinel.main(
                    ["--db", str(db_path), "--offline", "db-hygiene", "--compact"]
                )
            self.assertEqual(rc, 0)
            rep = json.loads(buf.getvalue())
            self.assertEqual(rep["status"], "COMPACTED")
            self.assertEqual(rep["http_cache_rows_pruned"], 1)
            self.assertTrue(rep["vacuum_ran"])
            self.assertGreater(rep["bytes_reclaimed"], 0)
            self.assertEqual(rep["post_fk_violations"], 0)

            ro = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            try:
                remaining_cache = ro.execute("SELECT cache_key FROM http_cache").fetchall()
                self.assertEqual([r[0] for r in remaining_cache], ["fresh-key"])
                obs_total = ro.execute("SELECT COUNT(*) FROM observation_history").fetchone()[0]
                self.assertEqual(obs_total, 4)
            finally:
                ro.close()


if __name__ == "__main__":
    unittest.main()
