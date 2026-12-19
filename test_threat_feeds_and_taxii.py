"""
Tests for Extended Multi-Source Threat Feeds, Supply-Chain Advisories,
Historical Passive DNS (`as_of`), and TAXII 2.1 / MISP Interoperability.
All external HTTP endpoints are mocked deterministically for offline safety.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import cloud_sentinel
from cti.collectors import MultiSourceCollector
from cti.database import CTIGraphDB
from cti.ecosystem import ingest_payload
from cti.http_client import FetchResult
from cti.investigator import CTIInvestigator
from cti.llm_analyst import _build_compact_llm_context
from cti.taxii_misp import (
    CIRCL_MISP_OSINT_FEED_URL,
    TAXIIClient,
    sync_misp_osint_feed,
)
from cti.threat_feeds import (
    C2_TRACKER_ALL_CSV_URL,
    CLOUDFLARE_RADAR_ASN_URL,
    CLOUDFLARE_RADAR_BGP_HIJACKS_URL,
    CLOUDFLARE_RADAR_BGP_LEAKS_URL,
    FIREHOL_LEVEL1_URL,
    NUCLEI_CVE_INDEX_URL,
    OPENPHISH_FEED_URL,
    OSV_QUERY_URL,
    RANSOMWARE_LIVE_RECENT_URL,
    SSLBL_IP_CSV_URL,
    SSLBL_JA3_CSV_URL,
    TOR_BULK_EXIT_URL,
    URLHAUS_RECENT_JSON_URL,
    scan_package_dependencies,
    summarize_extended_threat_overlaps,
    sync_cloudflare_radar_bgp_events,
)


class _StubHttp:
    """Route-matched HTTP stub returning deterministic FetchResult responses."""

    def __init__(self, route_fn):
        self.route_fn = route_fn
        self.calls = []

    def get_cached_or_fetch(self, url: str, **kwargs) -> FetchResult:
        self.calls.append((url, kwargs.get("method", "GET"), kwargs.get("json_payload")))
        status, text = self.route_fn(url, **kwargs)
        return FetchResult(status_code=status, text=text, from_cache=False)


class ThreatFeedsAndTaxiiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "test_feeds.db"
        self.legacy_db = cloud_sentinel.ThreatIntelDB(db_path=self.db_path)
        self.db = CTIGraphDB(self.legacy_db.conn)

    def tearDown(self) -> None:
        self.legacy_db.close()
        self.tmpdir.cleanup()

    def test_baseline_default_sources_count_unchanged(self) -> None:
        row = self.db.conn.execute("SELECT COUNT(*) FROM sources").fetchone()
        self.assertEqual(int(row[0]), 24)

    def test_anonymizers_and_cloud_signin_overlap(self) -> None:
        """Tor exit + FireHOL + BGPView ASN + AbuseIPDB flags trigger cloud overlap alerts."""
        def route(url: str, **kwargs):
            if url == TOR_BULK_EXIT_URL:
                return 200, "# Tor bulk exit list\n198.51.100.77\n127.0.0.1\n10.0.0.5\n"
            if url == FIREHOL_LEVEL1_URL:
                return 200, "# FireHOL\n192.0.2.0/24\n203.0.113.45\n192.168.1.0/24\n"
            if "api.bgpview.io/ip/198.51.100.77" in url:
                return 200, json.dumps({
                    "data": {
                        "prefixes": [{
                            "prefix": "198.51.100.0/24",
                            "asns": [{"asn": 64496, "name": "MULLVAD-AS", "description": "Mullvad VPN Relay", "country_code": "SE"}],
                        }]
                    }
                })
            if "api.abuseipdb.com/api/v2/check" in url:
                return 200, json.dumps({
                    "data": {
                        "abuseConfidenceScore": 92,
                        "isTor": True,
                        "usageType": "Data Center/Web Hosting/Transit",
                        "isp": "Tor Exit Operator",
                        "totalReports": 18,
                    }
                })
            return 404, ""

        http = _StubHttp(route)
        collector = MultiSourceCollector(self.db, http)
        res = collector.sync_extended_threat_feeds(categories=["anonymizers"])

        self.assertEqual(res["feeds"]["tor-exit"]["ingested"], 1)
        self.assertEqual(res["feeds"]["firehol"]["ingested"], 2)

        # Ingest an Entra Sign-In from the Tor exit IP
        ingest_payload(
            self.db,
            {
                "id": "signin-tor-1",
                "tenantId": "11111111-1111-1111-1111-111111111111",
                "userId": "aaaaaaaa-1111-1111-1111-111111111111",
                "userPrincipalName": "alice@contoso.com",
                "appId": "bbbbbbbb-2222-2222-2222-222222222222",
                "resourceId": "00000003-0000-0000-c000-000000000000",
                "ipAddress": "198.51.100.77",
                "createdDateTime": "2026-11-10T10:00:00Z",
                "status": {"errorCode": 0},
                "appDisplayName": "Microsoft Graph",
            },
            tenant_id="11111111-1111-1111-1111-111111111111",
        )
        ov = summarize_extended_threat_overlaps(self.db)
        self.assertEqual(ov["cloud_indicator_overlap_count"], 1)
        self.assertEqual(ov["overlaps"][0]["indicator"], "198.51.100.77")
        self.assertIn("tor-exit", ov["overlaps"][0]["threat_signals"])

        # Enrich the IP via BGPView + optional AbuseIPDB
        ent = self.db.find_entity("198.51.100.77")
        self.assertIsNotNone(ent)
        with mock.patch.dict(os.environ, {"ABUSEIPDB_API_KEY": "test-ab-key"}):
            notes = collector.enrich_entity_on_demand(ent)
        self.assertTrue(any("BGPView" in n for n in notes))
        self.assertTrue(any("AbuseIPDB" in n for n in notes))
        updated = self.db.find_entity("198.51.100.77")
        attrs = json.loads(updated["attributes_json"])
        self.assertEqual(attrs["bgp_asn"], "AS64496")
        self.assertEqual(attrs["anonymizer_type"], "anonymizer-vpn")
        self.assertEqual(attrs["abuseipdb_confidence"], 92)

    def test_urlhaus_and_phishing_feeds_and_urlscan(self) -> None:
        """URLhaus JSON + OpenPhish + PhishStats + URLScan enrichment."""
        def route(url: str, **kwargs):
            if url == URLHAUS_RECENT_JSON_URL:
                return 200, json.dumps({
                    "urls": [{
                        "url": "http://198.51.100.88:8080/dropper.bin",
                        "url_status": "online",
                        "last_online": "2026-11-11T09:15:00Z",
                        "threat": "malware_download",
                        "tags": ["Lumma", "exe"],
                        "urlhaus_reference": "https://urlhaus.abuse.ch/url/123/",
                    }]
                })
            if url == OPENPHISH_FEED_URL:
                return 200, "https://login-micros0ft-auth.example.net/oauth2/token\n"
            if "phishstats.info" in url:
                return 200, json.dumps([{
                    "url": "https://evilginx-sso.example.org/common/oauth2",
                    "score": 8.4,
                    "date": "2026-11-11T12:00:00Z",
                }])
            if "urlscan.io/api/v1/search" in url:
                return 200, json.dumps({
                    "results": [{
                        "result": "https://urlscan.io/api/v1/result/abc/",
                        "verdicts": {"overall": {"malicious": True, "brands": ["microsoft"]}},
                    }]
                })
            return 404, ""

        http = _StubHttp(route)
        collector = MultiSourceCollector(self.db, http)
        with mock.patch.dict(os.environ, {"ABUSECH_AUTH_KEY": "", "URLHAUS_AUTH_KEY": ""}, clear=False):
            res = collector.sync_extended_threat_feeds(categories=["phishing"])

        self.assertEqual(res["feeds"]["urlhaus"]["ingested"], 1)
        self.assertEqual(res["feeds"]["urlhaus"]["linked_malware"], 1)
        self.assertEqual(res["feeds"]["openphish"]["ingested"], 1)
        self.assertEqual(res["feeds"]["phishstats"]["ingested"], 1)

        phish_ent = self.db.find_entity("https://evilginx-sso.example.org/common/oauth2")
        self.assertIsNotNone(phish_ent)
        pattrs = json.loads(phish_ent["attributes_json"])
        self.assertTrue(pattrs["aitm_phishing_candidate"])

        dom_ent = self.db.find_entity("login-micros0ft-auth.example.net")
        self.assertIsNotNone(dom_ent)
        with mock.patch.dict(os.environ, {"URLSCAN_API_KEY": "test-us-key"}):
            notes = collector.enrich_entity_on_demand(dom_ent)
        self.assertTrue(any("URLScan.io" in n for n in notes))

    def test_osv_ghsa_and_container_package_scan(self) -> None:
        """OSV.dev + GitHub Advisory + Kubernetes Pod container package enrichment."""
        def route(url: str, **kwargs):
            if url == OSV_QUERY_URL:
                return 200, json.dumps({
                    "vulns": [{
                        "id": "GHSA-j8r2-6x86-q33q",
                        "aliases": ["CVE-2023-32681"],
                        "summary": "Requests unintended leak of Proxy-Authorization header",
                        "published": "2023-05-22T18:00:00Z",
                        "affected": [{
                            "package": {"ecosystem": "PyPI", "name": "requests"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.3.0"}, {"fixed": "2.31.0"}]}],
                        }],
                    }]
                })
            if "api.osv.dev/v1/vulns/CVE-2023-32681" in url:
                return 200, json.dumps({
                    "id": "CVE-2023-32681",
                    "aliases": ["GHSA-j8r2-6x86-q33q"],
                    "affected": [{
                        "package": {"ecosystem": "PyPI", "name": "requests"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "2.31.0"}]}],
                    }],
                })
            if "api.github.com/advisories" in url:
                return 200, json.dumps([{
                    "ghsa_id": "GHSA-j8r2-6x86-q33q",
                    "cve_id": "CVE-2023-32681",
                    "severity": "MEDIUM",
                    "cvss": {"score": 6.1},
                    "cwes": [{"cwe_id": "CWE-200"}],
                    "published_at": "2023-05-22T18:00:00Z",
                    "vulnerabilities": [{
                        "package": {"ecosystem": "pip", "name": "requests"},
                        "vulnerable_version_range": "< 2.31.0",
                        "first_patched_version": "2.31.0",
                    }],
                }])
            return 404, ""

        http = _StubHttp(route)
        # Seed a Kubernetes pod resource carrying container package metadata
        self.db.upsert_entity(
            entity_type="cloud-resource",
            canonical_name="k8s://prod-eks/default/pod/api-worker",
            sub_type="k8s-pod",
            source_id="manual-seed",
            provider="kubernetes",
            entity_subtype="k8s-pod",
            attributes={"packages": [{"ecosystem": "PyPI", "name": "requests", "version": "2.28.0"}]},
        )

        res = scan_package_dependencies(
            self.db,
            http,
            [{"ecosystem": "PyPI", "name": "requests", "version": "2.28.0"}],
            resource_canonical_name="k8s://prod-eks/default/pod/api-worker",
        )
        self.assertEqual(res["vulnerabilities_matched"], 1)
        self.assertEqual(res["findings"][0]["vulnerability"], "CVE-2023-32681")
        self.assertEqual(res["findings"][0]["fixed_versions"], ["2.31.0"])

        cve_ent = self.db.find_entity("CVE-2023-32681")
        self.assertIsNotNone(cve_ent)
        collector = MultiSourceCollector(self.db, http)
        notes = collector.enrich_entity_on_demand(cve_ent)
        self.assertTrue(any("GitHub Advisory" in n for n in notes))
        cve_attrs = json.loads(self.db.find_entity("CVE-2023-32681")["attributes_json"])
        self.assertIn("GHSA-j8r2-6x86-q33q", cve_attrs["ghsa_ids"])

    def test_sslbl_c2_trackers_ransomware_and_nuclei_poc(self) -> None:
        """SSLBL IP+JA3, Cobalt Strike/Sliver trackers, Ransomware.live, and Nuclei PoC index."""
        def route(url: str, **kwargs):
            if url == SSLBL_IP_CSV_URL:
                return 200, "# Firstseen,DstIP,DstPort\n2026-11-10 08:00:00,203.0.113.99,443\n"
            if url == SSLBL_JA3_CSV_URL:
                return 200, "# ja3,firstseen,lastseen,reason\na0e9f5d64349fb13191bc781f81f42e1,2026-11-01,2026-11-10,AsyncRAT\n"
            if url == C2_TRACKER_ALL_CSV_URL:
                return 200, "ip,port,framework\n198.51.100.12,4444,Cobalt Strike\n203.0.113.15,8888,sliver\n"
            if url == RANSOMWARE_LIVE_RECENT_URL:
                return 200, json.dumps([{
                    "group_name": "lockbit3",
                    "victim": "Acme Aerospace Ltd",
                    "activity": "Aerospace",
                    "country": "US",
                    "discovered": "2026-11-11 04:00:00",
                }])
            if url == NUCLEI_CVE_INDEX_URL:
                return 200, json.dumps(["CVE-2026-99999"])
            return 404, ""

        http = _StubHttp(route)
        collector = MultiSourceCollector(self.db, http)
        res = collector.sync_extended_threat_feeds(categories=["c2", "ransomware"])

        self.assertEqual(res["feeds"]["sslbl"]["ip_ingested"], 1)
        self.assertEqual(res["feeds"]["sslbl"]["ja3_ingested"], 1)
        self.assertEqual(res["feeds"]["c2-trackers"]["ingested"], 2)
        self.assertEqual(res["feeds"]["c2-trackers"]["frameworks"]["Cobalt Strike"], 1)
        self.assertEqual(res["feeds"]["c2-trackers"]["frameworks"]["Sliver"], 1)
        self.assertEqual(res["feeds"]["ransomware"]["ingested"], 1)

        self.assertIsNotNone(self.db.find_entity("Cobalt Strike"))
        self.assertIsNotNone(self.db.find_entity("Acme Aerospace Ltd"))

        # Check Nuclei PoC weaponization flagging
        self.db.upsert_entity(
            entity_type="vulnerability",
            canonical_name="CVE-2026-99999",
            sub_type="cve",
            source_id="manual-seed",
        )
        notes = collector.enrich_entity_on_demand(self.db.find_entity("CVE-2026-99999"))
        self.assertTrue(any("Nuclei PoC Index" in n for n in notes))
        vattrs = json.loads(self.db.find_entity("CVE-2026-99999")["attributes_json"])
        self.assertTrue(vattrs["poc_available"])
        self.assertTrue(vattrs["nuclei_template_present"])

    def test_historical_passive_dns_temporal_as_of_correlation(self) -> None:
        """Historical Passive DNS bounds `COMMUNICATES_WITH` validity for `as_of` queries."""
        def route(url: str, **kwargs):
            if "api.mnemonic.no/pdns/v3/c2-rotated.example" in url:
                return 200, json.dumps({
                    "data": [{
                        "rrtype": "a",
                        "query": "c2-rotated.example",
                        "answer": "198.51.100.200",
                        "firstSeenTimestamp": 1704067200000,  # 2024-01-01T00:00:00Z
                        "lastSeenTimestamp": 1706745600000,   # 2024-02-01T00:00:00Z
                    }]
                })
            return 404, ""

        http = _StubHttp(route)
        collector = MultiSourceCollector(self.db, http)
        self.db.upsert_entity(
            entity_type="indicator",
            canonical_name="c2-rotated.example",
            sub_type="domain-name",
            source_id="manual-seed",
            observed_at="2024-01-15T12:00:00Z",
        )
        notes = collector.enrich_entity_on_demand(self.db.find_entity("c2-rotated.example"))
        self.assertTrue(any("Mnemonic PassiveDNS" in n for n in notes))

        inv = CTIInvestigator(db=self.db)
        # During the active resolution window -> edge is VALID / connected
        during = inv.investigate("c2-rotated.example", as_of="2024-01-15T12:00:00Z")
        self.assertIsNotNone(during)
        # Check relationship_validity interval preserved exact first_seen..last_seen window
        rels = self.db.conn.execute("SELECT id FROM relationships WHERE relationship_type='COMMUNICATES_WITH'").fetchall()
        self.assertEqual(len(rels), 1)
        intervals = self.db.get_relationship_validity_intervals(rels[0]["id"])
        self.assertGreaterEqual(len(intervals), 1)
        self.assertEqual(intervals[0]["valid_from"], "2024-01-01T00:00:00Z")
        self.assertEqual(intervals[0]["valid_until"], "2024-02-01T00:00:00Z")

    def test_taxii21_poll_and_misp_osint_sync(self) -> None:
        """Paginated TAXII 2.1 polling + MISP OSINT manifest & event ingestion."""
        taxii_base = "https://taxii.example.org"
        misp_base = CIRCL_MISP_OSINT_FEED_URL

        def route(url: str, **kwargs):
            if url == f"{taxii_base}/taxii2/":
                return 200, json.dumps({
                    "title": "Demo TAXII Server",
                    "default": f"{taxii_base}/api1/",
                    "api_roots": [f"{taxii_base}/api1/"],
                })
            if url == f"{taxii_base}/api1/collections/":
                return 200, json.dumps({
                    "collections": [{"id": "col-01", "title": "Cloud IOCs", "can_read": True}]
                })
            if url.startswith(f"{taxii_base}/api1/collections/col-01/objects/") and "next=" not in url:
                return 200, json.dumps({
                    "more": True,
                    "next": "cursor-2",
                    "objects": [{
                        "type": "threat-actor",
                        "id": "threat-actor--aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa",
                        "name": "TAXII Test Actor",
                        "created": "2026-11-10T00:00:00Z",
                    }],
                })
            if "next=cursor-2" in url:
                return 200, json.dumps({
                    "more": False,
                    "objects": [
                        {
                            "type": "indicator",
                            "id": "indicator--bbbbbbbb-bbbb-4bbb-bbbb-bbbbbbbbbbbb",
                            "pattern": "[ipv4-addr:value = '203.0.113.210']",
                            "pattern_type": "stix",
                            "valid_from": "2026-11-10T00:00:00Z",
                        },
                        {
                            "type": "relationship",
                            "id": "relationship--cccccccc-cccc-4ccc-cccc-cccccccccccc",
                            "relationship_type": "indicates",
                            "source_ref": "indicator--bbbbbbbb-bbbb-4bbb-bbbb-bbbbbbbbbbbb",
                            "target_ref": "threat-actor--aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa",
                        },
                    ],
                })
            if url == f"{misp_base}manifest.json":
                return 200, json.dumps({"ev-uuid-1": {"timestamp": "1762819200", "date": "2026-11-11"}})
            if url == f"{misp_base}ev-uuid-1.json":
                return 200, json.dumps({
                    "Event": {
                        "uuid": "ev-uuid-1",
                        "info": "Cloud OAuth Phishing Wave",
                        "date": "2026-11-11",
                        "Tag": [
                            {"name": 'misp-galaxy:threat-actor="Scattered Spider"'},
                            {"name": 'misp-galaxy:mitre-attack-pattern="T1566 - Phishing"'},
                        ],
                        "Attribute": [
                            {"type": "ip-dst", "value": "198.51.100.140", "timestamp": "1762819200"},
                            {"type": "vulnerability", "value": "CVE-2025-12345", "timestamp": "1762819200"},
                        ],
                    }
                })
            return 404, ""

        http = _StubHttp(route)
        taxii = TAXIIClient(self.db, http, api_key="secret-token")
        t_res = taxii.poll_collection(f"{taxii_base}/taxii2/", max_pages=3)
        self.assertEqual(t_res["pages_fetched"], 2)
        self.assertEqual(t_res["entities_ingested"], 2)
        self.assertEqual(t_res["relationships_ingested"], 1)
        self.assertIsNotNone(self.db.find_entity("TAXII Test Actor"))
        self.assertIsNotNone(self.db.find_entity("203.0.113.210"))

        m_res = sync_misp_osint_feed(self.db, http, max_events=5)
        self.assertEqual(m_res["events_processed"], 1)
        self.assertEqual(m_res["indicators_ingested"], 1)
        self.assertIsNotNone(self.db.find_entity("198.51.100.140"))
        self.assertIsNotNone(self.db.find_entity("CVE-2025-12345"))

    def test_cli_actions_parse_and_execute_offline(self) -> None:
        """Verify CLI routes (`feeds-sync`, `pkg-scan`) invoke cleanly with mocked HTTP."""
        with mock.patch("cti.http_client.CachedHttpClient.get_cached_or_fetch") as m_fetch:
            m_fetch.return_value = FetchResult(status_code=200, text="198.51.100.66\n", from_cache=False)
            rc = cloud_sentinel.main(["--db", str(self.db_path), "feeds-sync", "--feeds", "tor-exit"])
            self.assertEqual(rc, 0)
            self.assertIsNotNone(CTIGraphDB(self.legacy_db.conn).find_entity("198.51.100.66"))

        with mock.patch("cti.http_client.CachedHttpClient.get_cached_or_fetch") as m_fetch:
            m_fetch.return_value = FetchResult(
                status_code=200,
                text=json.dumps({"vulns": [{"id": "GHSA-xxxx-yyyy-zzzz", "aliases": ["CVE-2024-55555"], "affected": []}]}),
                from_cache=False,
            )
            rc = cloud_sentinel.main(
                ["--db", str(self.db_path), "pkg-scan", "urllib3", "--ecosystem", "PyPI", "--pkg-version", "2.0.0"]
            )
            self.assertEqual(rc, 0)
            self.assertIsNotNone(CTIGraphDB(self.legacy_db.conn).find_entity("CVE-2024-55555"))

    def test_cloudflare_radar_skips_cleanly_without_token(self) -> None:
        """Without CLOUDFLARE_API_TOKEN, Radar sync skips cleanly and preserves DEFAULT_SOURCES==24."""
        called_urls = []

        def route(url: str, **kwargs):
            called_urls.append(url)
            return 200, "{}"

        http = _StubHttp(route)
        with mock.patch.dict(
            os.environ,
            {"CLOUDFLARE_API_TOKEN": "", "CLOUDFLARE_RADAR_API_TOKEN": ""},
            clear=False,
        ):
            res = sync_cloudflare_radar_bgp_events(self.db, http)

        self.assertEqual(res["status"], "SKIPPED_NO_TOKEN")
        self.assertEqual(res["ingested"], 0)
        self.assertEqual(called_urls, [])
        row = self.db.conn.execute("SELECT COUNT(*) FROM sources").fetchone()
        self.assertEqual(int(row[0]), 24)

    def test_cloudflare_radar_bgp_sync_cli_and_temporal_edges(self) -> None:
        """`feeds-sync --feeds routing` ingests BGP hijacks/leaks with bounded `valid_from`/`valid_until`."""
        def fake_fetch(url: str, **kwargs) -> FetchResult:
            if CLOUDFLARE_RADAR_BGP_HIJACKS_URL in url:
                return FetchResult(
                    status_code=200,
                    text=json.dumps({
                        "success": True,
                        "result": {
                            "events": [
                                {
                                    "id": "hijack-9001",
                                    "startTime": "2026-11-28T02:00:00Z",
                                    "endTime": "2026-11-28T04:15:00Z",
                                    "hijackerAsn": 64512,
                                    "victimAsns": [16509],
                                    "prefixes": ["203.0.113.0/24"],
                                    "confidenceScore": 5,
                                }
                            ]
                        },
                    }),
                    from_cache=False,
                )
            if CLOUDFLARE_RADAR_BGP_LEAKS_URL in url:
                return FetchResult(
                    status_code=200,
                    text=json.dumps({
                        "success": True,
                        "result": {
                            "events": [
                                {
                                    "id": "leak-4002",
                                    "startTime": "2026-11-29T10:00:00Z",
                                    "endTime": None,
                                    "leakingAsn": 64513,
                                    "prefixes": ["198.51.100.0/24"],
                                    "confidenceScore": 3,
                                }
                            ]
                        },
                    }),
                    from_cache=False,
                )
            return FetchResult(status_code=404, text="{}", from_cache=False)

        with mock.patch.dict(os.environ, {"CLOUDFLARE_API_TOKEN": "cf-radar-tok"}, clear=False):
            with mock.patch("cti.http_client.CachedHttpClient.get_cached_or_fetch", side_effect=fake_fetch):
                rc = cloud_sentinel.main(
                    ["--db", str(self.db_path), "feeds-sync", "--feeds", "routing"]
                )

        self.assertEqual(rc, 0)
        gdb = CTIGraphDB(self.legacy_db.conn)
        hijacker = gdb.find_entity("AS64512", entity_type="infrastructure")
        victim = gdb.find_entity("AS16509", entity_type="infrastructure")
        leaker = gdb.find_entity("AS64513", entity_type="infrastructure")
        rep_h = gdb.find_entity("Cloudflare Radar BGP Hijack hijack-9001 (AS64512)", entity_type="report")
        rep_l = gdb.find_entity("Cloudflare Radar BGP Route Leak leak-4002 (AS64513)", entity_type="report")

        self.assertIsNotNone(hijacker)
        self.assertIsNotNone(victim)
        self.assertIsNotNone(leaker)
        self.assertIsNotNone(rep_h)
        self.assertIsNotNone(rep_l)
        hijacker_attrs = json.loads(hijacker.get("attributes_json") or "{}")
        leaker_attrs = json.loads(leaker.get("attributes_json") or "{}")
        self.assertEqual(hijacker_attrs["radar_asn_bgp_hijack_count"], 1)
        self.assertEqual(leaker_attrs["radar_asn_bgp_leak_count"], 1)

        # Verify temporal validity intervals for both hijack (closed window) & leak (ongoing)
        rel_row = gdb.conn.execute(
            "SELECT id FROM relationships WHERE source_id = ? AND target_id = ? AND relationship_type = 'REPORTED_IN'",
            (hijacker["id"], rep_h["id"]),
        ).fetchone()
        self.assertIsNotNone(rel_row)
        intervals = gdb.get_relationship_validity_intervals(rel_row[0])
        self.assertTrue(len(intervals) >= 1)
        self.assertEqual(intervals[0]["valid_from"], "2026-11-28T02:00:00Z")
        self.assertEqual(intervals[0]["valid_until"], "2026-11-28T04:15:00Z")
        self.assertEqual(len(gdb.conn.execute("PRAGMA foreign_key_check;").fetchall()), 0)

    def test_cloudflare_radar_domain_ranking_fp_suppression_and_unranked_aitm(self) -> None:
        """Top-1k domain triggers FP suppression warning while unranked domain raises AiTM/C2 analytical signal."""
        top_dom = "saas-cdn.example.com"
        aitm_dom = "login-verify-oauth-8841.xyz"

        self.db.upsert_entity(
            entity_type="indicator",
            canonical_name=top_dom,
            sub_type="domain-name",
            source_id="wiz-rss",
        )
        self.db.upsert_entity(
            entity_type="indicator",
            canonical_name=aitm_dom,
            sub_type="domain-name",
            source_id="wiz-rss",
        )

        def route(url: str, **kwargs):
            if f"/radar/ranking/domain/{top_dom}" in url:
                return 200, json.dumps({
                    "success": True,
                    "result": {
                        "domain": {
                            "domain": top_dom,
                            "rank": 420,
                            "bucket": "1000",
                            "categoryName": "Technology",
                        }
                    },
                })
            if f"/radar/ranking/domain/{aitm_dom}" in url:
                return 200, json.dumps({
                    "success": True,
                    "result": {"domain": {"domain": aitm_dom, "rank": None, "bucket": None}},
                })
            return 404, "{}"

        http = _StubHttp(route)
        col = MultiSourceCollector(self.db, http)

        with mock.patch.dict(
            os.environ,
            {"CLOUDFLARE_API_TOKEN": "cf-radar-tok", "CLOUDFLARE_ACCOUNT_ID": ""},
            clear=False,
        ):
            inv = CTIInvestigator(db=self.db, collector=col)
            top_dossier = inv.investigate(top_dom, live_enrich=True)
            aitm_dossier = inv.investigate(aitm_dom, live_enrich=True)

        self.assertIsNotNone(top_dossier)
        top_attrs = top_dossier["2_entity_profile"]["attributes"]
        self.assertTrue(top_attrs["radar_domain_ranked"])
        self.assertEqual(top_attrs["radar_domain_rank"], 420)
        self.assertEqual(top_attrs["radar_fp_suppression"], "HIGH_POPULARITY_SHARED_OR_BENIGN")
        self.assertTrue(
            any("Cloudflare Radar Top-Ranked Domain" in g for g in top_dossier["13_conflicting_or_missing_information"])
        )

        self.assertIsNotNone(aitm_dossier)
        aitm_attrs = aitm_dossier["2_entity_profile"]["attributes"]
        self.assertFalse(aitm_attrs["radar_domain_ranked"])
        self.assertEqual(aitm_attrs["radar_fp_suppression"], "UNRANKED_LONGTAIL_OR_NEW")
        self.assertTrue(
            any("[RADAR_DOMAIN_SIGNAL]" in a for a in aitm_dossier["1_executive_summary"]["analytical_assessments"])
        )

    def test_cloudflare_radar_ip_asn_urlscanner_and_llm_context(self) -> None:
        """Chained BGPView -> Radar ASN + BGP Hijack + URL Scanner enrichment flows into Investigator & LLM JSON."""
        ip_val = "198.51.100.90"
        self.db.upsert_entity(
            entity_type="indicator",
            canonical_name=ip_val,
            sub_type="ipv4-addr",
            source_id="threatbook-artex",
        )

        def route(url: str, **kwargs):
            if "api.bgpview.io/ip/198.51.100.90" in url:
                return 200, json.dumps({
                    "data": {
                        "prefixes": [
                            {
                                "prefix": "198.51.100.0/24",
                                "asns": [{"asn": 14061, "name": "DIGITALOCEAN-ASN", "description": "DigitalOcean, LLC", "country_code": "US"}],
                            }
                        ]
                    }
                })
            if CLOUDFLARE_RADAR_ASN_URL.format(asn=14061) in url:
                return 200, json.dumps({
                    "success": True,
                    "result": {
                        "asn": {
                            "asn": 14061,
                            "orgName": "DigitalOcean, LLC",
                            "country": "US",
                            "category": "HOSTING_CLOUD_CONTENT",
                            "estimatedUsers": 250000,
                            "confidenceLevel": 5,
                        }
                    },
                })
            if CLOUDFLARE_RADAR_BGP_HIJACKS_URL in url:
                return 200, json.dumps({
                    "success": True,
                    "result": {
                        "events": [
                            {
                                "id": "hijack-14061",
                                "startTime": "2026-11-30T08:00:00Z",
                                "endTime": "2026-11-30T08:30:00Z",
                                "hijackerAsn": 14061,
                                "victimAsns": [15169],
                                "prefixes": ["198.51.100.0/24"],
                                "confidenceScore": 5,
                            }
                        ]
                    },
                })
            if CLOUDFLARE_RADAR_BGP_LEAKS_URL in url:
                return 200, json.dumps({"success": True, "result": {"events": []}})
            if "/urlscanner/v2/search" in url:
                return 200, json.dumps({
                    "success": True,
                    "result": {
                        "tasks": [
                            {
                                "uuid": "scan-1",
                                "page": {"ip": "203.0.113.199"},
                                "verdicts": {"overall": {"malicious": True, "categories": ["phishing"]}},
                            }
                        ]
                    },
                })
            return 404, "{}"

        http = _StubHttp(route)
        col = MultiSourceCollector(self.db, http)

        with mock.patch.dict(
            os.environ,
            {"CLOUDFLARE_API_TOKEN": "cf-radar-tok", "CLOUDFLARE_ACCOUNT_ID": "acct-999"},
            clear=False,
        ):
            inv = CTIInvestigator(db=self.db, collector=col)
            ip_dossier = inv.investigate(ip_val, live_enrich=True)

            # Direct AS infrastructure enrichment path (`elif etype == "infrastructure":`)
            asn_infra_ent = self.db.find_entity("AS14061 (DigitalOcean, LLC)", entity_type="infrastructure")
            self.assertIsNotNone(asn_infra_ent)
            infra_notes = col.enrich_entity_on_demand(asn_infra_ent)
            self.assertTrue(any("Cloudflare Radar" in n for n in infra_notes))

        self.assertIsNotNone(ip_dossier)
        ip_attrs = ip_dossier["2_entity_profile"]["attributes"]
        self.assertEqual(ip_attrs["radar_asn_category"], "HOSTING_CLOUD_CONTENT")
        self.assertEqual(ip_attrs["radar_asn_bgp_hijack_count"], 1)
        self.assertEqual(ip_attrs["cf_urlscanner_malicious"], 1)
        self.assertIn("phishing", ip_attrs["cf_urlscanner_verdicts"])

        self.assertTrue(
            any("[BGP_ROUTING_ANOMALY]" in c for c in ip_dossier["13_conflicting_or_missing_information"])
        )
        self.assertTrue(
            any("RPKI ROA" in r for r in ip_dossier["14_defensive_recommendations"])
        )

        # Verify URL Scanner discovered IPv4 (`203.0.113.199`) was linked into graph
        disc_ent = self.db.find_entity("203.0.113.199", entity_type="indicator")
        self.assertIsNotNone(disc_ent)

        # Verify Local Ollama LLM compact context includes Cloudflare Radar signals
        compact = _build_compact_llm_context(ip_dossier)
        key_attrs = compact["entity"]["key_attributes"]
        self.assertEqual(key_attrs["radar_asn_category"], "HOSTING_CLOUD_CONTENT")
        self.assertEqual(key_attrs["radar_asn_bgp_hijack_count"], 1)
        self.assertEqual(key_attrs["cf_urlscanner_malicious"], 1)

    def test_keyless_tranco_domain_ranking_fallback_without_cloudflare_token(self) -> None:
        """With zero accounts/keys, Tranco supplies Top-100k FP suppression (including subdomain->apex) and unranked signals."""
        sub_dom = "login.github.example"
        aitm_dom = "auth-ms-sso-9912.xyz"

        self.db.upsert_entity(
            entity_type="indicator",
            canonical_name=sub_dom,
            sub_type="domain-name",
            source_id="wiz-rss",
        )
        self.db.upsert_entity(
            entity_type="indicator",
            canonical_name=aitm_dom,
            sub_type="domain-name",
            source_id="wiz-rss",
        )

        def route(url: str, **kwargs):
            if "tranco-list.eu/api/ranks/domain/login.github.example" in url:
                return 200, json.dumps({"ranks": []})
            if "tranco-list.eu/api/ranks/domain/github.example" in url:
                return 200, json.dumps({
                    "ranks": [
                        {"date": "2026-11-29", "rank": 19},
                        {"date": "2026-11-30", "rank": 15},
                    ]
                })
            if f"tranco-list.eu/api/ranks/domain/{aitm_dom}" in url:
                return 404, json.dumps({"detail": "Not found"})
            return 404, "{}"

        http = _StubHttp(route)
        col = MultiSourceCollector(self.db, http)

        with mock.patch.dict(
            os.environ,
            {"CLOUDFLARE_API_TOKEN": "", "CLOUDFLARE_RADAR_API_TOKEN": ""},
            clear=False,
        ):
            inv = CTIInvestigator(db=self.db, collector=col)
            sub_dossier = inv.investigate(sub_dom, live_enrich=True)
            aitm_dossier = inv.investigate(aitm_dom, live_enrich=True)

        self.assertIsNotNone(sub_dossier)
        sub_attrs = sub_dossier["2_entity_profile"]["attributes"]
        self.assertTrue(sub_attrs["tranco_domain_ranked"])
        self.assertEqual(sub_attrs["tranco_domain_rank"], 15)
        self.assertEqual(sub_attrs["domain_rank_source"], "tranco")
        self.assertEqual(sub_attrs["radar_fp_suppression"], "HIGH_POPULARITY_SHARED_OR_BENIGN")
        self.assertTrue(
            any("Tranco (Cloudflare Radar aggregate) Top-Ranked Domain" in g for g in sub_dossier["13_conflicting_or_missing_information"])
        )

        self.assertIsNotNone(aitm_dossier)
        aitm_attrs = aitm_dossier["2_entity_profile"]["attributes"]
        self.assertFalse(aitm_attrs["tranco_domain_ranked"])
        self.assertEqual(aitm_attrs["domain_rank_source"], "tranco")
        self.assertEqual(aitm_attrs["radar_fp_suppression"], "UNRANKED_LONGTAIL_OR_NEW")
        self.assertTrue(
            any("[RADAR_DOMAIN_SIGNAL]" in a and "Tranco" in a for a in aitm_dossier["1_executive_summary"]["analytical_assessments"])
        )
        self.assertEqual(len(self.db.conn.execute("PRAGMA foreign_key_check;").fetchall()), 0)

    def test_keyless_ripestat_rpki_invalid_route_without_cloudflare_token(self) -> None:
        """With no Cloudflare token, RIPEstat network-info + rpki-validation flags `invalid_asn` in Section 13/14 and LLM JSON."""
        ip_val = "203.0.113.88"
        self.db.upsert_entity(
            entity_type="indicator",
            canonical_name=ip_val,
            sub_type="ipv4-addr",
            source_id="abusech-feodo",
        )

        def route(url: str, **kwargs):
            if "stat.ripe.net/data/network-info/data.json" in url:
                return 200, json.dumps({
                    "status": "ok",
                    "data": {"asns": ["64515"], "prefix": "203.0.113.0/24"},
                })
            if "stat.ripe.net/data/rpki-validation/data.json" in url:
                return 200, json.dumps({
                    "status": "ok",
                    "data": {
                        "status": "invalid_asn",
                        "validating_roas": [
                            {"origin": "64500", "prefix": "203.0.113.0/24", "max_length": 24, "validity": "invalid_asn"}
                        ],
                    },
                })
            return 404, "{}"

        http = _StubHttp(route)
        col = MultiSourceCollector(self.db, http)

        with mock.patch.dict(
            os.environ,
            {"CLOUDFLARE_API_TOKEN": "", "CLOUDFLARE_RADAR_API_TOKEN": ""},
            clear=False,
        ):
            inv = CTIInvestigator(db=self.db, collector=col)
            dossier = inv.investigate(ip_val, live_enrich=True)

        self.assertIsNotNone(dossier)
        ip_attrs = dossier["2_entity_profile"]["attributes"]
        self.assertEqual(ip_attrs["rpki_status"], "invalid_asn")
        self.assertEqual(ip_attrs["rpki_asn"], "AS64515")
        self.assertEqual(ip_attrs["rpki_prefix"], "203.0.113.0/24")
        self.assertTrue(ip_attrs["rpki_is_invalid"])

        self.assertTrue(
            any("[RPKI_INVALID_ROUTE]" in c and "invalid_asn" in c for c in dossier["13_conflicting_or_missing_information"])
        )
        self.assertTrue(
            any("RPKI / BGP Hijack Triage (T1584.008)" in r for r in dossier["14_defensive_recommendations"])
        )

        rep = self.db.find_entity("RIPEstat RPKI Invalid Route (AS64515 -> 203.0.113.0/24)", entity_type="report")
        self.assertIsNotNone(rep)

        compact = _build_compact_llm_context(dossier)
        key_attrs = compact["entity"]["key_attributes"]
        self.assertEqual(key_attrs["rpki_status"], "invalid_asn")
        self.assertTrue(key_attrs["rpki_is_invalid"])
        self.assertEqual(len(self.db.conn.execute("PRAGMA foreign_key_check;").fetchall()), 0)

    def test_safedep_rss_supply_chain_sync(self) -> None:
        """SafeDep RSS (`safedep.io/rss.xml`) syncs supply-chain advisories lazily while keeping DEFAULT_SOURCES==24."""
        safedep_xml = """<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0">
  <channel>
    <title>SafeDep's Blog</title>
    <link>https://safedep.io/</link>
    <item>
      <title>clampony npm Dropper Stages a Windows Credential Stealer</title>
      <link>https://safedep.io/clampony-npm-dropper-malware/</link>
      <description>Analysis of malicious npm package clampony exploiting CVE-2026-41234 in preinstall hooks.</description>
      <pubDate>Tue, 24 Nov 2026 00:00:00 GMT</pubDate>
    </item>
  </channel>
</rss>"""

        def fake_fetch(url: str, **kwargs) -> FetchResult:
            if "safedep.io/rss.xml" in url:
                return FetchResult(status_code=200, text=safedep_xml, from_cache=False)
            return FetchResult(status_code=404, text="", from_cache=False)

        with mock.patch("cti.http_client.CachedHttpClient.get_cached_or_fetch", side_effect=fake_fetch):
            rc = cloud_sentinel.main(
                ["--db", str(self.db_path), "feeds-sync", "--feeds", "supply-chain"]
            )

        self.assertEqual(rc, 0)
        gdb = CTIGraphDB(self.legacy_db.conn)
        rep = gdb.find_entity("clampony npm Dropper Stages a Windows Credential Stealer", entity_type="report")
        self.assertIsNotNone(rep)
        cve = gdb.find_entity("CVE-2026-41234", entity_type="vulnerability")
        self.assertIsNotNone(cve)
        src_row = gdb.conn.execute("SELECT id, url FROM sources WHERE id = 'safedep-rss'").fetchone()
        self.assertIsNotNone(src_row)
        self.assertEqual(src_row[1], "https://safedep.io/blog")
        self.assertEqual(len(gdb.conn.execute("PRAGMA foreign_key_check;").fetchall()), 0)


if __name__ == "__main__":
    unittest.main()
