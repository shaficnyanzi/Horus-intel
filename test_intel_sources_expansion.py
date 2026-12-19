#!/usr/bin/env python3
"""
Offline unit tests for the curated threat intelligence source expansion:
  - TRUSTED_FEED_HOSTS allowlist & DEFAULT_SOURCES == 24 invariant
  - MITRE ATT&CK Enterprise STIX 2.1, Malpedia & ETDA Threat Group Cards sync
  - MISP Warninglists & AWS/GCP official IP range sync + benign CIDR triage
  - ThreatFox / MalwareBazaar / URLhaus keyless export fallbacks
  - ENISA EUVD, Nuclei PoC index & PoC-in-GitHub enrichment
  - OSV.dev AI/ML & MCP ecosystem vulnerability feed
  - Live MX/SPF/DMARC Cloudflare DoH email authentication posture check
  - Google deps.dev package metadata & OpenSSF Scorecard lookup
  - Curated Cloud/Email/DFIR RSS feeds & domain routing
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, Tuple

from cti.cidr_index import build_benign_cidr_index_from_db
from cti.collectors import (
    EXTENDED_RSS_FEEDS,
    LAZY_RESEARCH_SOURCES,
    MultiSourceCollector,
    enrich_domain_email_auth,
)
from cti.database import CTIGraphDB
from cti.domains import INTEL_DOMAINS, TRUSTED_FEED_HOSTS, sync_domain_feeds, validate_trusted_feed_url
from cti.http_client import FetchResult
from cti.knowledge_base import (
    ETDA_THREAT_GROUPS_URL,
    MALPEDIA_GALAXY_URL,
    MITRE_ATTACK_ENTERPRISE_STIX_URL,
    sync_etda_threat_groups_online,
    sync_malpedia_online,
    sync_mitre_attack_stix_online,
)
from cti.supply_chain import query_deps_dev_package
from cti.threat_feeds import (
    AWS_IP_RANGES_URL,
    ENISA_EUVD_EXPLOITED_URL,
    EXTENDED_FEED_SOURCES,
    GCP_IP_RANGES_URL,
    MALWAREBAZAAR_RECENT_CSV_URL,
    MISP_WARNINGLIST_RAW_URL,
    NUCLEI_CVE_INDEX_URL,
    THREATFOX_RECENT_JSON_EXPORT_URL,
    URLHAUS_API_RECENT_URL,
    URLHAUS_RECENT_CSV_URL,
    URLHAUS_RECENT_JSON_URL,
    enrich_cve_weaponization_signals,
    sync_ai_ecosystem_osv_feed,
    sync_enisa_euvd_feed,
    sync_malwarebazaar_recent,
    sync_misp_warninglists_and_cloud_ranges,
    sync_nuclei_poc_index_feed,
    sync_threatfox_feed,
    sync_urlhaus_recent,
)
from cti.triage import triage_observables


class _FakeHttp:
    """Deterministic offline HTTP stub supporting exact URL or prefix routing."""

    def __init__(self, routes: Dict[str, Tuple[int, str]]) -> None:
        self.routes = routes
        self.calls: list[Tuple[str, str]] = []

    def record_source_sync_completed(self, source_id: str) -> None:
        return None

    def get_cached_or_fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Any = None,
        json_payload: Any = None,
        data_payload: Any = None,
        ttl_seconds: int = 3600,
        force_refresh: bool = False,
        source_id: Any = None,
        max_response_bytes: Any = None,
        **kwargs: Any,
    ) -> FetchResult:
        self.calls.append((method, url))
        if url in self.routes:
            st, body = self.routes[url]
            return FetchResult(status_code=st, text=body, from_cache=False)
        return FetchResult(status_code=404, text="", from_cache=False)


class TestIntelSourcesExpansion(unittest.TestCase):
    def test_01_baseline_sources_and_trusted_host_allowlist(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            CTIGraphDB(conn)
            base_cnt = conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0]
            self.assertEqual(int(base_cnt), 24)
        finally:
            conn.close()

        for sid in ("gcp-security-bulletins", "dfir-report-rss", "sublime-rss", "huntress-rss"):
            self.assertIn(sid, LAZY_RESEARCH_SOURCES)
            self.assertTrue(any(src_id == sid for src_id, _ in EXTENDED_RSS_FEEDS.values()))

        for _, (_, url) in EXTENDED_RSS_FEEDS.items():
            ok, err = validate_trusted_feed_url(url)
            self.assertTrue(ok, err)

        for sid in ("enisa-euvd", "poc-in-github", "cloud-provider-ip-ranges", "osv-ai-ecosystem", "deps-dev"):
            self.assertIn(sid, EXTENDED_FEED_SOURCES)
            ok, err = validate_trusted_feed_url(EXTENDED_FEED_SOURCES[sid][3])
            self.assertTrue(ok, err)

        for url in (
            MITRE_ATTACK_ENTERPRISE_STIX_URL,
            MALPEDIA_GALAXY_URL,
            ETDA_THREAT_GROUPS_URL,
            ENISA_EUVD_EXPLOITED_URL,
            AWS_IP_RANGES_URL,
            GCP_IP_RANGES_URL,
            THREATFOX_RECENT_JSON_EXPORT_URL,
            MALWAREBAZAAR_RECENT_CSV_URL,
            URLHAUS_API_RECENT_URL,
            "https://api.deps.dev/v3/systems/pypi/packages/requests",
        ):
            ok, err = validate_trusted_feed_url(url)
            self.assertTrue(ok, f"{url} rejected: {err}")

        self.assertIn("api.deps.dev", TRUSTED_FEED_HOSTS)
        self.assertIn("enisa-euvd", INTEL_DOMAINS["cve"]["primary_sources"])
        self.assertIn("osv-ai-ecosystem", INTEL_DOMAINS["ai"]["primary_sources"])

    def test_02_mitre_stix_malpedia_and_etda_relational_kb_sync(self) -> None:
        stix_bundle = {
            "type": "bundle",
            "objects": [
                {
                    "type": "intrusion-set",
                    "id": "intrusion-set--1111",
                    "name": "APT29",
                    "aliases": ["Midnight Blizzard", "NOBELIUM"],
                    "external_references": [{"source_name": "mitre-attack", "external_id": "G0016"}],
                },
                {
                    "type": "malware",
                    "id": "malware--2222",
                    "name": "SUNBURST",
                    "x_mitre_aliases": ["Solorigate"],
                    "external_references": [{"source_name": "mitre-attack", "external_id": "S0559"}],
                },
                {
                    "type": "attack-pattern",
                    "id": "attack-pattern--3333",
                    "name": "Valid Accounts",
                    "kill_chain_phases": [{"phase_name": "initial-access"}],
                    "external_references": [{"source_name": "mitre-attack", "external_id": "T1078"}],
                },
                {
                    "type": "campaign",
                    "id": "campaign--4444",
                    "name": "SolarWinds Compromise",
                    "aliases": ["C0024"],
                    "external_references": [{"source_name": "mitre-attack", "external_id": "C0024"}],
                },
                {
                    "type": "intrusion-set",
                    "id": "intrusion-set--dead",
                    "name": "DeprecatedGroup",
                    "x_mitre_deprecated": True,
                },
                {
                    "type": "relationship",
                    "relationship_type": "uses",
                    "source_ref": "intrusion-set--1111",
                    "target_ref": "malware--2222",
                },
                {
                    "type": "relationship",
                    "relationship_type": "uses",
                    "source_ref": "intrusion-set--1111",
                    "target_ref": "attack-pattern--3333",
                },
                {
                    "type": "relationship",
                    "relationship_type": "attributed-to",
                    "source_ref": "campaign--4444",
                    "target_ref": "intrusion-set--1111",
                },
            ],
        }
        malpedia_json = {
            "values": [
                {
                    "value": "Cobalt Strike",
                    "description": "Commercial adversary simulation framework abused by cybercrime and APTs.",
                    "meta": {
                        "synonyms": ["CobaltStrike"],
                        "attribution": ["APT29", "Wizard Spider"],
                        "refs": ["https://malpedia.caad.fkie.fraunhofer.de/details/win.cobalt_strike"],
                    },
                }
            ]
        }
        etda_json = {
            "values": [
                {
                    "actor": "Scattered Spider",
                    "names": [{"name": "UNC3944"}, {"name": "Octo Tempest"}],
                    "country": ["US"],
                    "motivation": ["Financial crime"],
                    "sectors": ["Telecom", "Technology"],
                    "tools": ["BlackCat", "Mimikatz"],
                }
            ]
        }

        http = _FakeHttp(
            {
                MITRE_ATTACK_ENTERPRISE_STIX_URL: (200, json.dumps(stix_bundle)),
                MALPEDIA_GALAXY_URL: (200, json.dumps(malpedia_json)),
                ETDA_THREAT_GROUPS_URL: (200, json.dumps(etda_json)),
            }
        )
        conn = sqlite3.connect(":memory:")
        try:
            db = CTIGraphDB(conn)
            m_counts, m_err = sync_mitre_attack_stix_online(db, http)  # type: ignore[arg-type]
            self.assertIsNone(m_err)
            self.assertEqual(m_counts["actors"], 1)
            self.assertEqual(m_counts["software"], 1)
            self.assertEqual(m_counts["techniques"], 1)
            self.assertEqual(m_counts["campaigns"], 1)
            self.assertEqual(m_counts["relationships"], 3)
            self.assertIsNone(db.find_entity("DeprecatedGroup"))

            mp_counts, mp_err = sync_malpedia_online(db, http)  # type: ignore[arg-type]
            self.assertIsNone(mp_err)
            self.assertEqual(mp_counts["families"], 1)
            self.assertEqual(mp_counts["relationships"], 2)

            et_counts, et_err = sync_etda_threat_groups_online(db, http)  # type: ignore[arg-type]
            self.assertIsNone(et_err)
            self.assertEqual(et_counts["actors"], 1)
            self.assertGreaterEqual(et_counts["relationships"], 2)
            self.assertIsNotNone(db.find_entity("Octo Tempest"))
        finally:
            conn.close()

    def test_03_misp_warninglists_cloud_ip_ranges_and_triage(self) -> None:
        cf_wl = {"name": "Cloudflare IP ranges", "list": ["104.16.0.0/12", "1.1.1.1"]}
        aws_ranges = {
            "prefixes": [
                {"ip_prefix": "52.94.76.0/22", "region": "us-east-1", "service": "EC2"}
            ],
            "ipv6_prefixes": [
                {"ipv6_prefix": "2600:1f18::/32", "region": "us-east-1", "service": "AMAZON"}
            ],
        }
        gcp_ranges = {
            "prefixes": [
                {"ipv4Prefix": "34.64.0.0/10", "service": "Google Cloud", "scope": "global"}
            ]
        }
        http = _FakeHttp(
            {
                MISP_WARNINGLIST_RAW_URL.format(list_name="cloudflare"): (200, json.dumps(cf_wl)),
                MISP_WARNINGLIST_RAW_URL.format(list_name="google"): (200, json.dumps({"name": "Google", "list": []})),
                MISP_WARNINGLIST_RAW_URL.format(list_name="public-dns-v4"): (200, json.dumps({"name": "Public DNS", "list": []})),
                MISP_WARNINGLIST_RAW_URL.format(list_name="googlebot"): (200, json.dumps({"name": "Googlebot", "list": []})),
                AWS_IP_RANGES_URL: (200, json.dumps(aws_ranges)),
                GCP_IP_RANGES_URL: (200, json.dumps(gcp_ranges)),
            }
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            conn = sqlite3.connect(Path(tmpdir) / "ranges.db")
            try:
                db = CTIGraphDB(conn)
                res = sync_misp_warninglists_and_cloud_ranges(db, http)  # type: ignore[arg-type]
                self.assertGreaterEqual(res["warninglist_cidrs"], 2)
                self.assertGreaterEqual(res["cloud_cidrs"], 3)

                b_idx = build_benign_cidr_index_from_db(db)
                hit = b_idx.lookup_best("52.94.77.10")
                self.assertIsNotNone(hit)
                self.assertEqual(hit["cidr"], "52.94.76.0/22")

                # Unmatched AWS IP becomes ALLOWLISTED with benign_provider_context
                triage_res = triage_observables(db, "Observed traffic to 52.94.77.10")
                finding = triage_res["findings"][0]
                self.assertEqual(finding["verdict"], "ALLOWLISTED")
                self.assertEqual(finding["benign_provider_context"]["provider"], "AWS")

                # If IP is also flagged by a C2 feed, keep malicious verdict AND attach cloud range context
                db.upsert_entity(
                    entity_type="indicator",
                    canonical_name="34.65.1.5",
                    sub_type="ipv4-addr",
                    source_id="abusech-feodo",
                    description="Compromised cloud VM hosting C2",
                )
                triage_both = triage_observables(db, "Alert on 34.65.1.5")
                f2 = triage_both["findings"][0]
                self.assertEqual(f2["verdict"], "HIGH")
                self.assertEqual(f2["benign_provider_context"]["provider"], "GCP")
                self.assertIn("Shared Provider Range: GCP", f2["rationale"])

                # HTTP 304 Not Modified across warninglists must not produce errors
                http_304 = _FakeHttp(
                    {
                        MISP_WARNINGLIST_RAW_URL.format(list_name="cloudflare"): (304, ""),
                        MISP_WARNINGLIST_RAW_URL.format(list_name="google"): (304, ""),
                        MISP_WARNINGLIST_RAW_URL.format(list_name="public-dns-v4"): (304, ""),
                        MISP_WARNINGLIST_RAW_URL.format(list_name="googlebot"): (304, ""),
                        AWS_IP_RANGES_URL: (304, ""),
                        GCP_IP_RANGES_URL: (304, ""),
                    }
                )
                res_304 = sync_misp_warninglists_and_cloud_ranges(db, http_304)  # type: ignore[arg-type]
                self.assertEqual(res_304["ingested"], 0)
                self.assertIsNone(res_304["error"])
                self.assertTrue(res_304.get("not_modified"))
            finally:
                conn.close()

    def test_04_threatfox_malwarebazaar_and_urlhaus_keyless_fallbacks(self) -> None:
        tf_api = {
            "query_status": "ok",
            "data": [
                {
                    "ioc": "198.51.100.44:443",
                    "ioc_type": "ip:port",
                    "malware_printable": "AsyncRAT",
                    "threat_type": "botnet_cc",
                    "tags": ["rat", "c2"],
                    "confidence_level": 90,
                    "first_seen": "2026-12-01 12:00:00",
                }
            ],
        }
        mb_csv = (
            "# MalwareBazaar recent samples\n"
            '"2026-12-01 10:00:00","' + ("a" * 64) + '","' + ("b" * 32) + '","' + ("c" * 40) + '","anon","dropper.exe","exe","application/x-dosexec","LummaStealer"\n'
        )
        uh_csv = (
            "# URLhaus recent\n"
            '999,2026-12-01 10:00:00,https://bad-payload.example/loader.bin,online,2026-12-01,malware_download,"LummaStealer,exe",https://urlhaus.abuse.ch/url/999/\n'
        )
        http = _FakeHttp(
            {
                "https://threatfox-api.abuse.ch/api/v1/": (200, json.dumps(tf_api)),
                "https://mb-api.abuse.ch/v2/files/exports/test-abusech-key/recent.csv": (200, mb_csv),
                URLHAUS_RECENT_JSON_URL: (401, "Unauthorized"),
                URLHAUS_RECENT_CSV_URL: (200, uh_csv),
            }
        )
        conn = sqlite3.connect(":memory:")
        try:
            db = CTIGraphDB(conn)
            # Without Auth-Key: ThreatFox & MalwareBazaar skip cleanly without failing
            import os as _os
            from unittest.mock import patch

            with patch.dict(_os.environ, {"ABUSECH_AUTH_KEY": "", "THREATFOX_API_KEY": "", "MALWAREBAZAAR_API_KEY": ""}, clear=False):
                tf_skip = sync_threatfox_feed(db, http)  # type: ignore[arg-type]
                self.assertEqual(tf_skip["status"], "SKIPPED")
                self.assertIsNone(tf_skip["error"])
                mb_skip = sync_malwarebazaar_recent(db, http)  # type: ignore[arg-type]
                self.assertEqual(mb_skip["status"], "SKIPPED")
                self.assertIsNone(mb_skip["error"])

                col = MultiSourceCollector(db, http)  # type: ignore[arg-type]
                c_added, c_err = col.sync_threatfox_recent()
                self.assertEqual(c_added, 0)
                self.assertIsNone(c_err)

            # With Auth-Key: both ingest indicators + link malware families
            tf_res = sync_threatfox_feed(db, http, auth_key="test-abusech-key")  # type: ignore[arg-type]
            self.assertEqual(tf_res["ingested"], 1)
            self.assertEqual(tf_res["linked_malware"], 1)

            mb_res = sync_malwarebazaar_recent(db, http, auth_key="test-abusech-key")  # type: ignore[arg-type]
            self.assertEqual(mb_res["ingested"], 1)
            self.assertEqual(mb_res["linked_malware"], 1)

            with patch.dict(_os.environ, {"ABUSECH_AUTH_KEY": "", "URLHAUS_AUTH_KEY": ""}, clear=False):
                uh_res = sync_urlhaus_recent(db, http)  # type: ignore[arg-type]
            self.assertEqual(uh_res["ingested"], 1)

            with patch.dict(_os.environ, {"ABUSECH_AUTH_KEY": "test-abusech-key"}, clear=False):
                col_auth = MultiSourceCollector(db, http)  # type: ignore[arg-type]
                c2_added, c2_err = col_auth.sync_threatfox_recent()
                self.assertIsNone(c2_err)
                self.assertGreaterEqual(c2_added, 0)

            self.assertIsNotNone(db.find_entity("LummaStealer"))
            self.assertIsNotNone(db.find_entity("AsyncRAT"))
        finally:
            conn.close()

    def test_05_enisa_euvd_nuclei_poc_and_poc_in_github(self) -> None:
        euvd_payload = {
            "items": [
                {
                    "id": "EUVD-2026-0001",
                    "aliases": "CVE-2026-99001\nGHSA-abcd-efgh-ijkl",
                    "description": "Actively exploited gateway pre-auth RCE.",
                    "baseScore": 8.1,
                    "baseScoreVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    "datePublished": "2026-12-01T00:00:00Z",
                }
            ]
        }
        nuclei_ndjson = json.dumps(
            {
                "ID": "CVE-2026-99001",
                "Info": {"Name": "Gateway Pre-Auth RCE Template", "Severity": "high"},
            }
        )
        poc_gh = [{"html_url": "https://github.com/example/CVE-2026-99001-poc"}]

        http = _FakeHttp(
            {
                ENISA_EUVD_EXPLOITED_URL: (200, json.dumps(euvd_payload)),
                NUCLEI_CVE_INDEX_URL: (200, nuclei_ndjson),
                "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/2026/CVE-2026-99001.json": (
                    200,
                    json.dumps(poc_gh),
                ),
            }
        )
        conn = sqlite3.connect(":memory:")
        try:
            db = CTIGraphDB(conn)
            euvd_res = sync_enisa_euvd_feed(db, http)  # type: ignore[arg-type]
            self.assertEqual(euvd_res["ingested"], 1)

            nuc_res = sync_nuclei_poc_index_feed(db, http)  # type: ignore[arg-type]
            self.assertEqual(nuc_res["enriched"], 1)

            notes: list[str] = []
            enrich_cve_weaponization_signals(db, http, "CVE-2026-99001", notes)  # type: ignore[arg-type]
            self.assertTrue(any("PoC-in-GitHub" in n for n in notes))

            ent = db.find_entity("CVE-2026-99001")
            self.assertIsNotNone(ent)
            attrs = json.loads(ent["attributes_json"])
            self.assertTrue(attrs.get("enisa_exploited"))
            self.assertTrue(attrs.get("nuclei_template_present"))
            self.assertEqual(attrs.get("poc_github_count"), 1)

            tri = triage_observables(db, "Investigating CVE-2026-99001")
            self.assertEqual(tri["findings"][0]["verdict"], "CRITICAL")
            self.assertIn("ENISA EUVD Exploited", tri["findings"][0]["rationale"])
        finally:
            conn.close()

    def test_06_ai_ecosystem_osv_and_deps_dev(self) -> None:
        osv_batch = {
            "results": [
                {
                    "vulns": [
                        {
                            "id": "GHSA-9999-8888-7777",
                            "aliases": ["CVE-2026-77123"],
                            "summary": "Prompt injection leading to RCE in langchain tool loader.",
                            "modified": "2026-12-02T00:00:00Z",
                        },
                        {
                            "id": "GHSA-no-cve-1111",
                            "aliases": [],
                            "summary": "GHSA-only advisory in langchain without CVE assignment.",
                            "modified": "2026-12-03T00:00:00Z",
                        },
                    ]
                }
            ]
        }
        deps_ver = {
            "advisoryKeys": [{"id": "GHSA-9999-8888-7777"}],
            "links": [{"label": "SOURCE_REPO", "url": "https://github.com/langchain-ai/langchain"}],
            "relatedProjects": [{"projectKey": {"id": "github.com/langchain-ai/langchain"}}],
        }
        deps_proj = {
            "starsCount": 95000,
            "scorecard": {"overallScore": 7.4},
        }
        http = _FakeHttp(
            {
                "https://api.osv.dev/v1/querybatch": (200, json.dumps(osv_batch)),
                "https://api.deps.dev/v3/systems/pypi/packages/langchain/versions/0.3.1": (
                    200,
                    json.dumps(deps_ver),
                ),
                "https://api.deps.dev/v3/projects/github.com%2Flangchain-ai%2Flangchain": (
                    200,
                    json.dumps(deps_proj),
                ),
            }
        )
        conn = sqlite3.connect(":memory:")
        try:
            db = CTIGraphDB(conn)
            osv_res = sync_ai_ecosystem_osv_feed(db, http)  # type: ignore[arg-type]
            self.assertEqual(osv_res["ingested"], 2)
            self.assertEqual(osv_res["linked"], 2)

            v_ent = db.find_entity("CVE-2026-77123")
            self.assertIsNotNone(v_ent)
            v_attrs = json.loads(v_ent["attributes_json"])
            self.assertEqual(v_attrs["primary_domain"], "ai")
            self.assertIn("ai", v_attrs["intel_domains"])

            ghsa_rep = db.find_entity("GHSA-no-cve-1111: langchain (PyPI)")
            self.assertIsNotNone(ghsa_rep)
            self.assertIsNone(db.find_entity("GHSA-no-cve-1111", entity_type="vulnerability"))

            dd = query_deps_dev_package(http, "PyPI", "langchain", "0.3.1")
            self.assertTrue(dd["found"])
            self.assertEqual(dd["source_repo"], "https://github.com/langchain-ai/langchain")
            self.assertEqual(dd["advisory_ids"], ["GHSA-9999-8888-7777"])
            self.assertEqual(dd["scorecard_score"], 7.4)
            self.assertEqual(dd["stars"], 95000)
        finally:
            conn.close()

    def test_07_email_auth_doh_and_domain_sync_routing(self) -> None:
        http_auth = _FakeHttp(
            {
                "https://cloudflare-dns.com/dns-query?name=spoofable.example&type=MX": (
                    200,
                    json.dumps({"Answer": [{"type": 15, "data": "10 mail.spoofable.example."}]}),
                ),
                "https://cloudflare-dns.com/dns-query?name=spoofable.example&type=TXT": (
                    200,
                    json.dumps({"Answer": [{"type": 16, "data": '"v=spf1 +all"'}]}),
                ),
                "https://cloudflare-dns.com/dns-query?name=_dmarc.spoofable.example&type=TXT": (
                    200,
                    json.dumps({"Answer": []}),
                ),
                "https://cloudflare-dns.com/dns-query?name=hardened.example&type=MX": (
                    200,
                    json.dumps({"Answer": [{"type": 15, "data": "10 mx.hardened.example."}]}),
                ),
                "https://cloudflare-dns.com/dns-query?name=hardened.example&type=TXT": (
                    200,
                    json.dumps({"Answer": [{"type": 16, "data": '"v=spf1 include:_spf.example -all"'}]}),
                ),
                "https://cloudflare-dns.com/dns-query?name=_dmarc.hardened.example&type=TXT": (
                    200,
                    json.dumps({"Answer": [{"type": 16, "data": '"v=DMARC1; p=reject; rua=mailto:sec@hardened.example"'}]}),
                ),
            }
        )
        weak = enrich_domain_email_auth(http_auth, "spoofable.example")  # type: ignore[arg-type]
        self.assertEqual(weak["spf_policy"], "pass_all")
        self.assertEqual(weak["dmarc_policy"], "missing")
        self.assertEqual(weak["email_spoofing_risk"], "HIGH")
        self.assertEqual(weak["mx_records"], ["mail.spoofable.example"])

        strong = enrich_domain_email_auth(http_auth, "hardened.example")  # type: ignore[arg-type]
        self.assertEqual(strong["spf_policy"], "hardfail")
        self.assertEqual(strong["dmarc_policy"], "reject")
        self.assertEqual(strong["email_spoofing_risk"], "LOW")

        # Verify domain sync routes curated RSS feeds (gcp, sublime, dfir, huntress)
        rss_xml = (
            '<?xml version="1.0"?><rss version="2.0"><channel><title>Feed</title>'
            "<item><title>BEC OAuth Alert</title><link>https://sublime.security/blog/1</link>"
            "<description>DMARC spoofing via M365 AiTM proxy.</description></item>"
            "</channel></rss>"
        )
        gcp_rss = (
            '<?xml version="1.0"?><rss version="2.0"><channel><title>GCP Bulletins</title>'
            "<item><title>GCP IAM Advisory</title><link>https://cloud.google.com/b/1</link>"
            "<description>CVE-2026-12345 GKE workload identity issue.</description></item>"
            "</channel></rss>"
        )
        routes = {url: (200, "<rss version='2.0'><channel></channel></rss>") for _, url in EXTENDED_RSS_FEEDS.values()}
        routes[EXTENDED_RSS_FEEDS["Sublime Security Research"][1]] = (200, rss_xml)
        routes[EXTENDED_RSS_FEEDS["Google Cloud Security Bulletins"][1]] = (200, gcp_rss)
        http_dom = _FakeHttp(routes)
        conn = sqlite3.connect(":memory:")
        try:
            db = CTIGraphDB(conn)
            sync_res = sync_domain_feeds(None, db, http_dom, domains=["email", "cloud"])  # type: ignore[arg-type]
            self.assertEqual(sync_res["domains"], ["email", "cloud"])
            self.assertIsNotNone(db.find_entity("BEC OAuth Alert"))
            self.assertIsNotNone(db.find_entity("GCP IAM Advisory"))
        finally:
            conn.close()

    def test_08_urlhaus_authenticated_api_csv_fallback_and_unauthenticated_skip(self) -> None:
        import os as _os
        from unittest.mock import patch

        secret_key = "test-urlhaus-secret-key"
        uh_api_payload = {
            "query_status": "ok",
            "urls": [
                {
                    "url": "https://payload.example.invalid/stage2.exe",
                    "url_status": "online",
                    "date_added": "2026-12-08 10:15:00",
                    "threat": "malware_download",
                    "tags": "Stealc,exe",
                    "urlhaus_reference": "https://urlhaus.abuse.ch/url/3001/",
                }
            ],
        }
        uh_auth_csv = (
            "# URLhaus authenticated recent\n"
            '3002,2026-12-08 11:00:00,https://backup.example.invalid/bin.dll,online,2026-12-08 11:05:00,malware_download,"Formbook,dll",\n'
        )
        auth_csv_url = f"https://urlhaus-api.abuse.ch/v2/files/exports/{secret_key}/recent.csv"

        # 1. Authenticated v1 REST API path + Auth-Key header + date_added + comma-separated tags
        http_api = _FakeHttp({URLHAUS_API_RECENT_URL: (200, json.dumps(uh_api_payload))})
        conn = sqlite3.connect(":memory:")
        try:
            db = CTIGraphDB(conn)
            with patch.dict(_os.environ, {"ABUSECH_AUTH_KEY": secret_key, "URLHAUS_AUTH_KEY": ""}, clear=False):
                res = sync_urlhaus_recent(db, http_api)  # type: ignore[arg-type]
            self.assertEqual(res["ingested"], 1)
            self.assertEqual(res["linked_malware"], 1)
            self.assertEqual(http_api.calls[0], ("GET", URLHAUS_API_RECENT_URL))

            url_ent = db.find_entity("https://payload.example.invalid/stage2.exe")
            self.assertIsNotNone(url_ent)
            self.assertIsNotNone(db.find_entity("payload.example.invalid"))
            self.assertIsNotNone(db.find_entity("Stealc"))

            # 2. Fallback to authenticated v2 CSV export when v1 returns non-200; secret must not leak into references
            http_csv = _FakeHttp(
                {
                    URLHAUS_API_RECENT_URL: (503, "Service Unavailable"),
                    auth_csv_url: (200, uh_auth_csv),
                }
            )
            res2 = sync_urlhaus_recent(db, http_csv, auth_key=secret_key)  # type: ignore[arg-type]
            self.assertEqual(res2["ingested"], 1)
            self.assertEqual(res2["linked_malware"], 1)
            csv_ent = db.find_entity("https://backup.example.invalid/bin.dll")
            self.assertIsNotNone(csv_ent)
            obs_row = conn.execute(
                "SELECT evidence_reference FROM entity_observations WHERE entity_id = ? AND source_id = 'abusech-urlhaus'",
                (csv_ent["id"],),
            ).fetchone()
            self.assertIsNotNone(obs_row)
            self.assertEqual(obs_row[0], "https://urlhaus.abuse.ch/")
            self.assertNotIn(secret_key, str(obs_row[0]))

            # 3. Unauthenticated retired 410 skips cleanly without error
            http_410 = _FakeHttp(
                {
                    URLHAUS_RECENT_JSON_URL: (410, "Gone"),
                    URLHAUS_RECENT_CSV_URL: (410, "Gone"),
                }
            )
            with patch.dict(_os.environ, {"ABUSECH_AUTH_KEY": "", "URLHAUS_AUTH_KEY": ""}, clear=False):
                res_skip = sync_urlhaus_recent(db, http_410)  # type: ignore[arg-type]
            self.assertEqual(res_skip["status"], "SKIPPED")
            self.assertTrue(res_skip["requires_auth_key"])
            self.assertIsNone(res_skip["error"])
        finally:
            conn.close()

    def test_09_render_dashboard_renders_all_seven_domains_from_graph(self) -> None:
        from rich.console import Console
        from cloud_sentinel import ThreatIntelDB, render_dashboard

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "multi_domain_dash.db"
            tdb = ThreatIntelDB(db_path)
            try:
                gdb = CTIGraphDB(tdb.conn)
                # Populate ONLY multi-domain graph entities (leave legacy articles/cves/indicators empty!)
                gdb.upsert_entity(
                    entity_type="report",
                    canonical_name="Sublime BEC OAuth Phishing Breakdown",
                    sub_type="research-report",
                    source_id="sublime-rss",
                    published_at="2026-12-08T10:00:00Z",
                    attributes={"url": "https://sublime.security/blog/oauth-bec", "intel_domains": ["email", "phishing"]},
                )
                gdb.upsert_entity(
                    entity_type="report",
                    canonical_name="SafeDep Malicious npm Package Campaign",
                    sub_type="malware-advisory",
                    source_id="safedep-rss",
                    published_at="2026-12-08T09:00:00Z",
                    attributes={"url": "https://safedep.io/npm-campaign", "intel_domains": ["supply-chain"]},
                )
                gdb.upsert_entity(
                    entity_type="report",
                    canonical_name="OWASP LLM Prompt Hijack Note",
                    sub_type="research-report",
                    source_id="owasp-genai-rss",
                    published_at="2026-12-08T08:00:00Z",
                    attributes={"url": "https://genai.owasp.org/llm-note", "intel_domains": ["ai"]},
                )
                gdb.upsert_entity(
                    entity_type="report",
                    canonical_name="GCP IAM Workload Identity Bulletin",
                    sub_type="research-report",
                    source_id="gcp-security-bulletins",
                    published_at="2026-12-08T07:00:00Z",
                    attributes={"url": "https://cloud.google.com/b/1", "intel_domains": ["cloud"]},
                )
                gdb.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name="CVE-2026-88001",
                    sub_type="cve",
                    source_id="enisa-euvd",
                    description="Critical zero-day exploited in edge VPN.",
                    attributes={
                        "in_cisa_kev": True,
                        "enisa_exploited": True,
                        "poc_available": True,
                        "cvss_v3_score": 9.8,
                        "epss_score": 0.91,
                        "intel_domains": ["cve"],
                    },
                )
                ind_id, _ = gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="203.0.113.77:443",
                    sub_type="ip:port",
                    source_id="abusech-threatfox",
                    description="ThreatFox botnet C2",
                    attributes={"malware_family": "Stealc", "intel_domains": ["network"]},
                )
                mw_id, _ = gdb.upsert_entity(
                    entity_type="malware",
                    canonical_name="Stealc",
                    sub_type="malware",
                    source_id="abusech-threatfox",
                    attributes={"intel_domains": ["network"]},
                )
                gdb.upsert_relationship(
                    source_id=ind_id,
                    relationship_type="INDICATES",
                    target_id=mw_id,
                    evidence_source_id="abusech-threatfox",
                    epistemic_claim="CONFIRMED",
                    evidence_snippet="ThreatFox C2 attribution to Stealc",
                    evidence_grade=5,
                )
                ap_id, _ = gdb.upsert_entity(
                    entity_type="attack-pattern",
                    canonical_name="T1078 - Valid Accounts",
                    sub_type="initial-access",
                    source_id="mitre-attack",
                    attributes={"mitre_id": "T1078", "tactics": ["initial-access"], "platforms": ["SaaS", "Cloud"]},
                )
                gdb.upsert_relationship(
                    source_id=mw_id,
                    relationship_type="USES_TECHNIQUE",
                    target_id=ap_id,
                    evidence_source_id="mitre-attack",
                    epistemic_claim="CONFIRMED",
                    evidence_snippet="Uses valid accounts",
                    evidence_grade=5,
                )

                rec_console = Console(record=True, width=140)
                render_dashboard(tdb, rec_console, limit=6)
                out_text = " ".join(rec_console.export_text().split())

                for dom_id in ("cve", "cloud", "email", "phishing", "network", "ai"):
                    self.assertIn(dom_id, out_text)
                self.assertIn("Supply Chain", out_text)
                self.assertIn("Sublime BEC OAuth Phishing Breakdown", out_text)
                self.assertIn("SafeDep Malicious npm Package Campaign", out_text)
                self.assertIn("OWASP LLM Prompt Hijack Note", out_text)
                self.assertIn("GCP IAM Workload Identity Bulletin", out_text)
                self.assertIn("CVE-2026-88001", out_text)
                self.assertIn("203.0.113.77:443", out_text)
                self.assertIn("Stealc", out_text)
                self.assertIn("T1078", out_text)
            finally:
                tdb.conn.close()

    def test_10_dashboard_domain_balancing_and_offline_run_guard(self) -> None:
        from unittest.mock import patch
        import cloud_sentinel
        from cti.domains import classify_intel_domains

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "balanced_dash.db"
            tdb = cloud_sentinel.ThreatIntelDB(db_path)
            try:
                gdb = CTIGraphDB(tdb.conn)
                # Flood recent supply-chain reports + recent network indicators
                for idx in range(10):
                    gdb.upsert_entity(
                        entity_type="report",
                        canonical_name=f"Supply Chain Advisory #{idx}",
                        sub_type="malware-advisory",
                        source_id="ghsa-malware",
                        published_at=f"2026-12-08T12:0{idx}:00Z",
                        attributes={"intel_domains": ["supply-chain"]},
                    )
                    gdb.upsert_entity(
                        entity_type="indicator",
                        canonical_name=f"198.51.100.{10 + idx}",
                        sub_type="ipv4-addr",
                        source_id="firehol-level1",
                        observed_at=f"2026-12-08T12:0{idx}:00Z",
                        attributes={"intel_domains": ["network"]},
                    )

                # Older reports in email, cloud, ai, phishing
                for title, sid, dom in (
                    ("Older Email BEC Report", "sublime-rss", "email"),
                    ("Older Cloud IAM Bulletin", "gcp-security-bulletins", "cloud"),
                    ("Older AI Prompt Advisory", "owasp-genai-rss", "ai"),
                    ("Older Phish AiTM Analysis", "proofpoint-rss", "phishing"),
                ):
                    gdb.upsert_entity(
                        entity_type="report",
                        canonical_name=title,
                        sub_type="research-report",
                        source_id=sid,
                        published_at="2026-12-01T09:00:00Z",
                        attributes={"intel_domains": [dom]},
                    )

                # Older high-signal indicators in phishing, ai, supply-chain
                for val, stype, sid, dom in (
                    ("https://login-phish.example.invalid/auth", "url", "openphish", "phishing"),
                    ("203.0.113.99:9001", "ip:port", "threatbook-artex", "ai"),
                    ("pypi:evil-loader", "package", "openssf-malicious-packages", "supply-chain"),
                ):
                    gdb.upsert_entity(
                        entity_type="indicator",
                        canonical_name=val,
                        sub_type=stype,
                        source_id=sid,
                        observed_at="2026-12-01T08:00:00Z",
                        attributes={"intel_domains": [dom]},
                    )

                reps = cloud_sentinel._query_graph_reports_for_dashboard(
                    tdb.conn, 6, classify_intel_domains
                )
                rep_doms = {d for r in reps for d in r["domains"]}
                self.assertTrue({"supply-chain", "email", "cloud", "ai", "phishing"}.issubset(rep_doms))

                inds = cloud_sentinel._query_graph_indicators_for_dashboard(
                    tdb.conn, 5, classify_intel_domains
                )
                ind_doms = {d for i in inds for d in i["domains"]}
                self.assertTrue({"network", "phishing", "ai", "supply-chain"}.issubset(ind_doms))

                # Offline `run` must NOT call sync_domain_feeds
                with patch("cti.domains.sync_domain_feeds") as sync_mock, patch(
                    "cloud_sentinel.render_dashboard"
                ):
                    rc = cloud_sentinel.main(["run", "--db", str(db_path), "--offline"])
                self.assertEqual(rc, 0)
                sync_mock.assert_not_called()
            finally:
                tdb.conn.close()

    def test_11_threatbook_artex_csai_opt_in_and_no_synthetic_mitre_edges(self) -> None:
        from unittest.mock import patch
        import cloud_sentinel
        from cti.collectors import migrate_legacy_tables_to_graph
        from cti.knowledge_base import seed_doctrinal_knowledge_base

        artex_url = "https://threatbook.io/hubfs/Feeds/ARTEX.txt"
        csai_url = "https://threatbook.io/hubfs/Feeds/CSAI.txt"
        http = _FakeHttp(
            {
                artex_url: (200, "# Last updated: 2026-12-08T10:00:00Z\n203.0.113.55:4444\n"),
                csai_url: (200, "# Last updated: 2026-12-08T10:00:00Z\n198.51.100.66:9001\n"),
            }
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "artex_optin.db"
            tdb = cloud_sentinel.ThreatIntelDB(db_path)
            try:
                gdb = CTIGraphDB(tdb.conn)
                seed_doctrinal_knowledge_base(gdb)
                col = MultiSourceCollector(gdb, http)  # type: ignore[arg-type]
                tb_res = col.sync_threatbook_agentic_feeds(sync_legacy_table=True)
                self.assertEqual(tb_res["total_new_indicators"], 2)

                # Legacy migration must also NOT create synthetic T1190/T1526 links from ThreatBook IPs
                migrate_legacy_tables_to_graph(tdb.conn, gdb)

                t_rows = gdb.conn.execute(
                    """
                    SELECT COUNT(*)
                    FROM relationships r
                    JOIN entities s ON s.id = r.source_id
                    WHERE r.relationship_type = 'USES_TECHNIQUE'
                      AND s.canonical_name IN ('203.0.113.55', '198.51.100.66')
                    """
                ).fetchone()[0]
                self.assertEqual(int(t_rows), 0)

                # `dashboard` must NOT auto-sync ThreatBook even when online; `ai-agents` DOES
                with patch("cloud_sentinel._sync_realtime_agentic_feeds_if_due") as tb_sync, patch(
                    "cloud_sentinel.render_dashboard"
                ):
                    rc_dash = cloud_sentinel.main(["--db", str(db_path), "dashboard"])
                    self.assertEqual(rc_dash, 0)
                    tb_sync.assert_not_called()

                    rc_ai = cloud_sentinel.main(["--db", str(db_path), "ai-agents"])
                    self.assertEqual(rc_ai, 0)
                    tb_sync.assert_called_once()
            finally:
                tdb.conn.close()

    def test_12_feed_hygiene_warninglist_and_canonical_subtypes(self) -> None:
        import cloud_sentinel
        from cti.correlator import IntelligenceCorrelator
        from cti.threat_feeds import link_advisory_observables

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "hygiene.db"
            tdb = cloud_sentinel.ThreatIntelDB(db_path)
            try:
                gdb = CTIGraphDB(tdb.conn)
                rep_id, _ = gdb.upsert_entity(
                    entity_type="report",
                    canonical_name="Malicious PyPI Supply-Chain Advisory",
                    sub_type="malware-advisory",
                    source_id="openssf-malicious-packages",
                    published_at="2026-12-08T12:00:00Z",
                    attributes={"intel_domains": ["supply-chain"]},
                )

                # Advisory contains Go/Python code tokens, vendor blog URLs, Groq API host, AND one real C2 + SHA-256
                real_sha = "a" * 64
                advisory_text = (
                    "The package invokes fmt.sprint and subprocess.popen, writes com.apimpact.sync.plist "
                    "and apimpact-sync.service, inspects reflect-metadata.git and preview.decode, queries "
                    "btreex.sql, and calls https://api.groq.com/openai/v1/chat/completions. "
                    "See https://www.aikido.dev/blog/sample-writeup and https://socket.dev/blog/sample-writeup "
                    "and https://bad-packages.kam193.eu/pypi/package/demo-pkg. "
                    f"Real payload drops binary {real_sha} and beacons to https://evil-c2-dropper.xyz/stage2."
                )
                linked = link_advisory_observables(
                    gdb,
                    report_id=rep_id,
                    text=advisory_text,
                    source_id="openssf-malicious-packages",
                    ref_url="https://github.com/ossf/malicious-packages/blob/main/demo.json",
                )
                self.assertEqual(linked, 2)

                inds = gdb.conn.execute(
                    "SELECT canonical_name, sub_type FROM entities WHERE entity_type = 'indicator'"
                ).fetchall()
                ind_map = {str(r["canonical_name"]): str(r["sub_type"]) for r in inds}
                self.assertIn(real_sha, ind_map)
                self.assertEqual(ind_map[real_sha], "file:sha256")
                self.assertIn("https://evil-c2-dropper.xyz/stage2", ind_map)
                for fp in (
                    "fmt.sprint",
                    "subprocess.popen",
                    "reflect-metadata.git",
                    "com.apimpact.sync.plist",
                    "apimpact-sync.service",
                    "preview.decode",
                    "btreex.sql",
                    "api.groq.com",
                    "https://www.aikido.dev/blog/sample-writeup",
                    "https://socket.dev/blog/sample-writeup",
                    "https://bad-packages.kam193.eu/pypi/package/demo-pkg",
                ):
                    self.assertNotIn(fp, ind_map)

                # Canonicalize indicator sub_type aliases on upsert_entity
                dom_id, _ = gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="alias-check-c2.example",
                    sub_type="domain",
                    source_id="abusech-threatfox",
                )
                h_id, _ = gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="b" * 64,
                    sub_type="sha256_hash",
                    source_id="abusech-bazaar",
                )
                h2_id, _ = gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="c" * 40,
                    sub_type="file-hash",
                    source_id="abusech-bazaar",
                )
                dom_row = gdb.conn.execute("SELECT sub_type FROM entities WHERE id = ?", (dom_id,)).fetchone()
                h_row = gdb.conn.execute("SELECT sub_type FROM entities WHERE id = ?", (h_id,)).fetchone()
                h2_row = gdb.conn.execute("SELECT sub_type FROM entities WHERE id = ?", (h2_id,)).fetchone()
                self.assertEqual(dom_row["sub_type"], "domain-name")
                self.assertEqual(h_row["sub_type"], "file:sha256")
                self.assertEqual(h2_row["sub_type"], "file:sha1")

                # Reconcile benign-provider CIDR onto active IPv4 indicator during correlation
                gdb.upsert_entity(
                    entity_type="infrastructure",
                    canonical_name="50.16.0.0/15",
                    sub_type="benign-provider-cidr",
                    source_id="cloud-provider-ip-ranges",
                    attributes={"provider": "AWS", "warninglist": "amazon-aws"},
                )
                aws_ip_id, _ = gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="50.16.16.211",
                    sub_type="ipv4-addr",
                    source_id="abusech-feodo",
                )
                mw_id, _ = gdb.upsert_entity(
                    entity_type="malware",
                    canonical_name="TestBotnet",
                    sub_type="malware",
                    source_id="abusech-feodo",
                )
                gdb.upsert_relationship(
                    source_id=aws_ip_id,
                    relationship_type="INDICATES",
                    target_id=mw_id,
                    evidence_source_id="abusech-feodo",
                    epistemic_claim="REPORTED",
                    evidence_snippet="Feodo links 50.16.16.211 to TestBotnet.",
                )

                corr_stats = IntelligenceCorrelator(gdb).run_all_correlations()
                self.assertGreaterEqual(corr_stats["warninglist_reconciled"], 1)
                self.assertGreaterEqual(corr_stats["conflicts_flagged"], 1)
                ip_row = gdb.conn.execute(
                    "SELECT warninglist_match FROM entities WHERE id = ?",
                    (aws_ip_id,),
                ).fetchone()
                self.assertIn("50.16.0.0/15", str(ip_row["warninglist_match"]))
            finally:
                tdb.conn.close()

    def test_13_circl_304_no_warning_and_dashboard_freshness(self) -> None:
        import cloud_sentinel
        from cti.cve_intel import CIRCL_RECENT_CVELISTV5_URL, CISA_KEV_URL, sync_live_cve_watch
        from cti.domains import classify_intel_domains

        cisa_sample = json.dumps({
            "vulnerabilities": [
                {
                    "cveID": "CVE-2026-99001",
                    "vendorProject": "Acme",
                    "product": "Edge",
                    "vulnerabilityName": "Acme Edge RCE",
                    "dateAdded": "2026-12-08",
                    "shortDescription": "Remote code execution.",
                    "requiredAction": "Patch immediately.",
                    "dueDate": "2026-12-22",
                    "knownRansomwareCampaignUse": "Unknown",
                }
            ]
        })
        http = _FakeHttp(
            {
                CISA_KEV_URL: (200, cisa_sample),
                CIRCL_RECENT_CVELISTV5_URL: (304, ""),
            }
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "circl_freshness.db"
            tdb = cloud_sentinel.ThreatIntelDB(db_path)
            try:
                gdb = CTIGraphDB(tdb.conn)
                res = sync_live_cve_watch(gdb, http, limit=10)
                self.assertFalse(
                    any("CIRCL CVE Record v5 returned HTTP 304" in w for w in res.get("warnings", []))
                )
                self.assertIn("CVE.org / CIRCL", res["activeSources"])

                # Old 2021 indicator re-seen during sync vs fresh 2026 indicator + warninglisted IP
                gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="203.0.113.10",
                    sub_type="ipv4-addr",
                    source_id="abusech-sslbl",
                    observed_at="2021-08-11T15:06:36Z",
                    attributes={"intel_domains": ["network"]},
                )
                gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="203.0.113.20",
                    sub_type="ipv4-addr",
                    source_id="abusech-threatfox",
                    observed_at="2026-12-08T22:00:00Z",
                    attributes={"intel_domains": ["network"]},
                )
                gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="8.8.8.8",
                    sub_type="ipv4-addr",
                    source_id="abusech-feodo",
                    observed_at="2026-12-08T23:00:00Z",
                    attributes={"intel_domains": ["network"]},
                )
                inds = cloud_sentinel._query_graph_indicators_for_dashboard(
                    tdb.conn, 10, classify_intel_domains
                )
                by_val = {i["value"]: i for i in inds}
                self.assertNotIn("8.8.8.8", by_val)
                self.assertIn("203.0.113.10", by_val)
                self.assertEqual(by_val["203.0.113.10"]["seen"], "2021-08-11")
                self.assertEqual(by_val["203.0.113.20"]["seen"], "2026-12-08")
                ordered_vals = [i["value"] for i in inds]
                self.assertLess(ordered_vals.index("203.0.113.20"), ordered_vals.index("203.0.113.10"))
            finally:
                tdb.conn.close()

    def test_14_additive_feeds_cert_pl_c2_fallback_enisa_critical_cloudflare_epss(self) -> None:
        from cti.collectors import FIRST_EPSS_URL
        from cti.threat_feeds import (
            C2_TRACKER_ALL_CSV_URL,
            C2_TRACKER_FRAMEWORK_TXT_URLS,
            CERT_PL_PHISHING_URL,
            CLOUDFLARE_IPV4_RANGES_URL,
            CLOUDFLARE_IPV6_RANGES_URL,
            ENISA_EUVD_CRITICAL_URL,
            OSV_AI_ECOSYSTEM_PACKAGES,
            sync_c2_framework_trackers,
            sync_cert_pl_phishing_feed,
        )

        # Validate trusted hosts for every new feed URL
        for u in (
            CERT_PL_PHISHING_URL,
            ENISA_EUVD_CRITICAL_URL,
            CLOUDFLARE_IPV4_RANGES_URL,
            CLOUDFLARE_IPV6_RANGES_URL,
            *(fw_url for _, fw_url in C2_TRACKER_FRAMEWORK_TXT_URLS),
        ):
            ok, err = validate_trusted_feed_url(u)
            self.assertTrue(ok, f"URL rejected: {u} ({err})")

        # OSV_AI_ECOSYSTEM_PACKAGES keeps original index 0 and includes modern agent/MCP packages
        self.assertEqual(OSV_AI_ECOSYSTEM_PACKAGES[0], ("PyPI", "langchain"))
        pkg_set = set(OSV_AI_ECOSYSTEM_PACKAGES)
        for expected_pkg in (("PyPI", "fastmcp"), ("PyPI", "crewai"), ("PyPI", "open-webui"), ("npm", "n8n")):
            self.assertIn(expected_pkg, pkg_set)

        cs_url = C2_TRACKER_FRAMEWORK_TXT_URLS[0][1]
        sliver_url = C2_TRACKER_FRAMEWORK_TXT_URLS[1][1]
        euvd_exp = {
            "items": [
                {
                    "id": "EUVD-2026-1001",
                    "aliases": "CVE-2026-88001",
                    "description": "Exploited flaw.",
                    "baseScore": 9.8,
                    "dateUpdated": "2026-12-08T10:00:00Z",
                }
            ]
        }
        euvd_crit = {
            "items": [
                {
                    "id": "EUVD-2026-1002",
                    "aliases": "CVE-2026-88002",
                    "description": "Critical non-KEV flaw.",
                    "baseScore": 9.1,
                    "dateUpdated": "2026-12-08T11:00:00Z",
                }
            ]
        }
        http = _FakeHttp(
            {
                CERT_PL_PHISHING_URL: (200, "# CERT Polska\ngoogle.com\nlogin-bank-verify.xyz\n"),
                C2_TRACKER_ALL_CSV_URL: (404, "Not Found"),
                cs_url: (200, "# Cobalt Strike C2\n198.51.100.71\n"),
                sliver_url: (200, "203.0.113.72\n"),
                ENISA_EUVD_EXPLOITED_URL: (200, json.dumps(euvd_exp)),
                ENISA_EUVD_CRITICAL_URL: (200, json.dumps(euvd_crit)),
                AWS_IP_RANGES_URL: (200, json.dumps({"prefixes": [{"ip_prefix": "52.95.0.0/16", "service": "AWS", "region": "us-east-1"}]})),
                GCP_IP_RANGES_URL: (200, json.dumps({"prefixes": [{"ipv4Prefix": "35.192.0.0/14", "service": "Google Cloud", "scope": "us-central1"}]})),
                CLOUDFLARE_IPV4_RANGES_URL: (200, "173.245.48.0/20\n"),
                CLOUDFLARE_IPV6_RANGES_URL: (200, "2400:cb00::/32\n"),
                FIRST_EPSS_URL.format(cves="CVE-2026-88002"): (
                    200,
                    json.dumps({"data": [{"cve": "CVE-2026-88002", "epss": "0.71234", "percentile": "0.985"}]}),
                ),
            }
        )
        http_304 = _FakeHttp({CERT_PL_PHISHING_URL: (304, "")})

        conn = sqlite3.connect(":memory:")
        try:
            db = CTIGraphDB(conn)

            # 1. cert-pl phishing feed + 304 check
            pl_res = sync_cert_pl_phishing_feed(db, http)  # type: ignore[arg-type]
            self.assertEqual(pl_res["ingested"], 1)
            self.assertIsNotNone(db.find_entity("login-bank-verify.xyz"))
            self.assertIsNone(db.find_entity("google.com"))
            pl_304 = sync_cert_pl_phishing_feed(db, http_304)  # type: ignore[arg-type]
            self.assertEqual(pl_304["status"], 304)
            self.assertTrue(pl_304.get("not_modified"))

            # 2. c2-trackers 404 fallback to per-framework .txt URLs
            c2_res = sync_c2_framework_trackers(db, http)  # type: ignore[arg-type]
            self.assertEqual(c2_res["ingested"], 2)
            self.assertEqual(c2_res["frameworks"].get("Cobalt Strike"), 1)
            self.assertEqual(c2_res["frameworks"].get("Sliver"), 1)

            # 3. ENISA EUVD exploited + critical
            euvd_res = sync_enisa_euvd_feed(db, http)  # type: ignore[arg-type]
            self.assertEqual(euvd_res["exploited_ingested"], 1)
            self.assertEqual(euvd_res["critical_ingested"], 1)
            e1_attrs = json.loads(db.find_entity("CVE-2026-88001")["attributes_json"])
            e2_attrs = json.loads(db.find_entity("CVE-2026-88002")["attributes_json"])
            self.assertTrue(e1_attrs.get("enisa_exploited"))
            self.assertTrue(e2_attrs.get("enisa_critical"))
            self.assertFalse(e2_attrs.get("enisa_exploited", False))

            # 4. Cloudflare IPv4/IPv6 ranges alongside AWS + GCP
            wl_res = sync_misp_warninglists_and_cloud_ranges(db, http)  # type: ignore[arg-type]
            self.assertGreaterEqual(wl_res["cloud_cidrs"], 4)
            idx = build_benign_cidr_index_from_db(db)
            cf_hit = idx.lookup_best("173.245.48.10")
            self.assertIsNotNone(cf_hit)
            self.assertEqual(cf_hit["cidr"], "173.245.48.0/20")

            # 5. Batch EPSS prioritizes CVEs without epss_score
            e1_attrs["epss_score"] = 0.5
            db.upsert_entity(entity_type="vulnerability", canonical_name="CVE-2026-88001", sub_type="cve", source_id="cisa-kev", attributes=e1_attrs)
            col = MultiSourceCollector(db, http)  # type: ignore[arg-type]
            ep_updated, ep_err = col.enrich_vulnerabilities_with_epss(max_cves=1)
            self.assertIsNone(ep_err)
            self.assertEqual(ep_updated, 1)
            e2_after = json.loads(db.find_entity("CVE-2026-88002")["attributes_json"])
            self.assertAlmostEqual(float(e2_after["epss_score"]), 0.71234, places=5)
        finally:
            conn.close()

    def test_15_curated_rss_ioc_extraction_and_fp_guards(self) -> None:
        from cti.threat_feeds import link_advisory_observables
        from cti.triage import extract_triage_observables

        # 1. Malformed bracketed IPv6 URLs and template URLs must not crash extraction
        obs_bad = extract_triage_observables(
            "See https://evil[something/path and https://<REDACTED>/r.js and https://%s/sso"
        )
        self.assertIsInstance(obs_bad, dict)
        self.assertEqual(obs_bad["url"], [])

        conn = sqlite3.connect(":memory:")
        try:
            db = CTIGraphDB(conn)
            rep_id, _ = gdb_id = db.upsert_entity(
                entity_type="report",
                canonical_name="Proofpoint BEC & Phishing Kit Analysis",
                sub_type="threat-research",
                source_id="proofpoint-rss",
                published_at="2026-12-08T12:00:00Z",
                attributes={"intel_domains": ["email", "phishing"]},
            )
            _ = gdb_id
            real_sha = "d" * 64
            prose = (
                "Attack observed from BEC.In target tenant.An organization! "
                "Template https://<REDACTED>/r.js and https://sts.windows.net/{tenant_id}/ "
                "affecting firmware 17.0.21.0 and version 6.3.0.1. "
                "Signature w32.9f1f11a708-100.sbx.tg on talosintelligence.com and slack.com and "
                "placeholder www.a.com or workers.dev or gmail.com. "
                "Real phishing domains: kenandy.shop, us968web-zoom.us, "
                "https://black-friday-angebote.yann-docs-0112600.workers.dev/login "
                f"from C2 108.61.163.187 dropping {real_sha}."
            )
            linked = link_advisory_observables(
                db,
                report_id=rep_id,
                text=prose,
                source_id="proofpoint-rss",
                ref_url="https://www.proofpoint.com/us/blog/threat-insight/sample",
                domains=("email", "phishing"),
                max_indicators=12,
            )
            self.assertEqual(linked, 5)

            inds = db.conn.execute(
                "SELECT id, canonical_name, sub_type, attributes_json FROM entities WHERE entity_type = 'indicator'"
            ).fetchall()
            ind_map = {str(r[1]): r for r in inds}
            for good in (
                "https://black-friday-angebote.yann-docs-0112600.workers.dev/login",
                "108.61.163.187",
                "kenandy.shop",
                "us968web-zoom.us",
                real_sha,
            ):
                self.assertIn(good, ind_map)
            for bad in (
                "bec.in",
                "tenant.an",
                "17.0.21.0",
                "6.3.0.1",
                "w32.9f1f11a708-100.sbx.tg",
                "talosintelligence.com",
                "slack.com",
                "gmail.com",
                "www.a.com",
                "workers.dev",
            ):
                self.assertNotIn(bad, ind_map)

            # Tagging uses email domain tag (`email-ioc`) instead of hardcoded supply-chain-ioc
            ken_tags_row = db.conn.execute(
                "SELECT tags_json FROM entity_observations WHERE entity_id = ?",
                (ind_map["kenandy.shop"][0],),
            ).fetchone()
            tags_loaded = json.loads(ken_tags_row[0])
            self.assertIn("email-ioc", tags_loaded)
            self.assertIn("domain:email", tags_loaded)
            self.assertNotIn("supply-chain-ioc", tags_loaded)

            # 2. RSS collector extracts from curated Proofpoint RSS, skips CISA ICS firmware versions
            pp_url = EXTENDED_RSS_FEEDS["Proofpoint Threat Insight"][1]
            cisa_url = EXTENDED_RSS_FEEDS["CISA Cybersecurity Advisories"][1]
            pp_xml = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Proofpoint</title>
  <item>
    <title>New AiTM Campaign Targets Finance</title>
    <link>https://www.proofpoint.com/us/blog/threat-insight/aitm</link>
    <pubDate>Tue, 08 Dec 2026 12:00:00 GMT</pubDate>
    <description>Threat actor hosted phishing kit at evil-aitm-login.cfd and C2 185.71.15.88.</description>
  </item>
</channel></rss>"""
            cisa_xml = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>CISA Advisories</title>
  <item>
    <title>ICSA-26-340-01 Vendor PLC</title>
    <link>https://www.cisa.gov/news-events/ics-advisories/icsa-26-340-01</link>
    <pubDate>Tue, 08 Dec 2026 12:00:00 GMT</pubDate>
    <description>Affected PLC controller evil-plc-only.xyz running firmware 185.71.15.99.</description>
  </item>
</channel></rss>"""
            http_rss = _FakeHttp({pp_url: (200, pp_xml), cisa_url: (200, cisa_xml)})
            col = MultiSourceCollector(db, http_rss)  # type: ignore[arg-type]
            new_reps, _ = col.sync_extended_research_feeds(only_sources=["proofpoint-rss", "cisa-advisories"])
            self.assertEqual(new_reps, 2)
            self.assertIsNotNone(db.find_entity("evil-aitm-login.cfd"))
            self.assertIsNotNone(db.find_entity("185.71.15.88"))
            self.assertIsNone(db.find_entity("evil-plc-only.xyz"))
            self.assertIsNone(db.find_entity("185.71.15.99"))
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
