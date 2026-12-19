"""
Unit & Integration Tests for myIntel-Ported CVE Record v5, Cloudflare Zero Wire,
CVSS Vector Attack-Surface Decoder, Deterministic Briefings & Separate CVE LLM Pipeline.
"""

from __future__ import annotations

import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import cloud_sentinel
from cti.cve_intel import (
    build_cve_briefing,
    extract_cve_v5_detail,
    extract_cve_v5_record,
    extract_cvss_from_metrics,
    extract_nvd_cve_record,
    fetch_cve_detail_record,
    list_local_cves,
    load_local_cve_detail,
    parse_cvss_vector,
    parse_zero_wire_feed_payload,
    sync_live_cve_watch,
    validate_zero_wire_feed_url,
)
from cti.daily_news import DailyNewsPublisher
from cti.database import CTIGraphDB
from cti.http_client import CachedHttpClient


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


class TestCveIntelZeroWire(unittest.TestCase):
    def _new_graph_db(self, tmpdir: str, name: str = "cve_test.db"):
        db_path = Path(tmpdir) / name
        base_db = cloud_sentinel.ThreatIntelDB(db_path=db_path)
        graph_db = CTIGraphDB(base_db.conn)
        return base_db, graph_db, db_path

    def test_01_zero_wire_ssrf_allowlist(self) -> None:
        self.assertIsNotNone(
            validate_zero_wire_feed_url("https://radar.cloudflare.com/security/zero-wire/rss")
        )
        self.assertIsNone(
            validate_zero_wire_feed_url("http://radar.cloudflare.com/security/zero-wire/rss")
        )
        self.assertIsNone(validate_zero_wire_feed_url("https://127.0.0.1/feed.json"))
        self.assertIsNone(validate_zero_wire_feed_url("https://evil.example/zero-wire.json"))
        self.assertIsNone(validate_zero_wire_feed_url("not-a-url"))
        self.assertIsNone(validate_zero_wire_feed_url(""))

    def test_02_cve_v5_record_and_full_detail_extraction(self) -> None:
        # Rejected records must return None
        self.assertIsNone(
            extract_cve_v5_record({"cveMetadata": {"cveId": "CVE-2026-0001", "state": "REJECTED"}})
        )

        rec = extract_cve_v5_record(
            {
                "cveMetadata": {
                    "cveId": "CVE-2026-140269",
                    "state": "PUBLISHED",
                    "datePublished": "2026-12-01T10:15:21.980Z",
                    "dateUpdated": "2026-12-01T10:15:21.980Z",
                },
                "containers": {
                    "cna": {
                        "title": "Vendor Product SQL Injection",
                        "descriptions": [
                            {"lang": "en", "value": "SQL injection allows remote attackers to read database rows."}
                        ],
                        "affected": [{"vendor": "Acme", "product": "Gateway"}],
                        "problemTypes": [{"descriptions": [{"cweId": "CWE-89"}]}],
                        "metrics": [{"cvssV4_0": {"version": "4.0", "baseScore": 9.3, "baseSeverity": "CRITICAL"}}],
                    }
                },
            }
        )
        self.assertIsNotNone(rec)
        self.assertEqual(rec["id"], "CVE-2026-140269")
        self.assertEqual(rec["severity"], "critical")
        self.assertEqual(rec["cvssScore"], 9.3)
        self.assertEqual(rec["vendor"], "Acme")
        self.assertEqual(rec["cwes"], ["CWE-89"])

        detail = extract_cve_v5_detail(
            {
                "cveMetadata": {
                    "cveId": "CVE-2026-125160",
                    "assignerShortName": "TYPO3",
                    "state": "PUBLISHED",
                    "datePublished": "2026-11-17T11:11:10.151Z",
                    "dateUpdated": "2026-12-01T04:55:55.872Z",
                },
                "containers": {
                    "cna": {
                        "title": "TYPO3 CMS - Information Disclosure in Form Framework",
                        "descriptions": [{"lang": "en", "value": "<p>Full technical explanation of the flaw.</p>"}],
                        "affected": [
                            {
                                "vendor": "TYPO3",
                                "product": "TYPO3 CMS",
                                "packageName": "typo3/cms-form",
                                "modules": ["Form Framework"],
                                "versions": [
                                    {"status": "affected", "version": "14.0.0", "lessThan": "14.3.12"},
                                    {"status": "affected", "version": "n/a", "lessThanOrEqual": "5.3"},
                                ],
                            }
                        ],
                        "problemTypes": [
                            {"descriptions": [{"cweId": "CWE-209", "description": "Error Message Disclosure"}]}
                        ],
                        "solutions": [{"lang": "en", "value": "Upgrade to 14.3.12 or later."}],
                        "workarounds": [{"lang": "en", "value": "Disable error stack traces in production."}],
                        "metrics": [
                            {
                                "cvssV3_1": {
                                    "version": "3.1",
                                    "baseScore": 7.5,
                                    "baseSeverity": "HIGH",
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                }
                            }
                        ],
                        "references": [
                            {"url": "https://typo3.org/security/advisory/typo3-core-sa-2026-001", "tags": ["vendor-advisory"]},
                            {"url": "javascript:alert(1)", "tags": ["malicious"]},
                        ],
                    },
                    "adp": [
                        {
                            "metrics": [
                                {
                                    "other": {
                                        "type": "ssvc",
                                        "content": {
                                            "options": [
                                                {"Exploitation": "active"},
                                                {"Automatable": "yes"},
                                                {"Technical Impact": "partial"},
                                            ]
                                        },
                                    }
                                }
                            ]
                        }
                    ],
                },
            }
        )
        self.assertIsNotNone(detail)
        self.assertEqual(detail["assigner"], "TYPO3")
        self.assertEqual(detail["fullDescription"], "Full technical explanation of the flaw.")
        self.assertEqual(detail["cvssVector"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
        self.assertEqual(detail["affected"][0]["versions"], [">= 14.0.0, < 14.3.12", "<= 5.3"])
        self.assertEqual(detail["solutions"], ["Upgrade to 14.3.12 or later."])
        self.assertEqual(detail["workarounds"], ["Disable error stack traces in production."])
        self.assertEqual(detail["ssvc"]["exploitation"], "active")
        self.assertEqual(len(detail["references"]), 1)
        self.assertEqual(detail["references"][0]["url"], "https://typo3.org/security/advisory/typo3-core-sa-2026-001")

    def test_03_nvd_v2_record_and_cvss_priority(self) -> None:
        rec = extract_nvd_cve_record(
            {
                "cve": {
                    "id": "CVE-2026-120747",
                    "published": "2026-11-24T00:17:27.637",
                    "lastModified": "2026-11-30T15:17:15.640",
                    "descriptions": [
                        {"lang": "en", "value": "Tanium addressed a command injection vulnerability in Comply."}
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {"type": "Primary", "cvssData": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL"}}
                        ]
                    },
                    "weaknesses": [
                        {"description": [{"lang": "en", "value": "CWE-78"}, {"lang": "en", "value": "NVD-CWE-noinfo"}]}
                    ],
                    "affected": [{"affectedData": [{"vendor": "Tanium", "product": "Comply"}]}],
                }
            }
        )
        self.assertIsNotNone(rec)
        self.assertEqual(rec["id"], "CVE-2026-120747")
        self.assertEqual(rec["title"], "Tanium Comply")
        self.assertEqual(rec["cvssScore"], 9.8)
        self.assertEqual(rec["severity"], "critical")
        self.assertEqual(rec["cwes"], ["CWE-78"])
        self.assertEqual(rec["zeroWireUrl"], "https://radar.cloudflare.com/zero-wire/cves/CVE-2026-120747")

        cvss = extract_cvss_from_metrics(
            {
                "cvssMetricV40": [{"type": "Primary", "cvssData": {"version": "4.0", "baseScore": 8.7, "baseSeverity": "HIGH"}}],
                "cvssMetricV31": [{"type": "Primary", "cvssData": {"version": "3.1", "baseScore": 7.2, "baseSeverity": "HIGH"}}],
            }
        )
        self.assertEqual(cvss["version"], "4.0")
        self.assertEqual(cvss["score"], 8.7)
        self.assertEqual(cvss["severity"], "high")
        self.assertEqual(extract_cvss_from_metrics(None)["severity"], "unknown")

    def test_04_zero_wire_json_feed_and_rss_xml_parsing(self) -> None:
        json_feed = json.dumps(
            {
                "version": "https://jsonfeed.org/version/1.1",
                "items": [
                    {
                        "id": "https://radar.cloudflare.com/zero-wire/cves/CVE-2026-55555",
                        "title": "CVE-2026-55555: Remote code execution in Gateway",
                        "summary": "<p>Unauthenticated RCE via header parsing.</p>",
                        "date_published": "2026-12-01T10:00:00Z",
                        "tags": ["critical"],
                    }
                ],
            }
        )
        parsed_json = parse_zero_wire_feed_payload(json_feed, "application/feed+json")
        self.assertEqual(len(parsed_json), 1)
        self.assertEqual(parsed_json[0]["id"], "CVE-2026-55555")
        self.assertEqual(parsed_json[0]["severity"], "critical")
        self.assertEqual(parsed_json[0]["description"], "Unauthenticated RCE via header parsing.")

        rss_xml = """<?xml version="1.0"?><rss><channel>
          <item>
            <title>CVE-2026-125160 — TYPO3 CMS Disclosure</title>
            <link>https://radar.cloudflare.com/zero-wire/cves/CVE-2026-125160</link>
            <description><![CDATA[<b>Active</b> exploitation observed.]]></description>
            <pubDate>Mon, 30 Nov 2026 12:00:00 GMT</pubDate>
          </item>
        </channel></rss>"""
        parsed_xml = parse_zero_wire_feed_payload(rss_xml, "application/rss+xml")
        self.assertEqual(len(parsed_xml), 1)
        self.assertEqual(parsed_xml[0]["id"], "CVE-2026-125160")
        self.assertEqual(parsed_xml[0]["description"], "Active exploitation observed.")

    def test_05_cvss_vector_decoder_and_executive_briefing_builder(self) -> None:
        traits = parse_cvss_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
        self.assertEqual(len(traits), 6)
        self.assertEqual(traits[0], {"code": "AV:N", "label": "Attack Vector", "value": "Network (Remote)", "tone": "danger"})
        self.assertEqual(traits[1], {"code": "PR:N", "label": "Privileges", "value": "None (Unauthenticated)", "tone": "danger"})
        self.assertEqual(traits[2], {"code": "UI:N", "label": "User Interaction", "value": "None (Zero-click)", "tone": "danger"})
        self.assertEqual(traits[4]["value"], "Changed (Escapes Boundary)")
        self.assertEqual(traits[5]["value"], "C: High · I: High · A: High")
        self.assertEqual(parse_cvss_vector(None), [])

        briefing = build_cve_briefing(
            {
                "id": "CVE-2026-125160",
                "title": "TYPO3 Authentication Bypass",
                "description": "Remote authentication bypass.",
                "severity": "critical",
                "cvssScore": 9.8,
                "cvssVersion": "3.1",
                "cvssVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "epssScore": 0.72,
                "epssPercentile": 0.96,
                "kev": True,
                "ransomware": True,
                "kevAction": "Apply vendor patch immediately.",
                "kevDueDate": "2026-12-10",
                "vendor": "TYPO3",
                "product": "CMS",
                "cwes": ["CWE-287"],
                "cweDetails": [{"id": "CWE-287", "description": "Improper Authentication"}],
                "affected": [{"vendor": "TYPO3", "product": "CMS", "versions": ["< 14.3.12"]}],
                "solutions": ["Upgrade to 14.3.12 or later."],
                "workarounds": [],
                "ssvc": {"exploitation": "active", "automatable": "yes", "technicalImpact": "total"},
            }
        )
        self.assertEqual(briefing["verdictLevel"], "critical")
        self.assertIn("Ransomware", briefing["verdictLabel"])
        self.assertIn("9.8", briefing["verdictSummary"])
        self.assertTrue(any("ransomware" in w.lower() for w in briefing["whyItMatters"]))
        self.assertTrue(any("remotely over the network" in w.lower() for w in briefing["whyItMatters"]))
        self.assertIn("Apply vendor patch immediately.", briefing["actionSteps"])
        self.assertIn("Upgrade to 14.3.12 or later.", briefing["actionSteps"])

    def test_06_live_cve_watch_sync_and_detail_hydration_to_sqlite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_db, gdb, _ = self._new_graph_db(tmp)
            try:
                # Default 24-source invariant before lazy CVE source registration
                self.assertEqual(gdb.conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0], 24)

                kev_payload = {
                    "vulnerabilities": [
                        {
                            "cveID": "CVE-2026-123890",
                            "vendorProject": "Broadcom",
                            "product": "VMware vCenter Server",
                            "vulnerabilityName": "vCenter SRP-6a Session Key Disclosure",
                            "dateAdded": "2026-11-28",
                            "shortDescription": "Unauthenticated SRP-6a session key disclosure over DCE/RPC.",
                            "requiredAction": "Apply Broadcom VMware patch immediately.",
                            "dueDate": "2026-12-15",
                            "knownRansomwareCampaignUse": "Known",
                        }
                    ]
                }
                circl_recent_payload = [
                    {
                        "cveMetadata": {
                            "cveId": "CVE-2026-123890",
                            "assignerShortName": "VMware",
                            "state": "PUBLISHED",
                            "datePublished": _utc_iso(3),
                        },
                        "containers": {
                            "cna": {
                                "title": "VMware vCenter SRP-6a Disclosure",
                                "descriptions": [{"lang": "en", "value": "Full CIRCL description of SRP-6a flaw."}],
                                "affected": [{"vendor": "Broadcom", "product": "vCenter Server", "versions": [{"status": "affected", "version": "8.0", "lessThan": "8.0 U3d"}]}],
                                "problemTypes": [{"descriptions": [{"cweId": "CWE-327", "description": "Broken Crypto"}]}],
                                "solutions": [{"lang": "en", "value": "Upgrade to vCenter Server 8.0 U3d."}],
                                "metrics": [{"cvssV3_1": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}],
                                "references": [{"url": "https://support.broadcom.com/vmsa-2026-001"}],
                            }
                        },
                    }
                ]
                zw_feed_payload = {
                    "version": "https://jsonfeed.org/version/1.1",
                    "items": [
                        {
                            "id": "https://radar.cloudflare.com/zero-wire/cves/CVE-2026-90909",
                            "title": "CVE-2026-90909 Zero-Day Edge Exploit",
                            "summary": "Cloudflare Zero Wire tracked exploitation.",
                            "date_published": _utc_iso(1),
                            "tags": ["high"],
                        }
                    ],
                }
                epss_payload = {
                    "data": [
                        {"cve": "CVE-2026-123890", "epss": "0.875", "percentile": "0.99"},
                        {"cve": "CVE-2026-90909", "epss": "0.42", "percentile": "0.91"},
                    ]
                }

                mock_http = MagicMock(spec=CachedHttpClient)

                def fake_get(url: str, **kwargs):
                    if "known_exploited_vulnerabilities" in url:
                        return (200, json.dumps(kev_payload), False)
                    if "vulnerability.circl.lu" in url or "cve.circl.lu/api/cve/CVE-2026-123890" in url:
                        payload = circl_recent_payload[0] if "cve.circl.lu" in url else circl_recent_payload
                        return (200, json.dumps(payload), False)
                    if "radar.cloudflare.com/security/zero-wire" in url:
                        return (200, json.dumps(zw_feed_payload), False)
                    if "api.first.org/data/v1/epss" in url:
                        return (200, json.dumps(epss_payload), False)
                    return (404, "{}", False)

                mock_http.get_cached_or_fetch.side_effect = fake_get

                snap = sync_live_cve_watch(
                    gdb,
                    mock_http,
                    zero_wire_url="https://radar.cloudflare.com/security/zero-wire/feed.json",
                )
                self.assertIn("CISA KEV", snap["activeSources"])
                self.assertIn("CVE.org / CIRCL", snap["activeSources"])
                self.assertIn("Zero Wire", snap["activeSources"])
                self.assertIn("FIRST EPSS", snap["activeSources"])
                self.assertEqual(snap["stats"]["total"], 2)

                # Hydrate single CVE detail & verify local persistence
                det = fetch_cve_detail_record(gdb, mock_http, "CVE-2026-123890")
                self.assertIsNotNone(det)
                self.assertEqual(det["cvssScore"], 9.8)
                self.assertEqual(det["epssScore"], 0.875)
                self.assertTrue(det["kev"])
                self.assertEqual(det["solutions"], ["Upgrade to vCenter Server 8.0 U3d."])
                self.assertEqual(det["cvssTraits"][0]["code"], "AV:N")

                local_det = load_local_cve_detail(gdb, "CVE-2026-123890")
                self.assertIsNotNone(local_det)
                self.assertEqual(local_det["cvssVector"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
                self.assertEqual(local_det["briefing"]["verdictLevel"], "critical")

                listed = list_local_cves(gdb, kev_only=True)
                self.assertEqual(listed[0]["id"], "CVE-2026-123890")
                self.assertEqual(len(gdb.conn.execute("PRAGMA foreign_key_check").fetchall()), 0)
            finally:
                base_db.close()

    def test_07_separate_cve_brief_and_daily_news_scope_cve_with_local_ollama(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_db, gdb, db_path = self._new_graph_db(tmp, "sep_cve.db")
            try:
                now_ts = _utc_iso(1)
                # Populate 1 research report AND 1 CVE entity so scope='cve' vs 'intel' separation is verified
                gdb.upsert_entity(
                    entity_type="report",
                    canonical_name="Unit 42 Tracks APT Cloud Lateral Movement",
                    source_id="unit42-rss",
                    observed_at=now_ts,
                    attributes={"url": "https://unit42.paloaltonetworks.com/cloud-lateral", "summary": "Cloud lateral movement research."},
                )
                gdb.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name="CVE-2026-44444",
                    source_id="circl-cve-v5",
                    observed_at=now_ts,
                    description="Critical pre-auth RCE in EdgeVPN Appliance.",
                    attributes={
                        "cve_title": "EdgeVPN Appliance Pre-Auth RCE",
                        "vendor": "EdgeSec",
                        "product": "EdgeVPN",
                        "severity": "critical",
                        "cvss_v3_score": 9.8,
                        "cvss_version": "3.1",
                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "epss_score": 0.88,
                        "in_cisa_kev": True,
                        "solutions": ["Upgrade EdgeVPN to 6.4.2."],
                    },
                )

                pub = DailyNewsPublisher(gdb)
                # Scope 'intel' sees ONLY the research report (not standalone CVE)
                res_intel = pub.run_daily_pipeline(
                    days=1,
                    scope="intel",
                    use_llm=False,
                    dry_run=True,
                    enrich_candidates=False,
                )
                self.assertEqual(res_intel["candidates_evaluated"], 1)
                self.assertIn("Unit 42", res_intel["headline"])

                # Scope 'cve' sees ONLY CVE-2026-44444 and uses dedicated CVE analyst LLM prompt
                prompts_seen = []

                def fake_post(url, **kwargs):
                    prompts_seen.append(kwargs["json"])
                    if len(prompts_seen) == 1:
                        return _fake_http_response(
                            200,
                            {
                                "message": {
                                    "content": json.dumps(
                                        {
                                            "lead_story_id": "cve_cve_2026_44444",
                                            "secondary_story_ids": [],
                                            "selection_rationale": "CVSS 9.8 CISA KEV pre-auth RCE in EdgeVPN.",
                                            "editorial_angle": "Emergency EdgeVPN patching advisory",
                                            "skipped_reasons": {},
                                        }
                                    )
                                }
                            },
                        )
                    return _fake_http_response(
                        200,
                        {
                            "message": {
                                "content": (
                                    "# CVE-2026-44444: EdgeVPN Appliance Pre-Auth RCE\n"
                                    "*PATCH IMMEDIATELY — Confirmed Active Exploitation (CISA KEV)*\n\n"
                                    "## What Happened\nCritical pre-auth RCE affecting EdgeSec EdgeVPN.\n\n"
                                    "## Attack Surface & Technical Breakdown\nCVSS 9.8 (AV:N/PR:N/UI:N), EPSS 88.0%.\n\n"
                                    "## Affected Software & Versions\nEdgeSec EdgeVPN.\n\n"
                                    "## Remediation & Defender Actions\nUpgrade EdgeVPN to 6.4.2.\n\n"
                                    "## Verified References\n- https://radar.cloudflare.com/zero-wire/cves/CVE-2026-44444"
                                )
                            }
                        },
                    )

                with patch("cti.llm_analyst.requests.post", side_effect=fake_post):
                    res_cve = pub.run_daily_pipeline(
                        days=1,
                        scope="cve",
                        use_llm=True,
                        llm_model="qwen3",
                        enrich_candidates=False,
                    )

                self.assertEqual(res_cve["status"], "PUBLISHED")
                self.assertEqual(res_cve["scope"], "cve")
                self.assertEqual(res_cve["candidates_evaluated"], 1)
                self.assertIn("CVE-2026-44444", res_cve["headline"])
                # Verify dedicated CVE analyst prompt carried CVSS traits & Zero Wire URL
                stage2_user = prompts_seen[1]["messages"][1]["content"]
                self.assertIn("Network (Remote)", stage2_user)
                self.assertIn("Upgrade EdgeVPN to 6.4.2.", stage2_user)
                self.assertIn("radar.cloudflare.com/zero-wire/cves/CVE-2026-44444", stage2_user)
            finally:
                base_db.close()

            # Verify CLI `cve-watch --offline` & `cve-brief CVE-2026-44444 --offline --llm-model qwen3`
            out_watch = Path(tmp) / "watch.json"
            out_brief = Path(tmp) / "brief.json"
            md_brief = Path(tmp) / "brief.md"

            rc_w = cloud_sentinel.main(
                ["cve-watch", "--db", str(db_path), "--offline", "--kev-only", "--output", str(out_watch)]
            )
            self.assertEqual(rc_w, 0)
            watch_data = json.loads(out_watch.read_text(encoding="utf-8"))
            self.assertEqual(watch_data[0]["id"], "CVE-2026-44444")

            with patch(
                "cti.llm_analyst.requests.post",
                return_value=_fake_http_response(
                    200,
                    {"message": {"content": "# CVE-2026-44444: EdgeVPN Brief\n\nPatch EdgeVPN 6.4.2 now."}},
                ),
            ):
                rc_b = cloud_sentinel.main(
                    [
                        "cve-brief",
                        "CVE-2026-44444",
                        "--db",
                        str(db_path),
                        "--offline",
                        "--llm-model",
                        "qwen3",
                        "--markdown",
                        str(md_brief),
                        "--output",
                        str(out_brief),
                    ]
                )
            self.assertEqual(rc_b, 0)
            self.assertTrue(md_brief.exists())
            saved_brief = json.loads(out_brief.read_text(encoding="utf-8"))
            self.assertEqual(saved_brief["briefing"]["verdictLevel"], "critical")
            self.assertEqual(saved_brief["llm_analysis"]["status"], "OK")


if __name__ == "__main__":
    unittest.main()
