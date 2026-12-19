"""
Wave 1 Analyst Workstation Verification Suite (`10/10` Workstation Capability)
===============================================================================
Covers:
  1. SQLite FTS5 full-text search index across canonical names, aliases, descriptions,
     hyphenated CVEs, and JSON attributes, plus `/api/search` & CLI `search`.
  2. Local Analyst Case & Investigation Notebook (`case create|list|show|pin|note|status|export`)
     + Markdown & STIX 2.1 exports + Web UI `/api/cases` GET/POST + foreign-key integrity.
  3. Organization Tech-Stack & PIR Profile (`profile set|show|import|clear`) automatically
     boosting & tagging `IMPACTS YOUR STACK` in `daily-news`, `cve_intel`, `triage`, and `sbom-scan`
     while remaining a 100% zero-op when unconfigured.
  4. Offline SemVer CVE Range Matching inside `sbom-scan` (local `vulnerability` entities +
     OpenVEX suppression) and Web UI `#authModal` Bearer login flow (zero Jinja `{{`/`}}`).
  5. Full 8-class Post-Generation LLM Claim Verifier (CVEs, GHSAs, MITRE ATT&CK/ATLAS,
     IPv4, IPv6, SHA-256/SHA-1/MD5, URLs, AWS ARNs) across all LLM workflows plus monotonic
     Subgraph Max-TLP Governance Airlocking across linked neighbors.
"""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, Tuple
from unittest.mock import patch

import cloud_sentinel
import horus_intel
from cti.cases import (
    add_case_note,
    create_case,
    export_case_markdown,
    export_case_stix,
    get_case,
    list_cases,
    pin_entity_to_case,
    update_case_status,
)
from cti.cve_intel import load_local_cve_detail
from cti.daily_news import collect_daily_news_candidates
from cti.database import CTIGraphDB
from cti.governance import compute_subgraph_max_governance, verify_llm_output_claims
from cti.llm_analyst import (
    draft_cve_analysis_with_llm,
    draft_news_article_with_llm,
    generate_llm_synthesis_detailed,
)
from cti.pir import clear_org_profile, load_org_profile, save_org_profile
from cti.search_index import fts5_search_entities, has_fts5_index, rebuild_fts5_index
from cti.supply_chain import scan_supply_chain_path
from cti.triage import triage_observables
from cti.web_ui import CloudSentinelUIServer


def _dispatch_http(
    srv: CloudSentinelUIServer,
    method: str,
    path: str,
    *,
    headers: Dict[str, str] | None = None,
    json_body: Dict[str, Any] | None = None,
) -> Tuple[int, Dict[str, str], str]:
    handler_cls = srv.create_handler()
    h = handler_cls.__new__(handler_cls)
    h.path = path
    raw = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
    req_hdrs = dict(headers or {})
    if json_body is not None and "Content-Length" not in req_hdrs:
        req_hdrs["Content-Length"] = str(len(raw))
    h.headers = req_hdrs
    h.rfile = io.BytesIO(raw)
    h.wfile = io.BytesIO()
    h.client_address = ("127.0.0.1", 55124)
    resp_meta: Dict[str, Any] = {"code": 0, "headers": {}}
    h.send_response = lambda code, msg=None: resp_meta.__setitem__("code", int(code))
    h.send_header = lambda k, v: resp_meta["headers"].__setitem__(k, v)
    h.end_headers = lambda: None
    if method.upper() == "GET":
        h.do_GET()
    else:
        h.do_POST()
    return resp_meta["code"], resp_meta["headers"], h.wfile.getvalue().decode("utf-8")


def _fake_http_response(status_code: int, payload: Dict[str, Any]):
    class _FakeResp:
        def __init__(self, code: int, body: Dict[str, Any]) -> None:
            self.status_code = code
            self._body = body
            self.text = json.dumps(body)

        def json(self) -> Dict[str, Any]:
            return self._body

    return _FakeResp(status_code, payload)


class TestWave1Workstation(unittest.TestCase):
    def _new_db(self, tmp: str, name: str = "wave1.db") -> Tuple[Any, CTIGraphDB, Path]:
        p = Path(tmp) / name
        base = cloud_sentinel.ThreatIntelDB(db_path=p)
        self.addCleanup(base.close)
        gdb = CTIGraphDB(base.conn)
        return base, gdb, p

    def test_01_fts5_search_index_and_api_search(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base, gdb, db_path = self._new_db(tmp, "fts5.db")
            try:
                self.assertTrue(has_fts5_index(gdb.conn))
                gdb.upsert_entity(
                    entity_type="threat-actor",
                    canonical_name="APT-Nebula",
                    display_name="Nebula Tempest",
                    aliases=["Storm-9911", "CosmicJaguar"],
                    description="Targets Kubernetes admission webhooks using custom IMDS credential harvesters.",
                    source_id="wiz-rss",
                    attributes={"primary_domain": "cloud", "intel_domains": ["cloud"]},
                )
                gdb.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name="CVE-2026-99991",
                    sub_type="cve",
                    description="Critical authentication bypass in Ingress-NGINX controller.",
                    source_id="cisa-kev",
                    attributes={
                        "cve_id": "CVE-2026-99991",
                        "vendor": "kubernetes",
                        "product": "ingress-nginx",
                        "primary_domain": "cve",
                        "intel_domains": ["cve", "cloud"],
                    },
                )
                base.conn.commit()

                # Match by alias
                alias_hits, alias_mode = fts5_search_entities(gdb.conn, "Storm-9911")
                self.assertEqual(alias_mode, "fts5")
                self.assertEqual(len(alias_hits), 1)
                self.assertEqual(alias_hits[0]["canonical_name"], "APT-Nebula")

                # Match hyphenated CVE token cleanly
                cve_hits, cve_mode = fts5_search_entities(gdb.conn, "CVE-2026-99991")
                self.assertEqual(cve_mode, "fts5")
                self.assertEqual(len(cve_hits), 1)
                self.assertEqual(cve_hits[0]["canonical_name"], "CVE-2026-99991")

                # Match description keyword
                desc_hits, _ = fts5_search_entities(gdb.conn, "webhooks")
                self.assertTrue(any(h["canonical_name"] == "APT-Nebula" for h in desc_hits))

                # Safe handling of quotes/punctuation (must not raise sqlite3.OperationalError)
                punct_hits, punct_mode = fts5_search_entities(gdb.conn, '"APT-Nebula" (webhooks)')
                self.assertEqual(punct_mode, "fts5")
                self.assertTrue(any(h["canonical_name"] == "APT-Nebula" for h in punct_hits))
                # Even invalid FTS boolean syntax must never raise OperationalError
                bad_syn_hits, _ = fts5_search_entities(gdb.conn, 'APT-"Nebula" (OR)')
                self.assertIsInstance(bad_syn_hits, list)

                # Rebuild helper re-indexes existing entities cleanly
                rebuilt = rebuild_fts5_index(gdb.conn)
                self.assertEqual(rebuilt, 2)

                # Simulate pre-existing DB with empty `entities_fts` -> auto-backfill on reopen
                with gdb.conn:
                    gdb.conn.execute("DROP TABLE entities_fts")
            finally:
                base.close()

            base_re, gdb_re, _ = self._new_db(tmp, "fts5.db")
            try:
                backfill_hits, backfill_mode = fts5_search_entities(gdb_re.conn, "Storm-9911")
                self.assertEqual(backfill_mode, "fts5")
                self.assertEqual(len(backfill_hits), 1)
            finally:
                base_re.close()

            # Verify Web UI `/api/search` uses FTS5
            srv = CloudSentinelUIServer(db_path, port=0)
            code, _, body = _dispatch_http(srv, "GET", "/api/search?q=CosmicJaguar")
            self.assertEqual(code, 200)
            payload = json.loads(body)
            self.assertEqual(payload["search_mode"], "fts5")
            self.assertEqual(len(payload["results"]), 1)
            self.assertEqual(payload["results"][0]["canonical_name"], "APT-Nebula")

            # Verify CLI `search --rebuild-index` and `search` exit cleanly under main()
            buf_rb = io.StringIO()
            with patch("sys.stdout", new=buf_rb):
                rc_rb = horus_intel.main(["--db", str(db_path), "--offline", "search", "--rebuild-index"])
            self.assertEqual(rc_rb, 0)
            self.assertIn('"REBUILT"', buf_rb.getvalue())
            self.assertIn('"indexed_entities": 2', buf_rb.getvalue())

            buf = io.StringIO()
            with patch("sys.stdout", new=buf):
                rc = cloud_sentinel.main(["--db", str(db_path), "--offline", "search", "CVE-2026-99991"])
            self.assertEqual(rc, 0)
            self.assertIn("CVE-2026-99991", buf.getvalue())

    def test_02_analyst_case_notebook_cli_api_and_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base, gdb, db_path = self._new_db(tmp, "cases.db")
            try:
                actor_id, _ = gdb.upsert_entity(
                    entity_type="threat-actor",
                    canonical_name="UNC-Lotus",
                    sub_type="intrusion-set",
                    source_id="mitre-attack",
                    attributes={"tlp": "TLP:AMBER"},
                )
                cve_id, _ = gdb.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name="CVE-2026-55555",
                    sub_type="cve",
                    source_id="cisa-kev",
                    attributes={"cvss_v3_score": 9.8, "in_cisa_kev": True},
                )
                gdb.upsert_relationship(
                    source_id=actor_id,
                    relationship_type="TARGETS",
                    target_id=cve_id,
                    evidence_source_id="mitre-attack",
                    epistemic_claim="CONFIRMED",
                    evidence_snippet="UNC-Lotus exploited CVE-2026-55555.",
                    evidence_grade=5,
                )
                base.conn.commit()

                created = create_case(
                    gdb.conn,
                    "UNC-Lotus Perimeter Intrusion",
                    severity="HIGH",
                    tlp="TLP:AMBER",
                    summary="Investigating perimeter exploit chain",
                )
                cid = created["id"]
                self.assertEqual(created["status"], "OPEN")

                pin_res = pin_entity_to_case(gdb, cid, "UNC-Lotus", note="Primary adversary cluster")
                self.assertTrue(pin_res["resolved_in_graph"])
                pin_entity_to_case(gdb, cid, "CVE-2026-55555", note="Initial access RCE")
                pin_entity_to_case(gdb, cid, "198.51.100.77", note="Raw egress IOC")

                add_case_note(gdb.conn, cid, "Isolated compromised gateway host", author="ir-lead")
                updated = update_case_status(gdb.conn, cid, "IN_PROGRESS")
                self.assertEqual(updated["status"], "IN_PROGRESS")

                cases = list_cases(gdb.conn, status="IN_PROGRESS")
                self.assertEqual(len(cases), 1)
                self.assertEqual(cases[0]["item_count"], 3)
                self.assertEqual(cases[0]["note_count"], 1)

                full_case = get_case(gdb, cid)
                self.assertIsNotNone(full_case)
                self.assertEqual(len(full_case["items"]), 3)
                self.assertIsNotNone(full_case["items"][0]["resolved_entity"])
                self.assertIsNone(full_case["items"][2]["resolved_entity"])

                md_report = export_case_markdown(gdb, cid)
                self.assertIn("UNC-Lotus Perimeter Intrusion", md_report)
                self.assertIn("CVE-2026-55555", md_report)
                self.assertIn("Isolated compromised gateway host", md_report)

                stix_bundle = export_case_stix(gdb, cid)
                self.assertEqual(stix_bundle["type"], "bundle")
                obj_types = {o["type"] for o in stix_bundle["objects"]}
                self.assertIn("threat-actor", obj_types)
                self.assertIn("vulnerability", obj_types)
                self.assertIn("relationship", obj_types)

                # Foreign-key integrity check
                fk_violations = gdb.conn.execute("PRAGMA foreign_key_check").fetchall()
                self.assertEqual(fk_violations, [])
            finally:
                base.close()

            # Web UI `/api/cases` GET & POST with analyst token
            srv = CloudSentinelUIServer(
                db_path,
                port=0,
                allow_writable=True,
                role_tokens={"tok-analyst": "analyst"},
            )
            code, _, body = _dispatch_http(
                srv,
                "POST",
                "/api/cases",
                headers={"Host": "127.0.0.1:8765", "Authorization": "Bearer tok-analyst"},
                json_body={"action": "create", "title": "API Case One", "severity": "CRITICAL", "tlp": "TLP:RED"},
            )
            self.assertEqual(code, 200)
            api_case_id = json.loads(body)["id"]

            code, _, body = _dispatch_http(
                srv,
                "POST",
                "/api/cases",
                headers={"Host": "127.0.0.1:8765", "Authorization": "Bearer tok-analyst"},
                json_body={"action": "note", "case_id": api_case_id, "content": "Triaged via Web UI"},
            )
            self.assertEqual(code, 200)

            code, _, body = _dispatch_http(
                srv,
                "GET",
                f"/api/cases/{api_case_id}",
                headers={"Host": "127.0.0.1:8765", "Authorization": "Bearer tok-analyst"},
            )
            self.assertEqual(code, 200)
            fetched = json.loads(body)
            self.assertEqual(fetched["title"], "API Case One")
            self.assertEqual(len(fetched["notes"]), 1)

            # CLI `horus-intel case export` writes Markdown & STIX cleanly
            out_md = Path(tmp) / "case_brief.md"
            out_stix = Path(tmp) / "case_bundle.json"
            with patch("sys.stdout", new=io.StringIO()):
                rc = horus_intel.main(
                    [
                        "--db",
                        str(db_path),
                        "--offline",
                        "case",
                        "export",
                        cid,
                        "--markdown",
                        str(out_md),
                        "--output",
                        str(out_stix),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(out_md.exists())
            self.assertTrue(out_stix.exists())
            self.assertEqual(json.loads(out_stix.read_text(encoding="utf-8"))["type"], "bundle")

    def test_03_org_pir_profile_boosts_news_cve_triage_and_sbom(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base, gdb, db_path = self._new_db(tmp, "pir.db")
            proj = Path(tmp) / "webapp"
            proj.mkdir()
            (proj / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")

            try:
                # Seed an unboosted recent CVE, a matching nginx/aws advisory, and a medium IOC on corp.example
                gdb.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name="CVE-2026-41001",
                    sub_type="cve",
                    source_id="nvd",
                    description="Critical nginx AWS ALB smuggling vulnerability affecting production gateways.",
                    attributes={
                        "cve_id": "CVE-2026-41001",
                        "vendor": "nginx",
                        "product": "nginx",
                        "cvss_v3_score": 8.2,
                        "severity": "HIGH",
                        "cloud_providers": ["aws"],
                        "published_at": "2026-12-06T12:00:00Z",
                    },
                )
                gdb.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name="CVE-2024-35195",
                    sub_type="cve",
                    source_id="osv-dev",
                    description="Requests Session cert verification issue fixed in 2.32.0.",
                    attributes={
                        "cve_id": "CVE-2024-35195",
                        "severity": "HIGH",
                        "osv_affected_packages": ["PyPI:requests"],
                        "osv_fixed_versions": ["2.32.0"],
                    },
                )
                # Medium-confidence domain matching crown_jewel_domains
                gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="login.corp.example",
                    sub_type="domain-name",
                    source_id="manual-intel",
                    description="Suspicious phishing lookalike targeting corp.example SSO.",
                )
                base.conn.commit()

                # Baseline with NO org profile: zero-op across all 4 workflows
                self.assertIsNone(load_org_profile(gdb.conn))
                news_base = collect_daily_news_candidates(gdb, days=30)
                self.assertFalse(news_base["org_profile_active"])
                base_scores = {
                    c["cves"][0]: c["editorial_score"]
                    for c in news_base["candidates"]
                    if c.get("cves")
                }
                self.assertIn("CVE-2026-41001", base_scores)

                cve_base = load_local_cve_detail(gdb, "CVE-2026-41001")
                self.assertIsNotNone(cve_base)
                self.assertFalse(cve_base.get("impacts_org_stack", False))

                triage_base = triage_observables(gdb, "Alert on login.corp.example", include_private=True)
                self.assertEqual(triage_base["findings"][0]["verdict"], "MEDIUM")
                self.assertNotIn("stack_impact", triage_base["findings"][0])

                sbom_base = scan_supply_chain_path(gdb, proj, offline=True)
                self.assertEqual(sbom_base["org_stack_impact_count"], 0)
            finally:
                base.close()

            # Configure PIR via CLI `profile set`
            with patch("sys.stdout", new=io.StringIO()):
                rc = cloud_sentinel.main(
                    [
                        "--db",
                        str(db_path),
                        "--offline",
                        "profile",
                        "set",
                        "--org",
                        "Acme Defense",
                        "--sector",
                        "finance",
                        "--stack",
                        "nginx",
                        "--pir-packages",
                        "requests",
                        "--pir-domains",
                        "corp.example",
                        "--cloud-providers",
                        "aws",
                    ]
                )
            self.assertEqual(rc, 0)

            base2 = cloud_sentinel.ThreatIntelDB(db_path=db_path)
            gdb2 = CTIGraphDB(base2.conn)
            try:
                news_pir = collect_daily_news_candidates(gdb2, days=30)
                self.assertTrue(news_pir["org_profile_active"])
                pir_cand = next(
                    c for c in news_pir["candidates"] if "CVE-2026-41001" in (c.get("cves") or [])
                )
                self.assertTrue(pir_cand.get("impacts_org_stack"))
                self.assertGreater(pir_cand["editorial_score"], base_scores["CVE-2026-41001"])

                cve_pir = load_local_cve_detail(gdb2, "CVE-2026-41001")
                self.assertTrue(cve_pir.get("impacts_org_stack"))
                self.assertTrue(cve_pir["briefing"].get("impacts_org_stack"))

                triage_pir = triage_observables(gdb2, "Alert on login.corp.example", include_private=True)
                self.assertEqual(triage_pir["findings"][0]["verdict"], "HIGH")
                self.assertTrue(triage_pir["findings"][0]["stack_impact"]["matched"])
                self.assertIn("IMPACTS YOUR STACK", triage_pir["findings"][0]["rationale"])

                sbom_pir = scan_supply_chain_path(gdb2, proj, offline=True)
                self.assertGreaterEqual(sbom_pir["org_stack_impact_count"], 1)
                self.assertTrue(sbom_pir["findings"][0].get("impacts_org_stack"))

                # Clear & JSON import round-trip
                self.assertTrue(clear_org_profile(gdb2.conn))
                self.assertIsNone(load_org_profile(gdb2.conn))
                saved = save_org_profile(gdb2.conn, {"organization": "Beta", "tech_stack": ["redis"]})
                self.assertEqual(saved["organization"], "Beta")
            finally:
                base2.close()

    def test_04_offline_semver_cve_matching_and_browser_auth_modal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base, gdb, _ = self._new_db(tmp, "semver.db")
            proj = Path(tmp) / "svc"
            proj.mkdir()
            req_path = proj / "requirements.txt"
            req_path.write_text("requests==2.31.0\n", encoding="utf-8")
            try:
                gdb.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name="CVE-2024-35195",
                    sub_type="cve",
                    source_id="osv-dev",
                    description="Requests Proxy-Authorization header leak / TLS verify bypass before 2.32.0.",
                    attributes={
                        "cve_id": "CVE-2024-35195",
                        "severity": "MEDIUM",
                        "osv_affected_packages": ["PyPI:requests"],
                        "osv_fixed_versions": ["2.32.0"],
                    },
                )
                base.conn.commit()

                # Vulnerable version 2.31.0 < fixed 2.32.0 -> flagged offline!
                res_vuln = scan_supply_chain_path(gdb, proj, offline=True)
                self.assertEqual(res_vuln["vulnerabilities_matched"], 1)
                self.assertEqual(res_vuln["findings"][0]["advisory_id"], "CVE-2024-35195")
                self.assertEqual(res_vuln["findings"][0]["source"], "local-cve-semver")

                # Patched version 2.32.1 >= 2.32.0 -> clean!
                req_path.write_text("requests==2.32.1\n", encoding="utf-8")
                res_clean = scan_supply_chain_path(gdb, proj, offline=True)
                self.assertEqual(res_clean["vulnerabilities_matched"], 0)

                # Vulnerable version suppressed by OpenVEX document
                req_path.write_text("requests==2.31.0\n", encoding="utf-8")
                vex_file = Path(tmp) / "policy.openvex.json"
                vex_file.write_text(
                    json.dumps(
                        {
                            "statements": [
                                {
                                    "vulnerability": {"name": "CVE-2024-35195"},
                                    "status": "not_affected",
                                    "products": [{"@id": "pkg:pypi/requests@2.31.0"}],
                                }
                            ]
                        }
                    ),
                    encoding="utf-8",
                )
                res_vex = scan_supply_chain_path(gdb, proj, offline=True, vex_path=vex_file)
                self.assertEqual(res_vex["vulnerabilities_matched"], 0)
                self.assertEqual(res_vex["vex_suppressed_count"], 1)

                # Offline NVD 2.0 CPE configuration range matching (`versionStartIncluding` .. `versionEndExcluding`)
                gdb.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name="CVE-2025-50181",
                    sub_type="cve",
                    source_id="nvd",
                    description="urllib3 redirect handling flaw in 2.0.0 through < 2.4.5.",
                    attributes={
                        "cve_id": "CVE-2025-50181",
                        "severity": "HIGH",
                        "configurations": [
                            {
                                "nodes": [
                                    {
                                        "cpeMatch": [
                                            {
                                                "vulnerable": True,
                                                "criteria": "cpe:2.3:a:urllib3:urllib3:*:*:*:*:*:*:*:*",
                                                "versionStartIncluding": "2.0.0",
                                                "versionEndExcluding": "2.4.5",
                                            }
                                        ]
                                    }
                                ]
                            }
                        ],
                    },
                )
                base.conn.commit()
                req_path.write_text("urllib3==2.2.0\n", encoding="utf-8")
                res_cpe_hit = scan_supply_chain_path(gdb, proj, offline=True)
                self.assertEqual(res_cpe_hit["vulnerabilities_matched"], 1)
                self.assertEqual(res_cpe_hit["findings"][0]["advisory_id"], "CVE-2025-50181")

                req_path.write_text("urllib3==2.4.5\n", encoding="utf-8")
                self.assertEqual(scan_supply_chain_path(gdb, proj, offline=True)["vulnerabilities_matched"], 0)

                req_path.write_text("urllib3==1.26.0\n", encoding="utf-8")
                self.assertEqual(scan_supply_chain_path(gdb, proj, offline=True)["vulnerabilities_matched"], 0)
            finally:
                base.close()

        # Verify workspace.html Auth Modal, Live Search Dropdown, Cases Tab & zero raw Jinja delimiters
        tpl_path = Path(__file__).resolve().parent / "cti" / "templates" / "workspace.html"
        html = tpl_path.read_text(encoding="utf-8")
        self.assertIn('id="authModal"', html)
        self.assertIn('id="searchResults"', html)
        self.assertIn("/api/search", html)
        self.assertIn('data-tab="cases"', html)
        self.assertIn("/api/cases", html)
        self.assertIn("renderCases", html)
        self.assertIn("pinEntityFromInspector", html)
        self.assertIn("horus_api_token", html)
        self.assertIn("Authorization", html)
        self.assertIn("Bearer", html)
        self.assertIn("apiFetch", html)
        self.assertNotIn("{{", html)
        self.assertNotIn("}}", html)

    def test_05_full_llm_claim_verifier_and_subgraph_max_tlp(self) -> None:
        source_dossier = json.dumps(
            {
                "cve": "CVE-2026-7777",
                "ghsa": "GHSA-2345-6789-cfgh",
                "technique": "T1059.001",
                "ip4": "198.51.100.42",
                "ip6": "2001:db8::42",
                "sha256": "a" * 63 + "1",
                "sha1": "b" * 39 + "2",
                "md5": "c" * 31 + "3",
                "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-7777",
                "arn": "arn:aws:iam::123456789012:role/AdminRole",
            }
        )
        # Valid response mentioning all grounded identifiers + normal timestamp 14:30:00
        grounded_out = (
            "At 14:30:00 UTC, CVE-2026-7777 (GHSA-2345-6789-cfgh) mapped to T1059.001 "
            f"used C2 198.51.100.42 and [2001:db8:0:0::42], sha256 {'a' * 63}1, "
            f"sha1 {'b' * 39}2, md5 {'c' * 31}3, role arn:aws:iam::123456789012:role/AdminRole "
            "(see https://nvd.nist.gov/vuln/detail/CVE-2026-7777)."
        )
        ok_res = verify_llm_output_claims(grounded_out, source_dossier)
        self.assertTrue(ok_res["is_valid"], ok_res)

        # Fabricated identifiers across every added class must be rejected
        bad_cases = [
            "Exploits GHSA-9999-cfgh-jmpq in dependency.",
            "C2 beacon over IPv6 2001:db8::dead:beef.",
            f"Dropped payload md5 {'d' * 31}9 on host.",
            f"Compiled binary sha1 {'e' * 39}8.",
            "Exfiltrated via https://attacker.evil.example/c2.txt",
            "Assumed role arn:aws:iam::999999999999:role/Backdoor.",
        ]
        for bad in bad_cases:
            chk = verify_llm_output_claims(bad, source_dossier)
            self.assertFalse(chk["is_valid"], f"Expected rejection for: {bad}")
            self.assertTrue(chk["unverified_claims"])

        # Post-gen claim verifier enforced in draft_news_article_with_llm & draft_cve_analysis_with_llm
        lead_story = {
            "title": "Nginx KEV Advisory",
            "cves": ["CVE-2026-7777"],
            "entities": ["CVE-2026-7777"],
            "vendor": "nginx",
            "product": "nginx",
            "source_urls": ["https://nvd.nist.gov/vuln/detail/CVE-2026-7777"],
            "summary": "Critical advisory for nginx.",
        }
        with patch.dict(os.environ, {"GEMINI_API_KEY": "gem-test"}, clear=False):
            with patch(
                "cti.llm_analyst.requests.post",
                return_value=_fake_http_response(
                    200,
                    {
                        "candidates": [
                            {
                                "content": {
                                    "parts": [
                                        {
                                            "text": (
                                                "# Nginx KEV Advisory\n"
                                                "Exploit details at https://hallucinated.evil.example/poc"
                                            )
                                        }
                                    ]
                                }
                            }
                        ]
                    },
                ),
            ):
                bad_news = draft_news_article_with_llm(lead_story, provider="gemini")
                self.assertEqual(bad_news["status"], "ERROR")
                self.assertIn("Rejected unverified LLM claims", bad_news["error"])

                bad_cve = draft_cve_analysis_with_llm(
                    {"id": "CVE-2026-7777", "title": "Nginx Flaw", "vendor": "nginx", "product": "nginx"},
                    {"headline": "Nginx Flaw"},
                    provider="gemini",
                )
                self.assertEqual(bad_cve["status"], "ERROR")
                self.assertIn("Rejected unverified LLM claims", bad_cve["error"])

        # Subgraph Max-TLP monotonicity: primary entity TLP:CLEAR, neighbor TLP:RED -> external LLM blocked
        tlp_payload = {
            "2_entity_profile": {"canonical_name": "APT-Clear", "tlp": "TLP:CLEAR"},
            "3_associated_threat_actors": [
                {
                    "canonical_name": "Partner-Restricted-Cluster",
                    "entity_type": "threat-actor",
                    "attributes": {"tlp": "TLP:RED"},
                }
            ],
        }
        self.assertEqual(compute_subgraph_max_governance(tlp_payload)["tlp"], "TLP:RED")
        with patch.dict(os.environ, {"GEMINI_API_KEY": "gem-test"}, clear=False):
            with patch("cti.llm_analyst.requests.post", side_effect=AssertionError("Must not call external LLM")):
                blocked = generate_llm_synthesis_detailed(tlp_payload, provider="gemini")
        self.assertEqual(blocked["status"], "ERROR")
        self.assertIn("TLP:RED", blocked["error"])

    def test_07_cli_subparsers_clean_help_and_flag_precedence(self) -> None:
        import contextlib

        # 1. Root `-h` does not dump 60+ unrelated flags or legacy db-* clutter
        root_buf = io.StringIO()
        with contextlib.redirect_stdout(root_buf):
            with self.assertRaises(SystemExit) as cm:
                cloud_sentinel.parse_args(["-h"])
        self.assertEqual(cm.exception.code, 0)
        root_help = root_buf.getvalue()
        for unexpected in ("--pir-asns", "--alert-secret", "--vex", "db-hygiene", "db-prune", "db-backup", "--history-days"):
            self.assertNotIn(unexpected, root_help)
        for expected in ("analyze", "investigate", "triage", "sbom-scan", "case", "profile", "db"):
            self.assertIn(expected, root_help)

        # 2. Subcommand help shows only scoped flags
        db_buf = io.StringIO()
        with contextlib.redirect_stdout(db_buf):
            with self.assertRaises(SystemExit) as cm_db:
                cloud_sentinel.parse_args(["db", "-h"])
        self.assertEqual(cm_db.exception.code, 0)
        db_help = db_buf.getvalue()
        self.assertIn("--repair", db_help)
        self.assertIn("--bulk-ioc-days", db_help)
        self.assertNotIn("--yara", db_help)

        # 3. Pre-command & post-command global flags both preserve --db and --offline
        a_pre = cloud_sentinel.parse_args(["--db", "/tmp/custom.db", "--offline", "export", "--domain", "supply-chain"])
        self.assertEqual(a_pre.db, Path("/tmp/custom.db"))
        self.assertTrue(a_pre.offline)
        self.assertEqual(a_pre.action, "export")
        self.assertEqual(a_pre.domain, "supply-chain")

        a_post = cloud_sentinel.parse_args(["analyze", "all", "--db", "/tmp/post.db", "--offline"])
        self.assertEqual(a_post.db, Path("/tmp/post.db"))
        self.assertTrue(a_post.offline)
        self.assertEqual(a_post.action, "analyze")
        self.assertEqual(a_post.target, "all")

        # 4. Bare invocation defaults to `run`; hidden aliases still parse cleanly
        a_bare = cloud_sentinel.parse_args(["--offline"])
        self.assertEqual(a_bare.action, "run")
        self.assertTrue(a_bare.offline)

        a_alias = cloud_sentinel.parse_args(["--db", "/tmp/a.db", "db-prune", "--dry-run"])
        self.assertEqual(a_alias.action, "db-prune")
        self.assertTrue(a_alias.dry_run)
        self.assertEqual(a_alias.db, Path("/tmp/a.db"))

        # 5. Restored subcommand flags (analyze/dashboard --llm, daily-news/cve-watch --url, cve-brief --refresh-feeds, case --limit)
        a_an = cloud_sentinel.parse_args(
            ["--offline", "analyze", "--domain", "supply-chain", "--llm", "--llm-provider", "ollama", "--markdown", "reports/supply_chain.md"]
        )
        self.assertTrue(a_an.offline)
        self.assertEqual(a_an.action, "analyze")
        self.assertEqual(a_an.domain, "supply-chain")
        self.assertTrue(a_an.llm)
        self.assertEqual(a_an.llm_provider, "ollama")
        self.assertEqual(a_an.markdown, Path("reports/supply_chain.md"))

        a_dash = cloud_sentinel.parse_args(["dashboard", "--domain", "cloud", "--llm", "--llm-model", "qwen3:8b"])
        self.assertTrue(a_dash.llm)
        self.assertEqual(a_dash.llm_model, "qwen3:8b")

        a_cb = cloud_sentinel.parse_args(["cve-brief", "CVE-2026-12345", "--refresh-feeds", "--llm"])
        self.assertTrue(a_cb.refresh_feeds)
        self.assertTrue(a_cb.llm)

        a_cw = cloud_sentinel.parse_args(["cve-watch", "--url", "https://radar.cloudflare.com/zero-wire"])
        self.assertEqual(a_cw.url, "https://radar.cloudflare.com/zero-wire")

        a_case = cloud_sentinel.parse_args(["case", "list", "--limit", "50"])
        self.assertEqual(a_case.limit, 50)


if __name__ == "__main__":
    unittest.main()
