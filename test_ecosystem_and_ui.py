"""
Unit & Integration Tests for Live Ingestion, Ecosystem Integration,
Detection-as-Code Compilation, and Interactive Visual Workspace.
Uses isolated temporary databases so `data/threat_intel.db` is never mutated.
"""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import cloud_sentinel
from cti.collectors import (
    MultiSourceCollector,
    parse_threatbook_agentic_feed,
    summarize_agentic_tool_monitoring,
)
from cti.database import CTIGraphDB
from cti.detections import compile_detections
from cti.ecosystem import (
    collect_live_cloud_snapshot,
    detect_payload_format,
    export_investigation_markdown,
    ingest_path,
    ingest_payload,
)
from cti.http_client import CachedHttpClient
from cti.investigator import CTIInvestigator
from cti.models import export_stix21_bundle
from cti.web_ui import CloudSentinelUIServer, build_graph_payload, render_interactive_html


class TestEcosystemAndUI(unittest.TestCase):
    def _new_graph_db(self, tmpdir: str, name: str = "test.db"):
        db_path = Path(tmpdir) / name
        base_db = cloud_sentinel.ThreatIntelDB(db_path=db_path)
        graph_db = CTIGraphDB(base_db.conn)
        return base_db, graph_db, db_path

    def test_01_passive_ip_enrichment_shodan_and_rdap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_db, gdb, _ = self._new_graph_db(tmp)
            try:
                ind_id, _ = gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="198.51.100.42",
                    sub_type="ipv4-addr",
                    source_id="abusech-threatfox",
                )
                warn_id, _ = gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="8.8.8.8",
                    sub_type="ipv4-addr",
                    source_id="abusech-threatfox",
                )

                mock_http = MagicMock(spec=CachedHttpClient)

                def fake_get(url: str, **kwargs):
                    if "internetdb.shodan.io/198.51.100.42" in url:
                        return (
                            200,
                            json.dumps(
                                {
                                    "ip": "198.51.100.42",
                                    "ports": [22, 443, 8443],
                                    "hostnames": ["c2-edge.example.org"],
                                    "tags": ["cloud"],
                                    "cpes": ["cpe:/a:openbsd:openssh:8.9"],
                                    "vulns": ["CVE-2024-6387"],
                                }
                            ),
                            False,
                        )
                    if "rdap.org/ip/198.51.100.42" in url:
                        return (
                            200,
                            json.dumps({"name": "DIGITALOCEAN-ASN", "country": "US"}),
                            False,
                        )
                    if "api.greynoise.io" in url:
                        return (404, "{}", False)
                    return (404, "{}", False)

                mock_http.get_cached_or_fetch.side_effect = fake_get
                col = MultiSourceCollector(gdb, mock_http)

                notes = col.enrich_entity_on_demand(gdb.find_entity(ind_id))
                self.assertTrue(any("Shodan InternetDB" in n for n in notes))
                self.assertTrue(any("RDAP" in n for n in notes))

                updated = gdb.find_entity(ind_id)
                attrs = json.loads(updated["attributes_json"])
                self.assertEqual(attrs["internetdb_ports"], [22, 443, 8443])
                self.assertEqual(attrs["internetdb_cves"], ["CVE-2024-6387"])
                self.assertEqual(attrs["rdap_network_name"], "DIGITALOCEAN-ASN")

                rels = gdb.get_entity_relationships(ind_id)
                hosted = [r for r in rels if r["relationship_type"] == "HOSTED_ON"]
                self.assertEqual(len(hosted), 1)

                # Warninglist IP must NOT invoke passive Shodan/RDAP fanout
                mock_http.get_cached_or_fetch.reset_mock()
                col.enrich_entity_on_demand(gdb.find_entity(warn_id))
                called_urls = [c.args[0] for c in mock_http.get_cached_or_fetch.call_args_list]
                self.assertFalse(any("internetdb.shodan.io" in u for u in called_urls))
                self.assertEqual(len(gdb.conn.execute("PRAGMA foreign_key_check;").fetchall()), 0)
            finally:
                base_db.close()

    def test_02_passive_domain_enrichment_doh_crtsh_rdap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_db, gdb, _ = self._new_graph_db(tmp)
            try:
                dom_id, _ = gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="evil-c2.example.org",
                    sub_type="domain-name",
                    source_id="abusech-urlhaus",
                )
                mock_http = MagicMock(spec=CachedHttpClient)

                def fake_get(url: str, **kwargs):
                    if "cloudflare-dns.com" in url:
                        return (200, json.dumps({"Answer": [{"type": 1, "data": "203.0.113.77"}]}), False)
                    if "crt.sh" in url:
                        return (
                            200,
                            json.dumps(
                                [
                                    {
                                        "name_value": "evil-c2.example.org\napi.evil-c2.example.org",
                                        "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
                                    }
                                ]
                            ),
                            False,
                        )
                    if "rdap.org/domain" in url:
                        return (
                            200,
                            json.dumps(
                                {
                                    "events": [{"eventAction": "registration", "eventDate": "2026-01-10T00:00:00Z"}],
                                    "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar Inc."]]]}],
                                }
                            ),
                            False,
                        )
                    return (404, "{}", False)

                mock_http.get_cached_or_fetch.side_effect = fake_get
                col = MultiSourceCollector(gdb, mock_http)
                notes = col.enrich_entity_on_demand(gdb.find_entity(dom_id))

                self.assertTrue(any("Cloudflare DoH" in n for n in notes))
                self.assertTrue(any("crt.sh" in n for n in notes))
                self.assertTrue(any("RDAP" in n for n in notes))

                rels = gdb.get_entity_relationships(dom_id)
                comm = [r for r in rels if r["relationship_type"] == "COMMUNICATES_WITH"]
                self.assertEqual(len(comm), 1)
                resolved_ip = gdb.find_entity(comm[0]["target_id"])
                self.assertEqual(resolved_ip["canonical_name"], "203.0.113.77")
            finally:
                base_db.close()

    def test_03_hash_enrichment_vt_and_malwarebazaar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_db, gdb, _ = self._new_graph_db(tmp)
            try:
                sha = "a" * 64
                hash_id, _ = gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name=sha,
                    sub_type="sha256",
                    source_id="abusech-threatfox",
                )
                mock_http = MagicMock(spec=CachedHttpClient)

                def fake_fetch(url: str, **kwargs):
                    if "virustotal.com/api/v3/files" in url:
                        return (
                            200,
                            json.dumps(
                                {
                                    "data": {
                                        "attributes": {
                                            "last_analysis_stats": {"malicious": 48},
                                            "type_description": "ELF",
                                            "popular_threat_classification": {"suggested_threat_label": "trojan.sliver"},
                                        }
                                    }
                                }
                            ),
                            False,
                        )
                    if "mb-api.abuse.ch" in url:
                        return (
                            200,
                            json.dumps(
                                {
                                    "query_status": "ok",
                                    "data": [{"signature": "Sliver", "file_type": "elf", "tags": ["c2", "elf"]}],
                                }
                            ),
                            False,
                        )
                    return (404, "{}", False)

                mock_http.get_cached_or_fetch.side_effect = fake_fetch
                col = MultiSourceCollector(gdb, mock_http)
                with patch.dict(os.environ, {"VT_API_KEY": "test-vt", "ABUSECH_AUTH_KEY": "test-ab"}):
                    notes = col.enrich_entity_on_demand(gdb.find_entity(hash_id))

                self.assertTrue(any("VirusTotal v3" in n for n in notes))
                self.assertTrue(any("MalwareBazaar" in n for n in notes))
                rels = gdb.get_entity_relationships(hash_id)
                ind_rels = [r for r in rels if r["relationship_type"] == "INDICATES"]
                self.assertEqual(len(ind_rels), 1)
                self.assertEqual(gdb.find_entity(ind_rels[0]["target_id"])["canonical_name"], "Sliver")
            finally:
                base_db.close()

    def test_04_stix_bundle_export_and_roundtrip_import(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            b1, g1, _ = self._new_graph_db(tmp, "src.db")
            b2, g2, _ = self._new_graph_db(tmp, "dst.db")
            try:
                actor_id, _ = g1.upsert_entity(
                    entity_type="threat-actor",
                    canonical_name="Midnight Phantom",
                    description="Cloud-focused intrusion set",
                    source_id="wiz-rss",
                    observed_at="2026-05-01T10:00:00Z",
                )
                ip_id, _ = g1.upsert_entity(
                    entity_type="indicator",
                    canonical_name="198.51.100.88",
                    sub_type="ipv4-addr",
                    source_id="wiz-rss",
                    observed_at="2026-05-01T10:00:00Z",
                )
                g1.upsert_relationship(
                    source_id=ip_id,
                    relationship_type="INDICATES",
                    target_id=actor_id,
                    evidence_source_id="wiz-rss",
                    epistemic_claim="REPORTED",
                    evidence_snippet="C2 server attributed to Midnight Phantom",
                    evidence_grade=4,
                    observed_at="2026-05-01T10:00:00Z",
                )

                ents = [dict(r) for r in g1.conn.execute("SELECT * FROM entities").fetchall()]
                rels = [dict(r) for r in g1.conn.execute("SELECT * FROM relationships").fetchall()]
                for rel in rels:
                    rel["validity_intervals"] = g1.get_relationship_validity_intervals(rel["id"])
                    rel["evidence"] = [
                        dict(ev)
                        for ev in g1.conn.execute("SELECT * FROM relationship_evidence WHERE relationship_id = ?", (rel["id"],)).fetchall()
                    ]

                bundle = export_stix21_bundle(ents, rels)
                self.assertEqual(detect_payload_format(bundle), "stix-bundle")

                bundle_path = Path(tmp) / "bundle.stix.json"
                bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

                imp_res = ingest_path(g2, bundle_path)
                self.assertEqual(imp_res["files_processed"], 1)
                self.assertGreaterEqual(imp_res["entities_upserted"], 2)
                self.assertEqual(imp_res["relationships_synced"], 1)

                imported_actor = g2.find_entity("Midnight Phantom")
                self.assertIsNotNone(imported_actor)
                self.assertEqual(len(g2.get_entity_relationships(imported_actor["id"])), 1)
            finally:
                b1.close()
                b2.close()

    def test_05_universal_ingest_aws_iam_and_cloudtrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_db, gdb, _ = self._new_graph_db(tmp)
            try:
                auth_details = {
                    "RoleDetailList": [
                        {
                            "RoleName": "ProdAdminRole",
                            "Arn": "arn:aws:iam::111122223333:role/ProdAdminRole",
                            "CreateDate": "2026-02-01T00:00:00Z",
                            "AssumeRolePolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                                        "Action": "sts:AssumeRole",
                                    }
                                ],
                            },
                        }
                    ]
                }
                self.assertEqual(detect_payload_format(auth_details), "aws-iam-auth-details")
                res1 = ingest_payload(gdb, auth_details)
                self.assertEqual(res1["entities_upserted"], 1)
                self.assertGreaterEqual(res1["relationships_synced"], 1)

                ct_payload = {
                    "Records": [
                        {
                            "eventVersion": "1.08",
                            "eventTime": "2026-06-01T12:00:00Z",
                            "eventSource": "sts.amazonaws.com",
                            "eventName": "AssumeRole",
                            "awsRegion": "us-east-1",
                            "sourceIPAddress": "198.51.100.12",
                            "userIdentity": {
                                "type": "IAMUser",
                                "arn": "arn:aws:iam::999988887777:user/ci-deployer",
                                "accountId": "999988887777",
                            },
                            "requestParameters": {
                                "roleArn": "arn:aws:iam::111122223333:role/ProdAdminRole",
                                "roleSessionName": "deploy-sess",
                            },
                            "responseElements": {
                                "assumedRoleUser": {
                                    "arn": "arn:aws:sts::111122223333:assumed-role/ProdAdminRole/deploy-sess"
                                }
                            },
                        }
                    ]
                }
                self.assertEqual(detect_payload_format(ct_payload), "aws-cloudtrail")
                res2 = ingest_payload(gdb, ct_payload)
                self.assertEqual(res2["records_processed"], 1)
                self.assertGreaterEqual(res2["relationships_synced"], 1)
            finally:
                base_db.close()

    def test_06_universal_ingest_entra_and_gcp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_db, gdb, _ = self._new_graph_db(tmp)
            try:
                tid = "11111111-1111-1111-1111-111111111111"
                grants = {
                    "value": [
                        {
                            "id": "GrantXYZ123",
                            "clientId": "22222222-2222-2222-2222-222222222222",
                            "resourceId": "33333333-3333-3333-3333-333333333333",
                            "consentType": "AllPrincipals",
                            "scope": "Mail.Read User.Read.All",
                        }
                    ]
                }
                self.assertEqual(detect_payload_format(grants), "entra-oauth-grant")
                e_res = ingest_payload(gdb, grants, tenant_id=tid)
                self.assertEqual(e_res["records_processed"], 1)

                gcp_pol = {
                    "version": 3,
                    "bindings": [
                        {
                            "role": "roles/iam.serviceAccountTokenCreator",
                            "members": ["user:alice@example.com"],
                        }
                    ],
                }
                self.assertEqual(detect_payload_format(gcp_pol), "gcp-iam-policy")
                g_res = ingest_payload(
                    gdb,
                    gcp_pol,
                    default_scope="projects/my-prod-proj/serviceAccounts/runner@my-prod-proj.iam.gserviceaccount.com",
                )
                self.assertGreaterEqual(g_res["relationships_synced"], 1)
            finally:
                base_db.close()

    def test_07_live_cloud_snapshot_cli_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_db, gdb, _ = self._new_graph_db(tmp)
            try:
                # 1. Missing CLI returns clean CLI_NOT_FOUND
                with patch("cti.ecosystem.shutil.which", return_value=None):
                    miss = collect_live_cloud_snapshot(gdb, "aws")
                self.assertEqual(miss["status"], "CLI_NOT_FOUND")

                # 2. Present GCP CLI ingests policy cleanly without shell=True
                mock_proc = MagicMock(
                    returncode=0,
                    stdout=json.dumps(
                        {
                            "version": 1,
                            "bindings": [
                                {"role": "roles/viewer", "members": ["serviceAccount:sa@proj-1.iam.gserviceaccount.com"]}
                            ],
                        }
                    ),
                    stderr="",
                )
                with patch("cti.ecosystem.shutil.which", return_value="/usr/local/bin/gcloud"), patch(
                    "cti.ecosystem.subprocess.run", return_value=mock_proc
                ) as mock_run:
                    ok = collect_live_cloud_snapshot(gdb, "gcp", scope_id="proj-1")
                self.assertEqual(ok["status"], "OK")
                self.assertGreaterEqual(ok["relationships_synced"], 1)
                self.assertEqual(mock_run.call_args.kwargs.get("shell", False), False)
            finally:
                base_db.close()

    def test_08_detection_compiler_sigma_kql_athena_gcp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_db, gdb, _ = self._new_graph_db(tmp)
            try:
                actor_id, _ = gdb.upsert_entity(
                    entity_type="threat-actor",
                    canonical_name="Solar Tempest",
                    source_id="mandiant-rss",
                )
                bad_ip, _ = gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="198.51.100.99",
                    sub_type="ipv4-addr",
                    source_id="mandiant-rss",
                )
                warn_ip, _ = gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="8.8.8.8",
                    sub_type="ipv4-addr",
                    source_id="mandiant-rss",
                )
                tech_id, _ = gdb.upsert_entity(
                    entity_type="attack-pattern",
                    canonical_name="T1552.005 - Cloud Instance Metadata API",
                    source_id="mandiant-rss",
                )
                for src, rtype, tgt in (
                    (bad_ip, "INDICATES", actor_id),
                    (warn_ip, "INDICATES", actor_id),
                    (actor_id, "USES_TECHNIQUE", tech_id),
                ):
                    gdb.upsert_relationship(
                        source_id=src,
                        relationship_type=rtype,
                        target_id=tgt,
                        evidence_source_id="mandiant-rss",
                        epistemic_claim="REPORTED",
                        evidence_snippet="Observed during incident",
                        evidence_grade=4,
                    )

                assessment = CTIInvestigator(gdb).investigate("Solar Tempest")
                det = compile_detections(assessment)
                self.assertEqual(det["target"], "Solar Tempest")
                self.assertEqual(len(det["rules"]["sigma"]), 1)
                sigma_yaml = det["rules"]["sigma"][0]["yaml"]
                self.assertIn("198.51.100.99", sigma_yaml)
                self.assertNotIn("8.8.8.8", sigma_yaml)
                self.assertIn("attack.t1552.005", sigma_yaml)
                self.assertIn("198.51.100.99", det["rules"]["kql"])
                self.assertIn("198.51.100.99", det["rules"]["athena"])
                self.assertIn("cloudaudit.googleapis.com", det["rules"]["gcp"])
            finally:
                base_db.close()

    def test_09_markdown_and_standalone_html_xss_safe_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_db, gdb, _ = self._new_graph_db(tmp)
            try:
                aid, _ = gdb.upsert_entity(
                    entity_type="threat-actor",
                    canonical_name="Nebula Bear",
                    description="Payload test </script><script>alert(1)</script>",
                    source_id="wiz-rss",
                )
                assessment = CTIInvestigator(gdb).investigate("Nebula Bear")
                det = compile_detections(assessment)
                md = export_investigation_markdown(assessment, detections=det)
                self.assertIn("# Horus-Intel CTI Investigation Dossier: Nebula Bear", md)
                self.assertIn("## Appendix: Compiled Detection-as-Code Rules", md)

                graph = build_graph_payload(gdb, center_id=aid)
                html_out = render_interactive_html(graph, assessment=assessment, detections=det)
                self.assertIn("<!DOCTYPE html>", html_out)
                self.assertIn("Nebula Bear", html_out)
                # Ensure embedded JSON escaped closing script tags safely
                self.assertNotIn("</script><script>alert(1)</script>", html_out)
            finally:
                base_db.close()

    def test_10_interactive_ui_server_endpoints_and_temporal_scrubber(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_db, gdb, db_path = self._new_graph_db(tmp)
            try:
                actor_id, _ = gdb.upsert_entity(
                    entity_type="threat-actor",
                    canonical_name="Velvet Spider",
                    source_id="wiz-rss",
                    observed_at="2025-01-01T00:00:00Z",
                )
                ip_id, _ = gdb.upsert_entity(
                    entity_type="indicator",
                    canonical_name="203.0.113.55",
                    sub_type="ipv4-addr",
                    source_id="wiz-rss",
                    observed_at="2026-06-01T00:00:00Z",
                )
                gdb.upsert_relationship(
                    source_id=ip_id,
                    relationship_type="INDICATES",
                    target_id=actor_id,
                    evidence_source_id="wiz-rss",
                    epistemic_claim="CONFIRMED",
                    evidence_snippet="C2 IP active in June 2026",
                    evidence_grade=5,
                    observed_at="2026-06-01T00:00:00Z",
                )
            finally:
                base_db.close()

            def _dispatch(srv: CloudSentinelUIServer, method: str, path: str, body: dict | None = None):
                handler_cls = srv.create_handler()
                h = handler_cls.__new__(handler_cls)
                raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
                h.path = path
                h.headers = {"Content-Length": str(len(raw_body)), "Content-Type": "application/json"}
                h.rfile = io.BytesIO(raw_body)
                h.wfile = io.BytesIO()
                status_box = {"code": None, "headers": {}}

                def _send_response(code, message=None):
                    status_box["code"] = int(code)

                def _send_header(k, v):
                    status_box["headers"][k] = v

                h.send_response = _send_response
                h.send_header = _send_header
                h.end_headers = lambda: None
                if method == "GET":
                    h.do_GET()
                else:
                    h.do_POST()
                return status_box["code"], status_box["headers"], h.wfile.getvalue().decode("utf-8")

            # 1. Read-only handler checks
            srv = CloudSentinelUIServer(db_path, port=0, initial_target="Velvet Spider", allow_writable=False)
            code, _, body = _dispatch(srv, "GET", "/")
            self.assertEqual(code, 200)
            self.assertIn("Velvet Spider", body)

            code, _, graph_raw = _dispatch(srv, "GET", "/api/graph?q=Velvet%20Spider&as_of=2025-06-01T00:00:00Z")
            self.assertEqual(code, 200)
            g_past = json.loads(graph_raw)
            self.assertEqual(g_past["edges"][0]["temporal_status"], "FUTURE_AT_AS_OF")

            code, _, inv_raw = _dispatch(srv, "GET", "/api/investigate?q=Velvet%20Spider")
            self.assertEqual(code, 200)
            inv_data = json.loads(inv_raw)
            self.assertIn("assessment", inv_data)
            self.assertIn("detections", inv_data)

            code, _, err_raw = _dispatch(srv, "POST", "/api/ingest", {"payload": {}})
            self.assertEqual(code, 403)
            self.assertIn("read-only", err_raw)

            # 2. Writable handler POST /api/ingest
            wsrv = CloudSentinelUIServer(db_path, port=0, allow_writable=True)
            stix_bundle = {
                "type": "bundle",
                "id": "bundle--11111111-1111-1111-1111-111111111111",
                "objects": [
                    {
                        "type": "malware",
                        "id": "malware--22222222-2222-2222-2222-222222222222",
                        "name": "PhantomLoader",
                    }
                ],
            }
            code, _, post_raw = _dispatch(wsrv, "POST", "/api/ingest", {"payload": stix_bundle})
            self.assertEqual(code, 200)
            res = json.loads(post_raw)
            self.assertEqual(res["detected_format"], "stix-bundle")
            self.assertEqual(res["entities_upserted"], 1)

    def test_11_cli_ingest_investigate_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "cli.db"
            stix_file = Path(tmp) / "sample.stix.json"
            stix_file.write_text(
                json.dumps(
                    {
                        "type": "bundle",
                        "id": "bundle--99999999-9999-9999-9999-999999999999",
                        "objects": [
                            {
                                "type": "threat-actor",
                                "id": "threat-actor--aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                                "name": "Cobalt Mirage",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            md_out = Path(tmp) / "dossier.md"
            html_out = Path(tmp) / "dossier.html"
            ui_html = Path(tmp) / "ui.html"

            rc1 = cloud_sentinel.main(["--db", str(db_path), "ingest", str(stix_file)])
            self.assertEqual(rc1, 0)

            rc2 = cloud_sentinel.main(
                [
                    "--db",
                    str(db_path),
                    "investigate",
                    "Cobalt Mirage",
                    "--detections",
                    "all",
                    "--markdown",
                    str(md_out),
                    "--html",
                    str(html_out),
                ]
            )
            self.assertEqual(rc2, 0)
            self.assertTrue(md_out.exists())
            self.assertTrue(html_out.exists())
            self.assertIn("Cobalt Mirage", md_out.read_text(encoding="utf-8"))
            self.assertIn("Cobalt Mirage", html_out.read_text(encoding="utf-8"))

            rc3 = cloud_sentinel.main(
                ["--db", str(db_path), "ui", "Cobalt Mirage", "--html", str(ui_html)]
            )
            self.assertEqual(rc3, 0)
            self.assertTrue(ui_html.exists())

    def test_12_threatbook_agentic_feeds_and_overlap_monitoring(self) -> None:
        # 1. Pure parser validation (comment date extraction, multi-port grouping, warninglist filtering)
        raw_artex = (
            "# Last updated: 2026-11-12 10:00:02\n"
            "198.51.100.88:80\n"
            "198.51.100.88:8443\n"
            "203.0.113.44:3000\n"
            "192.168.1.10:8080\n"
            "127.0.0.1:80\n"
            "169.254.169.254:80\n"
            "invalid-line\n"
        )
        raw_csai = (
            "# Last updated: 2026-11-12 10:00:02\n"
            "203.0.113.99:8080\n"
            "203.0.113.101:8080\n"
        )
        parsed = parse_threatbook_agentic_feed(raw_artex)
        self.assertEqual(parsed["last_updated_utc"], "2026-11-12T10:00:02Z")
        self.assertEqual(parsed["grouped_ips"]["198.51.100.88"], [80, 8443])
        self.assertEqual(parsed["grouped_ips"]["203.0.113.44"], [3000])
        self.assertNotIn("192.168.1.10", parsed["grouped_ips"])
        self.assertNotIn("127.0.0.1", parsed["grouped_ips"])
        self.assertNotIn("169.254.169.254", parsed["grouped_ips"])

        with tempfile.TemporaryDirectory() as tmp:
            base_db, gdb, db_path = self._new_graph_db(tmp)
            try:
                # Baseline default source invariant must remain 24 before lazy registration
                base_cnt = gdb.conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0]
                self.assertEqual(base_cnt, 24)

                mock_http = MagicMock(spec=CachedHttpClient)

                def fake_feed_get(url: str, **kwargs):
                    if "Feeds/ARTEX.txt" in url:
                        return (200, raw_artex, False)
                    if "Feeds/CSAI.txt" in url:
                        return (200, raw_csai, False)
                    return (404, "", False)

                mock_http.get_cached_or_fetch.side_effect = fake_feed_get
                col = MultiSourceCollector(gdb, mock_http)

                sync_res = col.sync_threatbook_agentic_feeds(ttl_seconds=1800)
                self.assertEqual(sync_res["total_new_indicators"], 4)
                self.assertEqual(sync_res["total_relationships_synced"], 4)
                self.assertEqual(sync_res["feeds"]["threatbook-artex"]["status"], "SYNCED")
                self.assertEqual(sync_res["feeds"]["threatbook-csai"]["status"], "SYNCED")

                # Second call with identical content must short-circuit cleanly
                sync_res2 = col.sync_threatbook_agentic_feeds(ttl_seconds=1800)
                self.assertEqual(sync_res2["feeds"]["threatbook-artex"]["status"], "UNCHANGED")
                self.assertEqual(sync_res2["feeds"]["threatbook-csai"]["status"], "UNCHANGED")

                # Simulate local cloud/telemetry entity referencing active ARTEX IP
                actor_id, _ = gdb.upsert_entity(
                    entity_type="threat-actor",
                    canonical_name="Agentic Cloud Operator",
                    source_id="wiz-rss",
                )
                artex_ip = gdb.find_entity("198.51.100.88")
                self.assertIsNotNone(artex_ip)
                gdb.upsert_relationship(
                    source_id=artex_ip["id"],
                    relationship_type="INDICATES",
                    target_id=actor_id,
                    evidence_source_id="wiz-rss",
                    epistemic_claim="REPORTED",
                    evidence_snippet="Observed inbound API probe from 198.51.100.88 in cloud logs",
                    evidence_grade=4,
                )

                summary = summarize_agentic_tool_monitoring(gdb)
                self.assertEqual(summary["total_active_agentic_ips"], 4)
                overlaps = summary["cloud_and_network_overlaps"]
                self.assertEqual(len(overlaps), 1)
                self.assertEqual(overlaps[0]["ip_address"], "198.51.100.88")
                self.assertEqual(overlaps[0]["tool"], "ARTEX")

                # Compile Sigma/KQL/Athena detections for ARTEX
                inv = CTIInvestigator(db=gdb)
                assessment = inv.investigate("ARTEX")
                self.assertIsNotNone(assessment)
                dets = compile_detections(assessment)
                self.assertIn("198.51.100.88", dets["rules"]["kql"])
                self.assertIn("198.51.100.88", dets["rules"]["athena"])
                self.assertEqual(len(gdb.conn.execute("PRAGMA foreign_key_check;").fetchall()), 0)
            finally:
                base_db.close()

            # Verify CLI `ai-agents` monitoring command + auto-sync with mocked CachedHttpClient
            out_json = Path(tmp) / "agentic_mon.json"
            rc = cloud_sentinel.main(
                ["--db", str(db_path), "ai-agents", "--offline", "--output", str(out_json)]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(out_json.exists())
            saved = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(saved["total_active_agentic_ips"], 4)
            self.assertEqual(saved["cloud_and_network_overlaps"][0]["ip_address"], "198.51.100.88")

    def test_13_ox_radar_npm_export_ingestion(self) -> None:
        ox_payload = {
            "source": "ox-radar",
            "ecosystem": "npm",
            "packages": [
                {
                    "package": "@evil-scope/postinstall-stealer",
                    "ecosystem": "npm",
                    "riskScore": 95,
                    "severity": "critical",
                    "verdict": "malicious",
                    "isMalicious": True,
                    "versions": ["1.0.2", "1.0.3"],
                    "cves": ["CVE-2026-50111"],
                    "findings": ["Preinstall hook exfiltrates AWS_SECRET_ACCESS_KEY via curl"],
                    "oxRadarUrl": "https://www.ox.security/ox-radar/npm/@evil-scope/postinstall-stealer",
                    "publishedAt": "2026-11-28T12:00:00Z",
                }
            ],
        }
        self.assertEqual(detect_payload_format(ox_payload), "ox-radar")

        with tempfile.TemporaryDirectory() as tmp:
            ox_file = Path(tmp) / "ox_radar_npm.json"
            ox_file.write_text(json.dumps(ox_payload), encoding="utf-8")
            db_path = Path(tmp) / "ox_test.db"

            rc = cloud_sentinel.main(["--db", str(db_path), "ingest", str(ox_file)])
            self.assertEqual(rc, 0)

            base_db = cloud_sentinel.ThreatIntelDB(db_path=db_path)
            try:
                gdb = CTIGraphDB(base_db.conn)
                pkg = gdb.find_entity("npm:@evil-scope/postinstall-stealer", entity_type="malware")
                self.assertIsNotNone(pkg)
                attrs = json.loads(pkg.get("attributes_json") or "{}")
                self.assertEqual(attrs["risk_score"], 95.0)
                self.assertTrue(attrs["ox_malicious"])
                self.assertEqual(attrs["affected_versions"], ["1.0.2", "1.0.3"])

                rep = gdb.find_entity("OX.Radar Advisory: npm:@evil-scope/postinstall-stealer", entity_type="report")
                self.assertIsNotNone(rep)
                cve = gdb.find_entity("CVE-2026-50111", entity_type="vulnerability")
                self.assertIsNotNone(cve)

                exploits_edge = gdb.conn.execute(
                    "SELECT id FROM relationships WHERE source_id = ? AND target_id = ? AND relationship_type = 'EXPLOITS'",
                    (pkg["id"], cve["id"]),
                ).fetchone()
                self.assertIsNotNone(exploits_edge)
                self.assertEqual(len(gdb.conn.execute("PRAGMA foreign_key_check;").fetchall()), 0)
            finally:
                base_db.close()

    def test_14_workspace_template_and_demo_cloud_telemetry(self) -> None:
        # 1. Verify extracted workspace.html renders cleanly without unescaped f-string braces
        with tempfile.TemporaryDirectory() as tmp:
            base_db, gdb, db_path = self._new_graph_db(tmp, "demo_samples.db")
            try:
                html_str = render_interactive_html(
                    build_graph_payload(gdb),
                    assessment={"2_entity_profile": {"canonical_name": "SampleTest"}},
                )
                self.assertIn("SampleTest", html_str)
                self.assertNotIn("{{", html_str)
                from pathlib import Path

                tpl_text = (
                    Path(__file__).resolve().parent
                    / "cti"
                    / "templates"
                    / "workspace.html"
                ).read_text(encoding="utf-8")
                self.assertNotIn("{{", tpl_text)
                self.assertNotIn("}}", tpl_text)
                self.assertNotIn("__BOOTSTRAP_JSON__", html_str)
                self.assertNotIn("__TITLE_TARGET__", html_str)

                # 2. Verify all starter multi-cloud telemetry fixtures ingest cleanly with 0 errors
                sample_dir = Path(__file__).resolve().parent / "samples" / "demo_cloud_telemetry"
                res = ingest_path(gdb, sample_dir, default_scope="demo-cluster")
                self.assertEqual(len(res.get("errors") or []), 0)
                self.assertGreaterEqual(res["files_processed"], 4)
                self.assertIsNotNone(gdb.find_entity("prod/api-gw-0"))
                self.assertIsNotNone(gdb.find_entity("198.51.100.77", entity_type="indicator"))
                self.assertEqual(len(gdb.conn.execute("PRAGMA foreign_key_check;").fetchall()), 0)
            finally:
                base_db.close()


if __name__ == "__main__":
    unittest.main()
