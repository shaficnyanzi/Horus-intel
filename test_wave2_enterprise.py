"""
Wave 2 Enterprise Readiness Verification Suite (`8.0+ / 10` Enterprise Readiness)
=================================================================================
Covers:
  1. Per-user expiring & revocable API tokens (`api_tokens` SHA-256 digests, constant-time verify,
     RBAC permissions, revocation, expiration, and actor attribution in `/api/audit`).
  2. Trusted reverse-proxy OIDC/SSO identity resolution (`X-Forwarded-User`, `X-Forwarded-Groups`)
     enforcing strict `trusted_proxies` CIDR anti-spoofing.
  3. Token-bucket HTTP rate limiting (`429` + `Retry-After`), `/readyz` readiness probe,
     `/metrics` Prometheus exposition, and `/api/alerts` history endpoint.
  4. Outbound alerting & SIEM/SOAR push connectors (`webhook`, `slack`, `teams`, `splunk-hec`,
     `sentinel`, `thehive`, `jira`), HMAC-SHA256 webhook signatures, SSRF blocking, TLP airlocking,
     and deduplication window.
  5. Provenance-preserving database retention pruning (`observation_history`, `http_cache`,
     `sync_runs`, `published_news_editions`, `alert_deliveries` + `VACUUM`) and hot SQLite online
     backup with `PRAGMA quick_check`, SHA-256 verification, and rotation (`max_backups`).
  6. Enterprise headless `daemon` cycle (`--max-cycles 1`), CLI subcommands (`token`, `alert`,
     `db-prune`, `db-backup`, `daemon`), and hardened `Dockerfile` / `docker-compose.yml`.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, Tuple
from unittest.mock import patch

import cloud_sentinel
import horus_intel
from cti.alerting import (
    VALID_ALERT_FORMATS,
    dispatch_alerts,
    evaluate_alert_triggers,
    format_alert_payload,
    sign_payload_hmac,
    validate_alert_url,
)
from cti.auth import (
    create_api_token,
    list_api_tokens,
    resolve_proxy_sso_identity,
    revoke_api_token,
    verify_api_token,
)
from cti.database import CTIGraphDB
from cti.http_client import CachedHttpClient
from cti.pir import save_org_profile
from cti.retention import backup_database, prune_database, run_daemon_loop
from cti.web_ui import CloudSentinelUIServer


def _dispatch_http(
    srv: CloudSentinelUIServer,
    method: str,
    path: str,
    *,
    headers: Dict[str, str] | None = None,
    json_body: Dict[str, Any] | None = None,
    client_ip: str = "127.0.0.1",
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
    h.client_address = (client_ip, 55125)
    resp_meta: Dict[str, Any] = {"code": 0, "headers": {}}
    h.send_response = lambda code, msg=None: resp_meta.__setitem__("code", int(code))
    h.send_header = lambda k, v: resp_meta["headers"].__setitem__(k, v)
    h.end_headers = lambda: None
    if method.upper() == "GET":
        h.do_GET()
    else:
        h.do_POST()
    return resp_meta["code"], resp_meta["headers"], h.wfile.getvalue().decode("utf-8")


def _fake_post_ok(status_code: int = 200, text: str = "ok"):
    class _Resp:
        def __init__(self, code: int, txt: str) -> None:
            self.status_code = code
            self.text = txt

    return _Resp(status_code, text)


class TestWave2Enterprise(unittest.TestCase):
    def _new_db(self, tmp: str, name: str = "wave2.db") -> Tuple[Any, CTIGraphDB, Path]:
        p = Path(tmp) / name
        base = cloud_sentinel.ThreatIntelDB(db_path=p)
        self.addCleanup(base.close)
        gdb = CTIGraphDB(base.conn)
        return base, gdb, p

    def test_01_per_user_token_lifecycle_revocation_and_actor_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base, gdb, db_path = self._new_db(tmp, "auth.db")
            alice = create_api_token(gdb.conn, "alice@corp.local", role="analyst", expires_days=30, label="SOC laptop")
            bob_exp = create_api_token(gdb.conn, "bob@corp.local", role="viewer", expires_days=1)
            admin_tok = create_api_token(gdb.conn, "secops-admin@corp.local", role="admin", expires_days=90)

            # Plaintext token must NEVER be persisted; list_api_tokens hides hashes
            row_hash = gdb.conn.execute(
                "SELECT token_hash FROM api_tokens WHERE token_id = ?", (alice["token_id"],)
            ).fetchone()[0]
            self.assertNotEqual(row_hash, alice["token"])
            listed = list_api_tokens(gdb.conn)
            self.assertEqual(len(listed), 3)
            self.assertNotIn("token_hash", listed[0])

            # Force bob's token into expired state
            past_iso = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
            with gdb.conn:
                gdb.conn.execute("UPDATE api_tokens SET expires_at = ? WHERE token_id = ?", (past_iso, bob_exp["token_id"]))
            self.assertIsNone(verify_api_token(gdb.conn, bob_exp["token"]))
            self.assertIsNotNone(verify_api_token(gdb.conn, alice["token"], update_last_used=True))
            gdb.conn.commit()

            # Web UI rejects missing/expired tokens (401), honors active SQLite token with actor audit
            srv = CloudSentinelUIServer(db_path, port=0, allow_writable=True)
            code, _, _ = _dispatch_http(srv, "GET", "/api/summary")
            self.assertEqual(code, 401)
            code, _, _ = _dispatch_http(srv, "GET", "/api/summary", headers={"Authorization": f"Bearer {bob_exp['token']}"})
            self.assertEqual(code, 401)

            code, _, _ = _dispatch_http(srv, "GET", "/api/summary", headers={"Authorization": f"Bearer {alice['token']}"})
            self.assertEqual(code, 200)
            # Analyst cannot ingest (403), but CAN create case notes (POST /api/cases)
            code, _, _ = _dispatch_http(
                srv,
                "POST",
                "/api/ingest",
                headers={"Authorization": f"Bearer {alice['token']}"},
                json_body={"payload": {}},
            )
            self.assertEqual(code, 403)
            code, _, _ = _dispatch_http(
                srv,
                "POST",
                "/api/cases",
                headers={"Authorization": f"Bearer {alice['token']}"},
                json_body={"action": "create", "title": "Auth Attribution Case"},
            )
            self.assertEqual(code, 200)

            # Audit log records exact per-user actor (`alice@corp.local`)
            code, _, audit_raw = _dispatch_http(
                srv, "GET", "/api/audit", headers={"Authorization": f"Bearer {admin_tok['token']}"}
            )
            self.assertEqual(code, 200)
            events = json.loads(audit_raw)["events"]
            self.assertTrue(any(e.get("actor") == "alice@corp.local" for e in events))

            # Revoke alice's token -> immediately 401
            self.assertTrue(revoke_api_token(gdb.conn, alice["token_id"]))
            code, _, _ = _dispatch_http(srv, "GET", "/api/summary", headers={"Authorization": f"Bearer {alice['token']}"})
            self.assertEqual(code, 401)

    def test_02_trusted_proxy_sso_and_anti_spoofing(self) -> None:
        sso_hdrs = {
            "X-Forwarded-User": "dana.analyst@corp.example",
            "X-Forwarded-Groups": "employees, horus-analyst",
        }
        # Spoofed SSO headers from an untrusted IP are rejected cleanly
        self.assertIsNone(
            resolve_proxy_sso_identity(sso_hdrs, "203.0.113.99", trusted_proxies=("10.20.0.0/16", "127.0.0.1"))
        )
        # Trusted proxy CIDR resolves highest mapped role
        resolved = resolve_proxy_sso_identity(
            sso_hdrs, "10.20.4.15", trusted_proxies=("10.20.0.0/16", "127.0.0.1")
        )
        self.assertIsNotNone(resolved)
        self.assertEqual(resolved["username"], "dana.analyst@corp.example")
        self.assertEqual(resolved["role"], "analyst")

        with tempfile.TemporaryDirectory() as tmp:
            _, _, db_path = self._new_db(tmp, "sso.db")
            srv = CloudSentinelUIServer(
                db_path,
                port=0,
                allow_writable=True,
                trusted_proxy_auth=True,
                trusted_proxies=["10.20.0.0/16"],
            )
            # Untrusted IP with forged proxy headers -> 401
            code, _, _ = _dispatch_http(srv, "GET", "/api/summary", headers=sso_hdrs, client_ip="198.51.100.5")
            self.assertEqual(code, 401)
            # Trusted proxy IP -> 200 with actor attributed to SSO username
            code, _, _ = _dispatch_http(srv, "GET", "/api/summary", headers=sso_hdrs, client_ip="10.20.1.5")
            self.assertEqual(code, 200)
            self.assertTrue(any(e.get("actor") == "dana.analyst@corp.example" for e in srv.audit_events))

    def test_03_rate_limiting_readyz_and_prometheus_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base, gdb, db_path = self._new_db(tmp, "metrics.db")
            gdb.upsert_entity(
                entity_type="vulnerability",
                canonical_name="CVE-2026-88001",
                sub_type="cve",
                source_id="cisa-kev",
                attributes={"cvss_v3_score": 9.8, "in_cisa_kev": True},
            )
            base.conn.commit()

            srv = CloudSentinelUIServer(db_path, port=0, rate_limit_rpm=2)
            # First 2 calls pass; 3rd trips 429 with Retry-After
            c1, _, _ = _dispatch_http(srv, "GET", "/api/summary", client_ip="192.0.2.50")
            c2, _, _ = _dispatch_http(srv, "GET", "/api/summary", client_ip="192.0.2.50")
            c3, h3, _ = _dispatch_http(srv, "GET", "/api/summary", client_ip="192.0.2.50")
            self.assertEqual((c1, c2, c3), (200, 200, 429))
            self.assertIn("Retry-After", h3)

            # /readyz is exempt from rate limit and verifies DB entity count & FTS5
            r_code, _, r_body = _dispatch_http(srv, "GET", "/readyz", client_ip="192.0.2.50")
            self.assertEqual(r_code, 200)
            r_json = json.loads(r_body)
            self.assertEqual(r_json["status"], "ready")
            self.assertEqual(r_json["entities"], 1)
            self.assertTrue(r_json["fts5"])

            # /metrics emits Prometheus counters/gauges
            m_code, m_hdrs, m_body = _dispatch_http(srv, "GET", "/metrics", client_ip="127.0.0.1")
            self.assertEqual(m_code, 200)
            self.assertIn("text/plain", m_hdrs.get("Content-Type", ""))
            self.assertIn("horus_entities_total 1", m_body)
            self.assertIn("horus_http_429_total 1", m_body)

            # Missing DB makes /readyz return 503 cleanly
            srv_missing = CloudSentinelUIServer(Path(tmp) / "does_not_exist.db", port=0)
            c_miss, _, _ = _dispatch_http(srv_missing, "GET", "/readyz")
            self.assertEqual(c_miss, 503)

    def test_04_alert_formatters_hmac_ssrf_tlp_airlock_and_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base, gdb, _ = self._new_db(tmp, "alerts.db")
            save_org_profile(gdb.conn, {"organization": "Acme Defense", "tech_stack": ["nginx", "openssl"]})
            gdb.upsert_entity(
                entity_type="vulnerability",
                canonical_name="CVE-2026-77001",
                sub_type="cve",
                source_id="cisa-kev",
                description="Critical nginx HTTP/3 RCE actively exploited in the wild.",
                attributes={"vendor": "nginx", "product": "nginx", "cvss_v3_score": 9.8, "in_cisa_kev": True},
            )
            gdb.upsert_entity(
                entity_type="vulnerability",
                canonical_name="CVE-2026-77002",
                sub_type="cve",
                source_id="cisa-kev",
                description="Restricted partner KEV advisory on openssl.",
                attributes={"vendor": "openssl", "product": "openssl", "cvss_v3_score": 9.1, "in_cisa_kev": True, "tlp": "TLP:RED"},
            )
            base.conn.commit()

            triggers = evaluate_alert_triggers(gdb, hours=24, min_severity="HIGH", stack_only=True)
            self.assertEqual(len(triggers), 2)
            self.assertTrue(all(t["impacts_org_stack"] for t in triggers))

            # Verify all 7 SIEM/SOAR payload formatters + HMAC-SHA256 signing
            for fmt in VALID_ALERT_FORMATS:
                p, hdrs = format_alert_payload(triggers[0], fmt)
                self.assertEqual(hdrs["Content-Type"], "application/json")
                self.assertTrue(p)
            sig = sign_payload_hmac(b'{"hello":"world"}', "top-secret")
            self.assertTrue(sig.startswith("sha256="))

            # SSRF guard blocks private/http endpoints unless allow_private=True
            ok_priv, _ = validate_alert_url("http://127.0.0.1:8088/services/collector", allow_private=False)
            self.assertFalse(ok_priv)
            fake_pub_dns = [(2, 1, 6, "", ("93.184.216.34", 0))]
            with patch("cti.alerting.socket.getaddrinfo", return_value=fake_pub_dns):
                ok_allow, _ = validate_alert_url("https://siem.corp.example/webhook", allow_private=False)
            self.assertTrue(ok_allow)

            captured = []

            def fake_post(url, data=None, headers=None, timeout=10, allow_redirects=True):
                self.assertFalse(allow_redirects)
                captured.append((url, data, headers))
                return _fake_post_ok(200)

            with patch("cti.alerting.socket.getaddrinfo", return_value=fake_pub_dns):
                with patch("cti.alerting.requests.post", side_effect=fake_post):
                    res1 = dispatch_alerts(
                        gdb.conn,
                        triggers,
                        url="https://hooks.soc.example/horus",
                        channel_format="splunk-hec",
                        auth_token="hec-tok-99",
                        signing_secret="hmac-sec",
                    )
                    # Second immediate run skips CVE-2026-77001 via 24h dedup window
                    res2 = dispatch_alerts(
                        gdb.conn,
                        triggers,
                        url="https://hooks.soc.example/horus",
                        channel_format="splunk-hec",
                        auth_token="hec-tok-99",
                        signing_secret="hmac-sec",
                    )

            # TLP:CLEAR alert sent once; TLP:RED alert blocked by governance airlock
            self.assertEqual(res1["sent"], 1)
            self.assertEqual(res1["blocked_tlp"], 1)
            self.assertEqual(res2["sent"], 0)
            self.assertEqual(res2["dedup_skipped"], 1)
            self.assertEqual(len(captured), 1)
            self.assertEqual(captured[0][2]["Authorization"], "Splunk hec-tok-99")
            self.assertTrue(captured[0][2]["X-Horus-Signature-256"].startswith("sha256="))

    def test_05_retention_pruning_preserves_latest_provenance_and_online_backup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base, gdb, db_path = self._new_db(tmp, "retention.db")
            eid, _ = gdb.upsert_entity(
                entity_type="indicator",
                canonical_name="203.0.113.88",
                sub_type="ipv4-addr",
                source_id="abusech-feodo",
            )
            # Insert an aged sync_runs row and an expired http_cache row alongside append-only observation_history
            http_cli = CachedHttpClient(gdb.conn)
            http_cli.close()
            old_ts = "2020-01-01T00:00:00Z"
            with gdb.conn:
                gdb.conn.execute(
                    "INSERT INTO sync_runs (run_timestamp, new_articles, new_cves, new_indicators, notes) VALUES (?, 0, 0, 0, 'old')",
                    (old_ts,),
                )
                gdb.conn.execute(
                    """
                    INSERT OR REPLACE INTO http_cache (
                        cache_key, url, method, status_code, response_body, fetched_at, expires_at
                    ) VALUES ('ck1', 'https://example.org/feed', 'GET', 200, 'ok', ?, ?)
                    """,
                    (old_ts, old_ts),
                )
            base.conn.commit()
            hist_before = gdb.conn.execute(
                "SELECT COUNT(*) FROM observation_history WHERE entity_id = ?", (eid,)
            ).fetchone()[0]

            dry_res = prune_database(gdb.conn, sync_runs_days=30, dry_run=True)
            self.assertTrue(dry_res["observation_history_append_only"])
            self.assertEqual(dry_res["pruned_counts"]["http_cache"], 1)
            self.assertEqual(dry_res["pruned_counts"]["sync_runs"], 1)

            real_res = prune_database(gdb.conn, sync_runs_days=30, dry_run=False, vacuum=True)
            self.assertTrue(real_res["vacuumed"])
            self.assertTrue(real_res["observation_history_append_only"])
            # Strictly immutable append-only observation_history rows remain untouched & protected
            hist_after = gdb.conn.execute(
                "SELECT COUNT(*) FROM observation_history WHERE entity_id = ?", (eid,)
            ).fetchone()[0]
            self.assertEqual(hist_after, hist_before)
            with self.assertRaises(sqlite3.IntegrityError):
                gdb.conn.execute("DELETE FROM observation_history WHERE entity_id = ?", (eid,))
            self.assertEqual(gdb.conn.execute("SELECT COUNT(*) FROM http_cache").fetchone()[0], 0)
            self.assertEqual(gdb.conn.execute("SELECT COUNT(*) FROM sync_runs WHERE run_timestamp = ?", (old_ts,)).fetchone()[0], 0)
            base.conn.commit()

            # Online backup + rotation (max_backups=2)
            bdir = Path(tmp) / "backups"
            b1 = backup_database(db_path, bdir, max_backups=2)
            b2 = backup_database(db_path, bdir, max_backups=2)
            b3 = backup_database(db_path, bdir, max_backups=2)
            self.assertTrue(b1["integrity_ok"] and b2["integrity_ok"] and b3["integrity_ok"])
            self.assertEqual(len(b3["sha256"]), 64)
            self.assertEqual(len(list(bdir.glob("horus_backup_*.db"))), 2)

            chk_conn = sqlite3.connect(b3["backup_path"])
            try:
                self.assertEqual(chk_conn.execute("PRAGMA quick_check").fetchone()[0], "ok")
            finally:
                chk_conn.close()

    def test_06_enterprise_daemon_cycle_cli_and_docker_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base, gdb, db_path = self._new_db(tmp, "daemon.db")
            gdb.upsert_entity(
                entity_type="vulnerability",
                canonical_name="CVE-2026-90001",
                sub_type="cve",
                source_id="cisa-kev",
                attributes={"cvss_v3_score": 9.8, "in_cisa_kev": True},
            )
            base.conn.commit()

            bdir = Path(tmp) / "daemon_backups"
            cycles = run_daemon_loop(
                db_path,
                interval_minutes=1.0,
                max_cycles=1,
                offline=True,
                prune_history_days=90,
                backup_dir=bdir,
                max_backups=3,
                dry_run=False,
            )
            self.assertEqual(len(cycles), 1)
            self.assertTrue(cycles[0]["backup"]["integrity_ok"])

            # Verify CLI subcommands `token`, `alert --dry-run`, `db-prune --dry-run`, `db-backup`
            for argv in (
                ["--db", str(db_path), "--offline", "token", "create", "soc@corp.local", "--role", "analyst"],
                ["--db", str(db_path), "--offline", "token", "list"],
                ["--db", str(db_path), "--offline", "alert", "--dry-run"],
                ["--db", str(db_path), "--offline", "db-prune", "--dry-run"],
                ["--db", str(db_path), "--offline", "db-backup", "--backup-dir", str(bdir)],
                ["--db", str(db_path), "--offline", "daemon", "--max-cycles", "1", "--backup-dir", str(bdir)],
            ):
                with patch("sys.stdout", new=io.StringIO()):
                    rc = horus_intel.main(argv)
                self.assertEqual(rc, 0, f"CLI failed for {argv}")

        # Verify Dockerfile & docker-compose.yml Wave 2 operational settings
        root = Path(__file__).resolve().parent
        dockerfile_txt = (root / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("/readyz", dockerfile_txt)
        self.assertIn("--host", dockerfile_txt)
        self.assertIn("/backups", dockerfile_txt)
        runtime_stage = dockerfile_txt.split("FROM python:3.12-slim AS runtime", 1)[1]
        self.assertNotIn("COPY --chown=horus:horus cti", runtime_stage)

        compose_txt = (root / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("horus-daemon", compose_txt)
        self.assertIn("HORUS_RATE_LIMIT_RPM", compose_txt)
        self.assertIn("HORUS_SEED_ON_EMPTY", compose_txt)
        self.assertIn("horus_backups", compose_txt)
        self.assertNotIn("--history-days", compose_txt)

        # Verify empty DB UI auto-initialization & optional HORUS_SEED_ON_EMPTY seeding
        with tempfile.TemporaryDirectory() as tmp:
            import cloud_sentinel as cs_mod
            from rich.console import Console
            from cti.cli_handlers import _ensure_ui_db_ready

            empty_path = Path(tmp) / "fresh_ui.db"
            base = cs_mod.ThreatIntelDB(db_path=empty_path)
            try:
                with patch.dict("os.environ", {"HORUS_SEED_ON_EMPTY": "1"}):
                    _ensure_ui_db_ready(cs_mod, base, Console(file=io.StringIO()))
                cnt = int(base.conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0])
                self.assertGreater(cnt, 0)
            finally:
                base.close()

    def test_07_bulk_ioc_ttl_expiration_fts_and_domain_snr(self) -> None:
        from cti.cases import create_case, pin_entity_to_case
        from cti.domains import analyze_domain, summarize_all_domains
        from cti.search_index import fts5_search_entities, rebuild_fts5_index
        from cti.threat_feeds import bulk_ioc_tier_attributes

        with tempfile.TemporaryDirectory() as tmp:
            base, gdb, _ = self._new_db(tmp, "snr.db")
            old_ts = "2020-01-01T00:00:00Z"
            bulk_attrs = bulk_ioc_tier_attributes("tor-exit-list")
            self.assertEqual(bulk_attrs["ioc_tier"], "bulk_ephemeral")
            self.assertEqual(bulk_attrs["ttl_days"], 14)

            # 1. Stale unlinked bulk indicator -> should expire without deleting rows
            stale_id, _ = gdb.upsert_entity(
                entity_type="indicator",
                canonical_name="198.51.100.201",
                sub_type="ipv4-addr",
                source_id="mitre-attack",
                observed_at=old_ts,
                collected_at=old_ts,
                attributes={**bulk_attrs, "intel_domains": ["network"]},
            )
            # 2. Stale bulk indicator linked to a threat actor -> MUST stay active
            linked_id, _ = gdb.upsert_entity(
                entity_type="indicator",
                canonical_name="198.51.100.202",
                sub_type="ipv4-addr",
                source_id="mitre-attack",
                observed_at=old_ts,
                collected_at=old_ts,
                attributes={**bulk_attrs, "intel_domains": ["network"]},
            )
            actor_id, _ = gdb.upsert_entity(
                entity_type="threat-actor",
                canonical_name="APT-SNR-Test",
                source_id="mitre-attack",
                observed_at=old_ts,
                collected_at=old_ts,
            )
            gdb.upsert_relationship(
                source_id=linked_id,
                relationship_type="INDICATES",
                target_id=actor_id,
                evidence_source_id="mitre-attack",
                evidence_snippet="Linked to tracked actor",
                observed_at=old_ts,
                collected_at=old_ts,
            )
            # 3. Stale bulk indicator pinned in an analyst case -> MUST stay active
            pinned_id, _ = gdb.upsert_entity(
                entity_type="indicator",
                canonical_name="198.51.100.203",
                sub_type="ipv4-addr",
                source_id="mitre-attack",
                observed_at=old_ts,
                collected_at=old_ts,
                attributes={**bulk_attrs, "intel_domains": ["network"]},
            )
            c_rec = create_case(gdb.conn, title="SNR Hold Case")
            pin_entity_to_case(gdb, c_rec["id"], "198.51.100.203")
            base.conn.commit()
            rebuild_fts5_index(gdb.conn)

            hist_before = int(gdb.conn.execute("SELECT COUNT(*) FROM observation_history").fetchone()[0])
            res = prune_database(gdb.conn, bulk_ioc_ttl_days=14, dry_run=False)
            self.assertEqual(res["expired_bulk_iocs"], 1)
            self.assertTrue(res["observation_history_append_only"])
            # observation_history & entity row remain intact
            self.assertEqual(
                int(gdb.conn.execute("SELECT COUNT(*) FROM observation_history").fetchone()[0]),
                hist_before,
            )
            self.assertIsNotNone(gdb.find_entity(stale_id))

            stale_attrs = json.loads(
                gdb.conn.execute("SELECT attributes_json FROM entities WHERE id = ?", (stale_id,)).fetchone()[0]
            )
            linked_attrs = json.loads(
                gdb.conn.execute("SELECT attributes_json FROM entities WHERE id = ?", (linked_id,)).fetchone()[0]
            )
            pinned_attrs = json.loads(
                gdb.conn.execute("SELECT attributes_json FROM entities WHERE id = ?", (pinned_id,)).fetchone()[0]
            )
            self.assertEqual(stale_attrs["lifecycle_state"], "expired")
            self.assertEqual(linked_attrs["lifecycle_state"], "active")
            self.assertEqual(pinned_attrs["lifecycle_state"], "active")

            # Excluded from FTS5 search & active domain counts, surfaced transparently as expired
            fts_stale, _ = fts5_search_entities(gdb.conn, "198.51.100.201")
            self.assertEqual(fts_stale, [])
            fts_linked, _ = fts5_search_entities(gdb.conn, "198.51.100.202")
            self.assertEqual(len(fts_linked), 1)

            matrix = summarize_all_domains(gdb, days=3650)
            net_row = next(r for r in matrix["domains"] if r["domain"] == "network")
            self.assertEqual(net_row["indicators"], 2)
            self.assertEqual(net_row["expired_bulk_indicators"], 1)

            net_detail = analyze_domain(gdb, "network", days=3650)
            self.assertEqual(net_detail["summary"]["indicators"], 2)
            self.assertEqual(net_detail["summary"]["expired_bulk_indicators"], 1)


if __name__ == "__main__":
    unittest.main()
