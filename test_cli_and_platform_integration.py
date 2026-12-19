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
import email.utils
import hashlib
import json
import sqlite3
import tempfile
import threading
import unittest
from io import StringIO
from pathlib import Path
from typing import List
from unittest.mock import MagicMock, patch

import requests
from requests.adapters import HTTPAdapter

from rich.console import Console

from _test_fixtures import get_shared_portable_cti_fixture_db
from cloud_sentinel import (
    ThreatCollector,
    ThreatIntelDB,
)
from cti.http_client import (
    CachedHttpClient,
    RateLimiter,
    SafeHTTPAdapter,
    SafeHTTPConnection,
    SafeHTTPSConnection,
    SourceSyncMetrics,
    SyncRunSummary,
    get_source_sync_telemetry,
    is_prohibited_ip,
    parse_retry_after,
    resolve_and_validate_destination,
    validate_request_url,
)
from cti.correlator import IntelligenceCorrelator, evaluate_cve_exploitation_context
from cti.database import (
    CTIGraphDB,
    MIGRATION_V5_NAME,
    MIGRATION_V5_VERSION,
    MIGRATION_V6_NAME,
    MIGRATION_V7_NAME,
    rollback_phase3_1_2_migration,
    rollback_phase4b1_2_migration,
    rollback_phase4b2_1_migration,
    run_phase3_1_2_migration,
    run_phase4b1_2_migration,
    run_phase4b2_1_migration,
)
from cti.investigator import CTIInvestigator
from cti.knowledge_base import match_known_entities_in_text, seed_doctrinal_knowledge_base
from cti.migrations import (
    compute_file_sha256,
    verify_sqlite_integrity,
)
from cti.models import (
    export_stix21_bundle,
    validate_validity_interval,
)
from cti.scoring import (
    compute_entity_confidence,
    compute_information_credibility,
    compute_relationship_confidence,
)



class TestPlatformHttpTemporalAndStix(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls._fixture_db_path, cls._fixture_backup_dir = get_shared_portable_cti_fixture_db()

    def test_56_retry_rate_limiting_and_backoff_guardrails(self) -> None:
        """
        Phase 3B: Retry, Rate Limiting, Backoff Guardrails & Failure Isolation.
        Verifies:
          1. Connection timeout: transient timeout retried with backoff.
          2. Connection failure: transient ConnectionError retried.
          3. HTTP 429 Too Many Requests: respects Retry-After header; error not cached as content.
          4. HTTP 500 / 503 Server Error: transient 5xx retried; valid cache not overwritten.
          5. Retry exhaustion: stops after max_retries without infinite loop or storm.
          6. Permanent HTTP 4xx (404, 401, 403, 410): NOT retried (stopped on attempt 0).
          7. Source-specific rate limits: NVD without key (6.0s), NVD with key (0.6s), VT (15s).
          8. URL scheme safety and SSRF validation.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            conn = sqlite3.connect(str(Path(tmpdir) / "test_retry.db"))
            sleep_delays: List[float] = []

            mock_session = MagicMock()
            client = CachedHttpClient(
                conn=conn,
                session=mock_session,
                max_retries=3,
                backoff_factor=0.5,
                sleep_fn=sleep_delays.append,
            )

            # 1. Connection Timeout Retry
            mock_session.get.reset_mock()
            mock_session.get.side_effect = [
                requests.exceptions.Timeout("Read timeout"),
                MagicMock(status_code=200, text="success after timeout", headers={}),
            ]
            res_t = client.get_cached_or_fetch("https://api.example.com/timeout-test")
            self.assertEqual(res_t.status_code, 200)
            self.assertEqual(res_t.text, "success after timeout")
            self.assertEqual(res_t.retries, 1)
            self.assertGreater(len(sleep_delays), 0)

            # 2. Connection Failure Retry
            sleep_delays.clear()
            mock_session.get.reset_mock()
            mock_session.get.side_effect = [
                requests.exceptions.ConnectionError("DNS failure"),
                requests.exceptions.ConnectionError("Connection refused"),
                MagicMock(status_code=200, text="success after conn err", headers={}),
            ]
            res_c = client.get_cached_or_fetch("https://api.example.com/conn-test", max_retries=3)
            self.assertEqual(res_c.status_code, 200)
            self.assertEqual(res_c.retries, 2)
            self.assertEqual(len(sleep_delays), 2)

            # 3. HTTP 429 with Retry-After Header
            sleep_delays.clear()
            mock_session.get.reset_mock()
            mock_resp_429 = MagicMock(status_code=429, text="Rate limited", headers={"Retry-After": "3"})
            mock_resp_200 = MagicMock(status_code=200, text="recovered from 429", headers={})
            mock_session.get.side_effect = [mock_resp_429, mock_resp_200]

            res_429 = client.get_cached_or_fetch("https://api.example.com/rate-limited")
            self.assertEqual(res_429.status_code, 200)
            self.assertEqual(res_429.retries, 1)
            self.assertIn(3.0, sleep_delays)

            # 4. HTTP 429 Exhaustion & Non-Caching
            mock_session.get.reset_mock()
            mock_session.get.side_effect = [
                MagicMock(status_code=429, text="Always rate limited", headers={"Retry-After": "1"}),
                MagicMock(status_code=429, text="Always rate limited", headers={"Retry-After": "1"}),
            ]
            res_429_exhausted = client.get_cached_or_fetch("https://api.example.com/always-429", max_retries=1)
            self.assertEqual(res_429_exhausted.status_code, 429)
            self.assertIn("rate limit", res_429_exhausted.error.lower())

            cur = conn.cursor()
            cached_count_429 = cur.execute("SELECT COUNT(*) FROM http_cache WHERE status_code = 429").fetchone()[0]
            self.assertEqual(cached_count_429, 0)

            # 5. Transient HTTP 500 / 503 Retry and Valid Cache Preservation
            cur.execute(
                """
                INSERT OR REPLACE INTO http_cache (cache_key, url, method, status_code, etag, last_modified, response_body, fetched_at, expires_at)
                VALUES (?, 'https://api.example.com/server-error', 'GET', 200, 'etag-valid', NULL, 'valid cached data', '2026-11-07T00:00:00Z', '2026-11-08T00:00:00Z')
                """,
                (client._make_key("GET", "https://api.example.com/server-error"),),
            )
            conn.commit()

            mock_session.get.reset_mock()
            mock_session.get.side_effect = [
                MagicMock(status_code=503, text="Service Unavailable", headers={}),
                MagicMock(status_code=503, text="Service Unavailable", headers={}),
            ]
            res_503 = client.get_cached_or_fetch("https://api.example.com/server-error", force_refresh=True, max_retries=1)
            self.assertEqual(res_503.status_code, 503)

            cached_row_503 = cur.execute("SELECT response_body, status_code FROM http_cache WHERE url = 'https://api.example.com/server-error'").fetchone()
            self.assertEqual(cached_row_503[1], 200)
            self.assertEqual(cached_row_503[0], "valid cached data")

            # 6. Permanent Client Errors (404, 401, 403, 410) are NOT retried
            mock_session.get.reset_mock()
            mock_session.get.side_effect = None
            mock_session.get.return_value = MagicMock(status_code=404, text="Not Found", headers={})

            res_404 = client.get_cached_or_fetch("https://api.example.com/permanent-404", max_retries=5)
            self.assertEqual(res_404.status_code, 404)
            self.assertEqual(res_404.retries, 0)
            self.assertEqual(mock_session.get.call_count, 1)

            # 7. Retry-After parser helper
            self.assertEqual(parse_retry_after("15"), 15.0)
            self.assertEqual(parse_retry_after(None, default_wait=2.5), 2.5)
            self.assertEqual(parse_retry_after("invalid-string", default_wait=3.0), 3.0)

            # 8. Source-Specific Rate Limits
            limiter = RateLimiter(sleep_fn=lambda s: None)
            self.assertEqual(limiter.host_limits.get("services.nvd.nist.gov"), 6.0)
            self.assertEqual(limiter.host_limits.get("www.virustotal.com"), 15.0)
            self.assertEqual(limiter.host_limits.get("api.greynoise.io"), 1.0)

            limiter_keyed = RateLimiter(sleep_fn=lambda s: None, nvd_api_key="test-nvd-key-1234")
            self.assertEqual(limiter_keyed.host_limits.get("services.nvd.nist.gov"), 0.6)

            # 9. URL Scheme and SSRF validation
            ok_https, _ = validate_request_url("https://www.wiz.io/feed/rss.xml")
            self.assertTrue(ok_https)

            bad_ftp, err_ftp = validate_request_url("ftp://ftp.example.com/feed")
            self.assertFalse(bad_ftp)
            self.assertIn("scheme", err_ftp.lower())

            bad_ssrf, err_ssrf = validate_request_url("http://169.254.169.254/latest/meta-data")
            self.assertFalse(bad_ssrf)
            self.assertIn("blocked", err_ssrf.lower())

            conn.close()


    def test_57_collector_failure_isolation_and_observability(self) -> None:
        """
        Phase 3B & 3D: Collector Failure Isolation & Synchronization Observability.
        Verifies:
          1. Failure isolation: one collector failing does NOT terminate the sync process.
          2. Malformed RSS feed: bozo XML feed is isolated and reported as note, other feeds succeed.
          3. Synchronization status: PARTIAL_SUCCESS when some succeed and some fail;
             FAILED when all fail; SUCCESS when all succeed; CACHE_REUSE when 304.
          4. Metrics tracking: SourceSyncMetrics and SyncRunSummary capture requests,
             hits, misses, status codes, duration, and record deltas.
          5. Update of sources.last_synced_at timestamp in SQLite.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_iso.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            conn = legacy_db.conn
            CTIGraphDB(conn=conn)

            mock_session = MagicMock()

            def mock_get(url, *args, **kwargs):
                if "wiz.io" in url:
                    raise requests.exceptions.ConnectionError("Failed to resolve www.wiz.io")
                if "datadog" in url:
                    xml = """<?xml version="1.0" encoding="UTF-8"?>
                    <rss version="2.0">
                      <channel>
                        <title>Datadog Security Labs</title>
                        <item>
                          <title>Kubernetes Cluster Takeover via Misconfigured ServiceAccount</title>
                          <link>https://securitylabs.datadoghq.com/articles/k8s-takeover</link>
                          <description>Analysis of T1580 and T1619 Kubernetes cloud exploitation</description>
                          <pubDate>Wed, 28 Oct 2026 12:00:00 GMT</pubDate>
                        </item>
                      </channel>
                    </rss>"""
                    return MagicMock(status_code=200, text=xml, headers={})
                if "unit42" in url:
                    return MagicMock(status_code=200, text="<<<BROKEN MALFORMED XML FEED>>>", headers={})
                return MagicMock(status_code=404, text="Not found", headers={})

            mock_session.get.side_effect = mock_get

            client = CachedHttpClient(
                conn=conn,
                session=mock_session,
                max_retries=1,
                sleep_fn=lambda s: None,
            )

            collector = ThreatCollector(db=legacy_db, console=Console(file=StringIO()), http_client=client)
            summary = SyncRunSummary(run_timestamp="2026-11-07T12:00:00Z", start_time="2026-11-07T12:00:00Z")

            new_cnt, errors = collector.ingest_rss_feeds(summary=summary)

            self.assertGreaterEqual(new_cnt, 1)
            self.assertTrue(any("wiz" in e.lower() for e in errors))
            self.assertTrue(any("unit 42" in e.lower() or "malformed" in e.lower() for e in errors))

            row_article = conn.execute("SELECT title, source FROM articles WHERE url LIKE '%k8s-takeover%'").fetchone()
            self.assertIsNotNone(row_article)
            self.assertEqual(row_article[1], "Datadog Security Labs")

            summary.finalize(new_articles=new_cnt, errors=errors)
            self.assertEqual(summary.overall_status, "PARTIAL_SUCCESS")

            metrics_datadog = summary.sources.get("datadog-rss")
            self.assertIsNotNone(metrics_datadog)
            self.assertEqual(metrics_datadog.status, "SUCCESS")
            self.assertEqual(metrics_datadog.new_records, 1)

            metrics_wiz = summary.sources.get("wiz-rss")
            self.assertIsNotNone(metrics_wiz)
            self.assertEqual(metrics_wiz.status, "FAILED")

            metrics_unit42 = summary.sources.get("unit42-rss")
            self.assertIsNotNone(metrics_unit42)
            self.assertEqual(metrics_unit42.status, "FAILED")

            report_str = summary.format_console_report()
            self.assertIn("PARTIAL_SUCCESS", report_str)
            self.assertIn("datadog-rss", report_str)

            cur = conn.cursor()
            cur.execute("SELECT last_synced_at FROM sources WHERE id = 'datadog-rss'")
            last_sync_dd = cur.fetchone()[0]
            self.assertIsNotNone(last_sync_dd)

            legacy_db.close()


    def test_58_incremental_synchronization_and_provenance_preservation(self) -> None:
        """
        Phase 3C: Incremental Synchronization & Observation Provenance Preservation.
        Verifies:
          1. Unchanged content is not reprocessed: repeated sync on 304 Not Modified
             does NOT create duplicate entities or artificial rows in observation_history.
          2. Changed content is processed: new articles/CVEs increment records properly.
          3. Original publication timestamps and provenance are preserved.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_incr.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            conn = legacy_db.conn
            CTIGraphDB(conn=conn)

            xml_feed_v1 = """<?xml version="1.0" encoding="UTF-8"?>
            <rss version="2.0">
              <channel>
                <title>Wiz Cloud Threat Research</title>
                <item>
                  <title>Breaking Cloud Boundaries: IAM Role Chaining in AWS</title>
                  <link>https://www.wiz.io/blog/iam-role-chaining</link>
                  <description>Research detailing T1580 and T1087.004 IAM role chaining</description>
                  <pubDate>Mon, 15 Oct 2026 09:30:00 GMT</pubDate>
                </item>
              </channel>
            </rss>"""

            mock_session = MagicMock()
            mock_session.get.return_value = MagicMock(
                status_code=200,
                text=xml_feed_v1,
                headers={"ETag": '"feed-v1"', "Last-Modified": "Mon, 15 Oct 2026 09:30:00 GMT"},
            )

            client = CachedHttpClient(conn=conn, session=mock_session, sleep_fn=lambda s: None)
            collector = ThreatCollector(db=legacy_db, console=Console(file=StringIO()), http_client=client)

            summary1 = SyncRunSummary(run_timestamp="2026-11-07T13:00:00Z", start_time="2026-11-07T13:00:00Z")
            cnt1, _ = collector.ingest_rss_feeds(summary=summary1)
            self.assertGreaterEqual(cnt1, 1)

            initial_articles = conn.execute("SELECT COUNT(*) FROM articles").fetchone()[0]

            mock_session.get.reset_mock()
            mock_session.get.return_value = MagicMock(status_code=304, text="", headers={"ETag": '"feed-v1"'})

            summary2 = SyncRunSummary(run_timestamp="2026-11-07T14:00:00Z", start_time="2026-11-07T14:00:00Z")
            cnt2, _ = collector.ingest_rss_feeds(summary=summary2)

            self.assertEqual(cnt2, 0)
            final_articles = conn.execute("SELECT COUNT(*) FROM articles").fetchone()[0]
            self.assertEqual(initial_articles, final_articles)

            summary2.finalize(new_articles=cnt2)
            self.assertEqual(summary2.overall_status, "CACHE_REUSE")

            row_art = conn.execute("SELECT published_at FROM articles WHERE url = 'https://www.wiz.io/blog/iam-role-chaining'").fetchone()
            self.assertIsNotNone(row_art)
            self.assertEqual(row_art[0], "2026-10-15")

            legacy_db.close()


    def test_59_cache_persistence_restart_and_concurrent_access(self) -> None:
        """
        Phase 3A & 3B: Cache Persistence Across Application Restart & Thread Safety.
        Verifies:
          1. Cache persistence after closing connection and restarting client.
          2. Thread-safe concurrent access without SQLite lock contention.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_concurr.db"

            conn1 = sqlite3.connect(str(db_path))
            mock_sess1 = MagicMock()
            mock_sess1.get.return_value = MagicMock(
                status_code=200,
                text="persistent response payload",
                headers={"ETag": '"persist-1"'},
            )
            client1 = CachedHttpClient(conn=conn1, session=mock_sess1, sleep_fn=lambda s: None)
            res1 = client1.get_cached_or_fetch("https://api.example.com/persistent-test", ttl_seconds=7200)
            self.assertFalse(res1.from_cache)
            conn1.close()

            conn2 = sqlite3.connect(str(db_path), check_same_thread=False)
            mock_sess2 = MagicMock()
            client2 = CachedHttpClient(conn=conn2, session=mock_sess2, sleep_fn=lambda s: None)

            res2 = client2.get_cached_or_fetch("https://api.example.com/persistent-test", ttl_seconds=7200)
            self.assertTrue(res2.from_cache)
            self.assertEqual(res2.text, "persistent response payload")
            self.assertEqual(mock_sess2.get.call_count, 0)

            threads = []
            errors: List[Exception] = []

            def worker(thread_idx: int) -> None:
                try:
                    mock_sess = MagicMock()
                    mock_sess.get.return_value = MagicMock(
                        status_code=200,
                        text=f"thread-{thread_idx}-payload",
                        headers={},
                    )
                    thread_client = CachedHttpClient(conn=conn2, session=mock_sess, sleep_fn=lambda s: None)
                    url = f"https://api.example.com/thread-{thread_idx % 3}"
                    for _ in range(5):
                        r = thread_client.get_cached_or_fetch(url, ttl_seconds=60)
                        self.assertEqual(r.status_code, 200)
                except Exception as exc:
                    errors.append(exc)

            for i in range(8):
                t = threading.Thread(target=worker, args=(i,))
                threads.append(t)
                t.start()

            for t in threads:
                t.join()

            self.assertEqual(len(errors), 0)

            conn2.close()


    def test_60_retry_after_compliance_and_deferred_execution(self) -> None:
        """
        Phase 3.1 Requirement 1: Retry-After Compliance, No Early Retries, and Deferred Requests.
        Verifies:
          1. Retry-After: 30 is parsed as 30.0s and never retried earlier than requested.
          2. Retry-After: 3600 exceeds max_retry_after_wait (60s), so the request is deferred
             without synchronous retry, with retry eligibility timestamp recorded.
          3. HTTP-date Retry-After calculates accurate non-negative wait time.
          4. Invalid Retry-After falls back to bounded exponential backoff.
          5. Repeated 429s exhaust retries safely without infinite loops.
          6. Tests run deterministically with zero real-clock sleep.
        """
        # 1. Direct parser verification
        self.assertEqual(parse_retry_after("30"), 30.0)
        self.assertEqual(parse_retry_after("3600"), 3600.0)
        self.assertIsNone(parse_retry_after("invalid-nan"))
        self.assertIsNone(parse_retry_after("-15"))
        self.assertIsNone(parse_retry_after(""))

        # HTTP-date verification
        now_fixed = dt.datetime(2026, 11, 7, 12, 0, 0, tzinfo=dt.timezone.utc)
        target_fixed = dt.datetime(2026, 11, 7, 12, 1, 30, tzinfo=dt.timezone.utc)
        date_str = email.utils.format_datetime(target_fixed)
        parsed_date_wait = parse_retry_after(date_str, now_fn=lambda: now_fixed)
        self.assertEqual(parsed_date_wait, 90.0)

        # 2. Retry-After: 30 execution in CachedHttpClient
        with tempfile.TemporaryDirectory() as tmpdir:
            conn = sqlite3.connect(str(Path(tmpdir) / "test_ra.db"))
            mock_session = MagicMock()
            sleeps: List[float] = []

            # 1st call returns 429 with Retry-After: 30; 2nd call returns 200 OK
            resp_429 = MagicMock(status_code=429, text="Too Many Requests", headers={"Retry-After": "30"})
            resp_200 = MagicMock(status_code=200, text="Success after wait", headers={"ETag": '"v1"'})
            mock_session.get.side_effect = [resp_429, resp_200]

            client = CachedHttpClient(
                conn=conn,
                session=mock_session,
                max_retries=2,
                max_retry_after_wait=60.0,
                sleep_fn=sleeps.append,
            )

            res = client.get_cached_or_fetch("https://api.example.com/rate-test-30")
            self.assertEqual(res.status_code, 200)
            self.assertEqual(res.text, "Success after wait")
            self.assertEqual(res.retries, 1)
            self.assertFalse(res.is_deferred)
            # Must have slept EXACTLY 30.0s (never less!)
            self.assertEqual(len(sleeps), 1)
            self.assertEqual(sleeps[0], 30.0)
            self.assertEqual(mock_session.get.call_count, 2)

            # 3. Retry-After: 3600 exceeds max_retry_after_wait -> DEFERRED
            mock_session.reset_mock()
            sleeps.clear()
            resp_429_long = MagicMock(status_code=429, text="Long rate limit", headers={"Retry-After": "3600"})
            mock_session.get.side_effect = None
            mock_session.get.return_value = resp_429_long

            metrics = SourceSyncMetrics(source_id="test-source")
            res_defer = client.get_cached_or_fetch(
                "https://api.example.com/rate-test-3600",
                metrics=metrics,
            )
            self.assertEqual(res_defer.status_code, 429)
            self.assertTrue(res_defer.is_deferred)
            self.assertEqual(res_defer.retry_after_delay, 3600.0)
            self.assertIsNotNone(res_defer.retry_eligible_at)
            self.assertIn("deferred until", res_defer.error.lower())
            # Must NOT sleep synchronously for 3600 seconds, and must NOT retry early!
            self.assertEqual(len(sleeps), 0)
            self.assertEqual(mock_session.get.call_count, 1)
            self.assertEqual(metrics.status, "DEFERRED")

            # 4. HTTP-date Retry-After execution
            mock_session.reset_mock()
            sleeps.clear()
            # Server returns HTTP-date 45 seconds ahead
            resp_429_date = MagicMock(
                status_code=429,
                text="Rate limited by date",
                headers={"Retry-After": email.utils.format_datetime(dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=45))},
            )
            resp_200_date = MagicMock(status_code=200, text="Success after date wait", headers={})
            mock_session.get.side_effect = [resp_429_date, resp_200_date]

            res_date = client.get_cached_or_fetch("https://api.example.com/rate-test-date")
            self.assertEqual(res_date.status_code, 200)
            self.assertEqual(len(sleeps), 1)
            # Sleep must be approximately 45s (between 43 and 47)
            self.assertGreaterEqual(sleeps[0], 43.0)
            self.assertLessEqual(sleeps[0], 47.0)

            # 5. Invalid Retry-After falls back to exponential backoff
            mock_session.reset_mock()
            sleeps.clear()
            resp_429_invalid = MagicMock(status_code=429, text="Invalid RA", headers={"Retry-After": "invalid-str"})
            resp_200_fallback = MagicMock(status_code=200, text="Success fallback", headers={})
            mock_session.get.side_effect = [resp_429_invalid, resp_200_fallback]

            res_fb = client.get_cached_or_fetch("https://api.example.com/rate-test-fallback")
            self.assertEqual(res_fb.status_code, 200)
            self.assertEqual(len(sleeps), 1)
            self.assertEqual(sleeps[0], 0.5)  # backoff_factor * (2**0) = 0.5

            # 6. Retry exhaustion on repeated 429
            mock_session.reset_mock()
            sleeps.clear()
            mock_session.get.side_effect = None
            mock_session.get.return_value = MagicMock(status_code=429, text="Persistent 429", headers={"Retry-After": "5"})

            res_exhaust = client.get_cached_or_fetch("https://api.example.com/rate-test-exhaust", max_retries=2)
            self.assertEqual(res_exhaust.status_code, 429)
            self.assertFalse(res_exhaust.is_deferred)
            self.assertEqual(res_exhaust.retries, 2)
            self.assertIn("retries exhausted", res_exhaust.error.lower())
            self.assertEqual(len(sleeps), 2)
            self.assertEqual(mock_session.get.call_count, 3)  # Initial + 2 retries

            conn.close()


    def test_61_http_cache_isolation_vary_and_ssrf_redirect_protection(self) -> None:
        """
        Phase 3.1 Requirement 2: HTTP Cache Isolation, Vary: *, and SSRF Redirect Protection.
        Verifies:
          1. Same URL with different Accept headers produces distinct cache keys and payloads.
          2. Different source_id values maintain independent cache partitions.
          3. Authenticated contexts (Authorization / API key) are cryptographically isolated
             via SHA-256 fingerprint without storing raw credentials in SQLite.
          4. Vary: * responses are never cached, per RFC 7234/9111.
          5. Redirect to unsafe destination (169.254.169.254, 127.0.0.1, file://) is blocked.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            conn = sqlite3.connect(str(Path(tmpdir) / "test_iso_cache.db"))
            mock_session = MagicMock()
            client = CachedHttpClient(conn=conn, session=mock_session, sleep_fn=lambda s: None)

            # 1. Representation Header Isolation (Accept: application/json vs text/xml)
            test_url = "https://api.example.com/representation-resource"

            def mock_rep_get(url, headers=None, **kwargs):
                hdr = headers or {}
                accept = hdr.get("Accept", "")
                if "json" in accept:
                    return MagicMock(status_code=200, text='{"format": "json"}', headers={"ETag": '"j1"'})
                elif "xml" in accept:
                    return MagicMock(status_code=200, text="<format>xml</format>", headers={"ETag": '"x1"'})
                return MagicMock(status_code=200, text="default-text", headers={})

            mock_session.get.side_effect = mock_rep_get

            res_json = client.get_cached_or_fetch(test_url, headers={"Accept": "application/json"})
            self.assertEqual(res_json.text, '{"format": "json"}')
            self.assertFalse(res_json.from_cache)

            res_xml = client.get_cached_or_fetch(test_url, headers={"Accept": "text/xml"})
            self.assertEqual(res_xml.text, "<format>xml</format>")
            self.assertFalse(res_xml.from_cache)

            # Subsequent JSON fetch hits JSON cache
            mock_session.get.reset_mock()
            res_json_cached = client.get_cached_or_fetch(test_url, headers={"Accept": "application/json"})
            self.assertEqual(res_json_cached.text, '{"format": "json"}')
            self.assertTrue(res_json_cached.from_cache)
            self.assertEqual(mock_session.get.call_count, 0)

            # Subsequent XML fetch hits XML cache
            res_xml_cached = client.get_cached_or_fetch(test_url, headers={"Accept": "text/xml"})
            self.assertEqual(res_xml_cached.text, "<format>xml</format>")
            self.assertTrue(res_xml_cached.from_cache)
            self.assertEqual(mock_session.get.call_count, 0)

            # 2. Source-ID Cache Isolation
            feed_url = "https://threats.example.com/feed.xml"
            mock_session.get.side_effect = None
            mock_session.get.return_value = MagicMock(status_code=200, text="feed-content", headers={})

            res_s1 = client.get_cached_or_fetch(feed_url, source_id="source-alpha")
            res_s2 = client.get_cached_or_fetch(feed_url, source_id="source-beta")
            self.assertFalse(res_s1.from_cache)
            self.assertFalse(res_s2.from_cache)
            self.assertEqual(mock_session.get.call_count, 2)

            # 3. Authenticated Context Isolation & Secret Non-Persistence
            auth_url = "https://api.example.com/user-data"

            def mock_auth_get(url, headers=None, **kwargs):
                hdr = headers or {}
                auth = hdr.get("Authorization", "")
                if "alice-secret-token" in auth:
                    return MagicMock(status_code=200, text="alice-private-data", headers={})
                elif "bob-secret-token" in auth:
                    return MagicMock(status_code=200, text="bob-private-data", headers={})
                return MagicMock(status_code=200, text="anonymous-data", headers={})

            mock_session.get.reset_mock()
            mock_session.get.side_effect = mock_auth_get

            r_alice = client.get_cached_or_fetch(auth_url, headers={"Authorization": "Bearer alice-secret-token"})
            r_bob = client.get_cached_or_fetch(auth_url, headers={"Authorization": "Bearer bob-secret-token"})
            r_anon = client.get_cached_or_fetch(auth_url)

            self.assertEqual(r_alice.text, "alice-private-data")
            self.assertEqual(r_bob.text, "bob-private-data")
            self.assertEqual(r_anon.text, "anonymous-data")
            self.assertFalse(r_alice.from_cache)
            self.assertFalse(r_bob.from_cache)
            self.assertFalse(r_anon.from_cache)

            # Alice again hits Alice's cache, not Bob's or Anon's
            r_alice_cached = client.get_cached_or_fetch(auth_url, headers={"Authorization": "Bearer alice-secret-token"})
            self.assertEqual(r_alice_cached.text, "alice-private-data")
            self.assertTrue(r_alice_cached.from_cache)

            # Verify that raw secret tokens are NEVER stored in SQLite http_cache table
            cur = conn.cursor()
            all_cached_text = [str(r[0]) for r in cur.execute("SELECT response_body FROM http_cache").fetchall()]
            all_cached_keys = [str(r[0]) for r in cur.execute("SELECT cache_key FROM http_cache").fetchall()]
            for txt in all_cached_text + all_cached_keys:
                self.assertNotIn("alice-secret-token", txt)
                self.assertNotIn("bob-secret-token", txt)

            # 4. Vary: * Response Handling (Must NOT be cached per RFC 7234)
            vary_url = "https://api.example.com/dynamic-vary"
            mock_session.get.reset_mock()
            mock_session.get.side_effect = [
                MagicMock(status_code=200, text="dynamic-version-1", headers={"Vary": "*"}),
                MagicMock(status_code=200, text="dynamic-version-2", headers={"Vary": "*"}),
            ]

            r_vary1 = client.get_cached_or_fetch(vary_url)
            self.assertEqual(r_vary1.text, "dynamic-version-1")
            self.assertFalse(r_vary1.from_cache)

            # Row should NOT exist in http_cache
            row_vary = cur.execute("SELECT COUNT(*) FROM http_cache WHERE url = ?", (vary_url,)).fetchone()[0]
            self.assertEqual(row_vary, 0)

            # Second request must miss cache and fetch version 2
            r_vary2 = client.get_cached_or_fetch(vary_url)
            self.assertEqual(r_vary2.text, "dynamic-version-2")
            self.assertFalse(r_vary2.from_cache)
            self.assertEqual(mock_session.get.call_count, 2)

            # 5. Redirect SSRF Protection
            redirect_url = "https://api.example.com/rss-feed"
            # 302 Redirect pointing to AWS metadata endpoint
            resp_redirect_metadata = MagicMock(
                status_code=302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            )
            mock_session.get.side_effect = [resp_redirect_metadata]

            res_ssrf_meta = client.get_cached_or_fetch(redirect_url)
            self.assertEqual(res_ssrf_meta.status_code, 0)
            self.assertFalse(res_ssrf_meta.from_cache)
            self.assertIn("blocked unsafe redirect destination", res_ssrf_meta.error.lower())
            self.assertIn("169.254.169.254", res_ssrf_meta.error.lower())

            # Redirect pointing to localhost
            resp_redirect_loopback = MagicMock(
                status_code=301,
                headers={"Location": "http://127.0.0.1:8080/internal"},
            )
            mock_session.get.side_effect = [resp_redirect_loopback]
            res_ssrf_loop = client.get_cached_or_fetch(redirect_url)
            self.assertEqual(res_ssrf_loop.status_code, 0)
            self.assertIn("blocked unsafe redirect destination", res_ssrf_loop.error.lower())
            self.assertIn("127.0.0.1", res_ssrf_loop.error.lower())

            conn.close()


    def test_62_synchronization_timestamp_semantics_and_failure_isolation(self) -> None:
        """
        Phase 3.1 Requirement 3: Synchronization Timestamp Semantics & Failure Isolation.
        Verifies:
          1. Successful synchronization updates sources.last_synced_at.
          2. Successful synchronization with no new data updates sources.last_synced_at.
          3. Failed synchronization does NOT update sources.last_synced_at, preserving historical value.
          4. Partial synchronization updates only successful sources, preserving failed sources.
          5. Cache-only synchronization (HTTP 304) updates sources.last_synced_at with CACHE_REUSE.
          6. get_source_sync_telemetry distinguishes last attempted from last successful synchronization.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_sync_ts.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            conn = legacy_db.conn
            CTIGraphDB(conn=conn)

            # Seed an explicit historical last_synced_at for wiz-rss
            historical_ts = "2026-10-01T00:00:00Z"
            conn.execute("UPDATE sources SET last_synced_at = ? WHERE id = 'wiz-rss'", (historical_ts,))
            conn.commit()

            cur = conn.cursor()
            initial_wiz_ts = cur.execute("SELECT last_synced_at FROM sources WHERE id = 'wiz-rss'").fetchone()[0]
            self.assertEqual(initial_wiz_ts, historical_ts)

            mock_session = MagicMock()
            client = CachedHttpClient(conn=conn, session=mock_session, sleep_fn=lambda s: None)
            collector = ThreatCollector(db=legacy_db, console=Console(file=StringIO()), http_client=client)

            # Scenario 1 & 4: Partial Synchronization (Datadog succeeds, Wiz fails with ConnectionError)
            def mock_get(url, *args, **kwargs):
                if "wiz.io" in url:
                    raise requests.exceptions.ConnectionError("DNS failure resolving wiz.io")
                if "datadog" in url:
                    xml = """<?xml version="1.0" encoding="UTF-8"?>
                    <rss version="2.0"><channel><title>Datadog Security Labs</title>
                    <item>
                      <title>K8s Misconfig Pod Escape</title>
                      <link>https://securitylabs.datadoghq.com/articles/k8s-escape</link>
                      <description>T1580 Kubernetes Pod escape analysis</description>
                      <pubDate>Wed, 28 Oct 2026 12:00:00 GMT</pubDate>
                    </item></channel></rss>"""
                    return MagicMock(status_code=200, text=xml, headers={})
                return MagicMock(status_code=404, text="Not Found", headers={})

            mock_session.get.side_effect = mock_get

            summary_run1 = SyncRunSummary(run_timestamp="2026-11-07T14:00:00Z", start_time="2026-11-07T14:00:00Z")
            new_cnt1, errors1 = collector.ingest_rss_feeds(summary=summary_run1)
            summary_run1.finalize(new_articles=new_cnt1, errors=errors1)

            # Save summary to sync_runs
            conn.execute(
                "INSERT INTO sync_runs (run_timestamp, new_articles, new_cves, new_indicators, notes) VALUES (?, ?, ?, ?, ?)",
                (summary_run1.run_timestamp, new_cnt1, 0, 0, json.dumps(summary_run1.to_dict())),
            )
            conn.commit()

            self.assertEqual(summary_run1.overall_status, "PARTIAL_SUCCESS")

            # Verify Datadog succeeded and updated last_synced_at
            dd_synced = cur.execute("SELECT last_synced_at FROM sources WHERE id = 'datadog-rss'").fetchone()[0]
            self.assertIsNotNone(dd_synced)

            # Verify Wiz failed and preserved historical timestamp EXACTLY
            wiz_synced = cur.execute("SELECT last_synced_at FROM sources WHERE id = 'wiz-rss'").fetchone()[0]
            self.assertEqual(wiz_synced, historical_ts)

            # Verify get_source_sync_telemetry distinguishes last attempted from last successful
            wiz_telem = get_source_sync_telemetry(conn, "wiz-rss")
            self.assertEqual(wiz_telem["last_successful_sync_at"], historical_ts)
            self.assertEqual(wiz_telem["last_status"], "FAILED")
            self.assertIsNotNone(wiz_telem["last_attempted_sync_at"])
            self.assertIn("wiz.io", wiz_telem["last_error"].lower())

            # Scenario 2: Successful synchronization with no new data (fresh server fetch, zero new records)
            client.clear_cache_for_url("https://securitylabs.datadoghq.com/rss/feed.xml", source_id="datadog-rss")
            summary_run2 = SyncRunSummary(run_timestamp="2026-11-07T15:00:00Z", start_time="2026-11-07T15:00:00Z")
            new_cnt2, errors2 = collector.ingest_rss_feeds(summary=summary_run2)
            summary_run2.finalize(new_articles=new_cnt2, errors=errors2)
            conn.execute(
                "INSERT INTO sync_runs (run_timestamp, new_articles, new_cves, new_indicators, notes) VALUES (?, ?, ?, ?, ?)",
                (summary_run2.run_timestamp, new_cnt2, 0, 0, json.dumps(summary_run2.to_dict())),
            )
            conn.commit()

            self.assertEqual(new_cnt2, 0)
            dd_metric2 = summary_run2.sources.get("datadog-rss")
            self.assertEqual(dd_metric2.status, "SUCCESS_NO_NEW_DATA")

            # Scenario 3: Failed synchronization (all sources fail without cached fallback)
            conn.execute("DELETE FROM http_cache")
            conn.commit()
            mock_session.get.side_effect = requests.exceptions.ConnectionError("Global network offline")
            summary_run3 = SyncRunSummary(run_timestamp="2026-11-07T16:00:00Z", start_time="2026-11-07T16:00:00Z")
            new_cnt3, errors3 = collector.ingest_rss_feeds(summary=summary_run3)
            summary_run3.finalize(new_articles=new_cnt3, errors=errors3)
            conn.execute(
                "INSERT INTO sync_runs (run_timestamp, new_articles, new_cves, new_indicators, notes) VALUES (?, ?, ?, ?, ?)",
                (summary_run3.run_timestamp, new_cnt3, 0, 0, json.dumps(summary_run3.to_dict())),
            )
            conn.commit()

            self.assertEqual(summary_run3.overall_status, "FAILED")
            # Verify Wiz historical timestamp remains completely untouched after failure
            wiz_ts_after_failure = cur.execute("SELECT last_synced_at FROM sources WHERE id = 'wiz-rss'").fetchone()[0]
            self.assertEqual(wiz_ts_after_failure, historical_ts)

            # Scenario 5: Cache-only synchronization (HTTP 304 Not Modified)
            mock_session.get.side_effect = None
            mock_session.get.return_value = MagicMock(status_code=304, text="", headers={"ETag": '"v1"'})

            summary_run4 = SyncRunSummary(run_timestamp="2026-11-07T17:00:00Z", start_time="2026-11-07T17:00:00Z")
            new_cnt4, errors4 = collector.ingest_rss_feeds(summary=summary_run4)
            summary_run4.finalize(new_articles=new_cnt4, errors=errors4)
            conn.execute(
                "INSERT INTO sync_runs (run_timestamp, new_articles, new_cves, new_indicators, notes) VALUES (?, ?, ?, ?, ?)",
                (summary_run4.run_timestamp, new_cnt4, 0, 0, json.dumps(summary_run4.to_dict())),
            )
            conn.commit()

            self.assertEqual(summary_run4.overall_status, "CACHE_REUSE")
            dd_metric4 = summary_run4.sources.get("datadog-rss")
            self.assertEqual(dd_metric4.status, "CACHE_REUSE")

            legacy_db.close()


    def test_63_dynamic_vary_handling(self) -> None:
        """
        Phase 3.1.1 Requirement 1: Dynamic HTTP Vary Handling.
        Verifies:
          1. Vary: Origin produces distinct cached representations per Origin.
          2. Vary: User-Agent produces distinct cached representations per User-Agent.
          3. Vary: Cookie isolates representations and NEVER persists raw cookies in plaintext in SQLite.
          4. Multiple Vary fields (e.g. Vary: Origin, User-Agent) require all fields to match.
          5. Identical request header values hit cache; different request header values miss cache.
          6. Vary: * is treated as uncacheable and bypassed.
          7. Unsupported or malformed Vary values (spaces inside field name, invalid tokens) bypass caching safely.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            conn = sqlite3.connect(str(Path(tmpdir) / "test_vary.db"))
            mock_session = MagicMock()
            client = CachedHttpClient(conn=conn, session=mock_session, sleep_fn=lambda s: None)

            # --- 1. Vary: Origin ---
            url_origin = "https://api.example.com/cors-resource"
            def mock_origin_get(url, headers=None, **kwargs):
                hdr = headers or {}
                orig = hdr.get("Origin", "")
                if orig == "https://app-a.com":
                    return MagicMock(status_code=200, text="body-app-a", headers={"Vary": "Origin", "ETag": '"ea"'})
                elif orig == "https://app-b.com":
                    return MagicMock(status_code=200, text="body-app-b", headers={"Vary": "Origin", "ETag": '"eb"'})
                return MagicMock(status_code=200, text="body-default", headers={"Vary": "Origin"})

            mock_session.get.side_effect = mock_origin_get

            # First fetch with app-a
            r_a1 = client.get_cached_or_fetch(url_origin, headers={"Origin": "https://app-a.com"})
            self.assertEqual(r_a1.text, "body-app-a")
            self.assertFalse(r_a1.from_cache)

            # Subsequent fetch with app-a hits cache
            mock_session.get.reset_mock()
            r_a2 = client.get_cached_or_fetch(url_origin, headers={"Origin": "https://app-a.com"})
            self.assertEqual(r_a2.text, "body-app-a")
            self.assertTrue(r_a2.from_cache)
            self.assertEqual(mock_session.get.call_count, 0)

            # Fetch with app-b misses app-a's cache and fetches fresh
            r_b1 = client.get_cached_or_fetch(url_origin, headers={"Origin": "https://app-b.com"})
            self.assertEqual(r_b1.text, "body-app-b")
            self.assertFalse(r_b1.from_cache)
            self.assertEqual(mock_session.get.call_count, 1)

            # Subsequent fetch with app-b hits app-b's cache
            mock_session.get.reset_mock()
            r_b2 = client.get_cached_or_fetch(url_origin, headers={"Origin": "https://app-b.com"})
            self.assertEqual(r_b2.text, "body-app-b")
            self.assertTrue(r_b2.from_cache)
            self.assertEqual(mock_session.get.call_count, 0)

            # --- 2. Vary: User-Agent ---
            url_ua = "https://api.example.com/device-content"
            def mock_ua_get(url, headers=None, **kwargs):
                hdr = headers or {}
                ua = hdr.get("User-Agent", "")
                if "Mobile" in ua:
                    return MagicMock(status_code=200, text="mobile-view", headers={"Vary": "User-Agent"})
                return MagicMock(status_code=200, text="desktop-view", headers={"Vary": "User-Agent"})

            mock_session.get.side_effect = mock_ua_get
            mock_session.get.reset_mock()

            r_desktop = client.get_cached_or_fetch(url_ua, headers={"User-Agent": "DesktopBrowser/1.0"})
            self.assertEqual(r_desktop.text, "desktop-view")
            self.assertFalse(r_desktop.from_cache)

            r_mobile = client.get_cached_or_fetch(url_ua, headers={"User-Agent": "MobileDevice/2.0"})
            self.assertEqual(r_mobile.text, "mobile-view")
            self.assertFalse(r_mobile.from_cache)

            # Both hit their respective caches
            mock_session.get.reset_mock()
            r_desktop_cached = client.get_cached_or_fetch(url_ua, headers={"User-Agent": "DesktopBrowser/1.0"})
            self.assertEqual(r_desktop_cached.text, "desktop-view")
            self.assertTrue(r_desktop_cached.from_cache)

            r_mobile_cached = client.get_cached_or_fetch(url_ua, headers={"User-Agent": "MobileDevice/2.0"})
            self.assertEqual(r_mobile_cached.text, "mobile-view")
            self.assertTrue(r_mobile_cached.from_cache)
            self.assertEqual(mock_session.get.call_count, 0)

            # --- 3. Vary: Cookie & Secret Non-Persistence ---
            url_cookie = "https://api.example.com/session-profile"
            cookie_secret = "session_token_xyz_98765_super_secret"

            def mock_cookie_get(url, headers=None, **kwargs):
                hdr = headers or {}
                ck = hdr.get("Cookie", "")
                if cookie_secret in ck:
                    return MagicMock(status_code=200, text="secret-profile-data", headers={"Vary": "Cookie"})
                return MagicMock(status_code=200, text="anonymous-profile", headers={"Vary": "Cookie"})

            mock_session.get.side_effect = mock_cookie_get
            mock_session.get.reset_mock()

            r_ck1 = client.get_cached_or_fetch(url_cookie, headers={"Cookie": f"auth={cookie_secret}"})
            self.assertEqual(r_ck1.text, "secret-profile-data")
            self.assertFalse(r_ck1.from_cache)

            # Identical cookie hits cache
            mock_session.get.reset_mock()
            r_ck2 = client.get_cached_or_fetch(url_cookie, headers={"Cookie": f"auth={cookie_secret}"})
            self.assertEqual(r_ck2.text, "secret-profile-data")
            self.assertTrue(r_ck2.from_cache)
            self.assertEqual(mock_session.get.call_count, 0)

            # Different cookie misses cache
            r_ck_diff = client.get_cached_or_fetch(url_cookie, headers={"Cookie": "auth=other_token"})
            self.assertEqual(r_ck_diff.text, "anonymous-profile")
            self.assertFalse(r_ck_diff.from_cache)

            # CRITICAL SECURITY CHECK: Raw cookie secret must NEVER be stored in any column of http_cache!
            cur = conn.cursor()
            all_db_strings = [
                str(val)
                for row in cur.execute("SELECT * FROM http_cache").fetchall()
                for val in row
                if val is not None
            ]
            for s in all_db_strings:
                self.assertNotIn(cookie_secret, s)

            # --- 4. Multiple Vary Fields (Vary: Origin, User-Agent) ---
            url_multi = "https://api.example.com/multi-vary"
            def mock_multi_get(url, headers=None, **kwargs):
                hdr = headers or {}
                orig = hdr.get("Origin", "")
                ua = hdr.get("User-Agent", "")
                return MagicMock(
                    status_code=200,
                    text=f"resp-orig={orig}-ua={ua}",
                    headers={"Vary": "Origin, User-Agent"},
                )

            mock_session.get.side_effect = mock_multi_get
            mock_session.get.reset_mock()

            r_m1 = client.get_cached_or_fetch(url_multi, headers={"Origin": "https://a.com", "User-Agent": "BotA/1.0"})
            self.assertFalse(r_m1.from_cache)

            # Both match -> hit
            mock_session.get.reset_mock()
            r_m_both_match = client.get_cached_or_fetch(url_multi, headers={"Origin": "https://a.com", "User-Agent": "BotA/1.0"})
            self.assertTrue(r_m_both_match.from_cache)
            self.assertEqual(mock_session.get.call_count, 0)

            # Origin matches but UA differs -> miss
            r_m_diff_ua = client.get_cached_or_fetch(url_multi, headers={"Origin": "https://a.com", "User-Agent": "BotB/2.0"})
            self.assertFalse(r_m_diff_ua.from_cache)

            # UA matches but Origin differs -> miss
            r_m_diff_orig = client.get_cached_or_fetch(url_multi, headers={"Origin": "https://b.com", "User-Agent": "BotA/1.0"})
            self.assertFalse(r_m_diff_orig.from_cache)

            # --- 5. Vary: * Response Handling (Uncacheable) ---
            url_star = "https://api.example.com/star-vary"
            mock_session.get.side_effect = [
                MagicMock(status_code=200, text="star-v1", headers={"Vary": "*"}),
                MagicMock(status_code=200, text="star-v2", headers={"Vary": "*"}),
            ]
            r_s1 = client.get_cached_or_fetch(url_star)
            self.assertEqual(r_s1.text, "star-v1")
            self.assertFalse(r_s1.from_cache)
            # Must NOT be stored in http_cache
            count_star = cur.execute("SELECT COUNT(*) FROM http_cache WHERE url = ?", (url_star,)).fetchone()[0]
            self.assertEqual(count_star, 0)

            r_s2 = client.get_cached_or_fetch(url_star)
            self.assertEqual(r_s2.text, "star-v2")
            self.assertFalse(r_s2.from_cache)

            # --- 6. Unsupported / Malformed Vary Headers Bypass Caching ---
            url_malformed = "https://api.example.com/malformed-vary"
            mock_session.get.side_effect = [
                MagicMock(status_code=200, text="bad-vary-1", headers={"Vary": "bad field with spaces"}),
                MagicMock(status_code=200, text="bad-vary-2", headers={"Vary": "invalid@@@name"}),
            ]
            r_bad1 = client.get_cached_or_fetch(url_malformed)
            self.assertEqual(r_bad1.text, "bad-vary-1")
            self.assertFalse(r_bad1.from_cache)
            count_bad = cur.execute("SELECT COUNT(*) FROM http_cache WHERE url = ?", (url_malformed,)).fetchone()[0]
            self.assertEqual(count_bad, 0)

            r_bad2 = client.get_cached_or_fetch(url_malformed)
            self.assertEqual(r_bad2.text, "bad-vary-2")
            self.assertFalse(r_bad2.from_cache)

            conn.close()


    def test_64_redirect_credential_safety(self) -> None:
        """
        Phase 3.1.1 Requirement 2: Redirect Credential Safety.
        Verifies:
          1. Same-origin redirect preserves request headers, including sensitive credentials.
          2. Cross-origin redirect strips sensitive headers:
             Authorization, Proxy-Authorization, Cookie, X-Api-Key, api-key, apikey, Auth-Key.
          3. Cross-origin redirect preserves safe headers (User-Agent, Accept, custom non-auth headers).
          4. Multi-hop redirect chain maintains safety (same-origin -> cross-origin -> cross-origin).
          5. Maximum redirect limit (5 hops) is strictly enforced.
          6. Destination SSRF protection is evaluated at every redirect hop.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            conn = sqlite3.connect(str(Path(tmpdir) / "test_redirect.db"))
            mock_session = MagicMock()
            client = CachedHttpClient(conn=conn, session=mock_session, sleep_fn=lambda s: None)

            # 1. Same-Origin Redirect Preserves Sensitive Headers
            same_origin_initial = "https://api.example.com/redirect-start"

            captured_requests = []
            def mock_redirect_same(url, headers=None, **kwargs):
                captured_requests.append((url, dict(headers or {})))
                if url == same_origin_initial:
                    return MagicMock(status_code=302, headers={"Location": "/redirect-finish"}, text="")
                return MagicMock(status_code=200, headers={}, text="same-origin-success")

            mock_session.get.side_effect = mock_redirect_same

            sens_headers = {
                "Authorization": "Bearer secret_bearer_token",
                "Cookie": "session_id=secret_session",
                "X-Api-Key": "secret_key_123",
                "Accept": "application/json",
                "User-Agent": "SentinelTest/1.0",
            }
            res_same = client.get_cached_or_fetch(same_origin_initial, headers=sens_headers)
            self.assertEqual(res_same.text, "same-origin-success")
            self.assertEqual(len(captured_requests), 2)
            final_req_headers = captured_requests[1][1]
            # Sensitive headers are preserved on same-origin redirect
            self.assertEqual(final_req_headers.get("Authorization"), "Bearer secret_bearer_token")
            self.assertEqual(final_req_headers.get("Cookie"), "session_id=secret_session")
            self.assertEqual(final_req_headers.get("X-Api-Key"), "secret_key_123")
            self.assertEqual(final_req_headers.get("Accept"), "application/json")

            # 2. Cross-Origin Redirect Strips All Sensitive Headers while Preserving Safe Headers
            captured_requests.clear()
            cross_initial = "https://api.example.com/download"
            cross_target = "https://cdn.other-domain.org/files/item.json"

            def mock_redirect_cross(url, headers=None, **kwargs):
                captured_requests.append((url, dict(headers or {})))
                if url == cross_initial:
                    return MagicMock(status_code=302, headers={"Location": cross_target}, text="")
                return MagicMock(status_code=200, headers={}, text="cross-origin-success")

            mock_session.get.side_effect = mock_redirect_cross

            all_sensitive = {
                "Authorization": "Bearer token_abc",
                "Proxy-Authorization": "Basic proxy_secret",
                "Cookie": "auth_cookie=xyz",
                "X-Api-Key": "key_alpha",
                "api-key": "key_beta",
                "apikey": "key_gamma",
                "Auth-Key": "key_delta",
                "Accept": "application/json",
                "User-Agent": "Sentinel/1.0",
                "X-Custom-Trace-Id": "trace-uuid-12345",
            }

            res_cross = client.get_cached_or_fetch(cross_initial, headers=all_sensitive)
            self.assertEqual(res_cross.text, "cross-origin-success")
            self.assertEqual(len(captured_requests), 2)
            cross_req_headers = captured_requests[1][1]

            # All sensitive headers MUST BE STRIPPED on cross-origin hop:
            for bad_hdr in ("Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key", "api-key", "apikey", "Auth-Key"):
                self.assertNotIn(bad_hdr, cross_req_headers)
                self.assertNotIn(bad_hdr.lower(), [k.lower() for k in cross_req_headers])

            # Safe headers MUST BE PRESERVED:
            self.assertEqual(cross_req_headers.get("Accept"), "application/json")
            self.assertEqual(cross_req_headers.get("User-Agent"), "Sentinel/1.0")
            self.assertEqual(cross_req_headers.get("X-Custom-Trace-Id"), "trace-uuid-12345")

            # 3. Multi-Hop Redirect Chain: same-origin -> cross-origin -> cross-origin
            captured_requests.clear()
            hop1 = "https://auth.example.com/step1"
            hop2 = "https://auth.example.com/step2"
            hop3 = "https://cdn.partner.org/step3"
            hop4 = "https://mirror.storage.net/step4"

            def mock_multi_hop(url, headers=None, **kwargs):
                captured_requests.append((url, dict(headers or {})))
                if url == hop1:
                    return MagicMock(status_code=302, headers={"Location": hop2}, text="")
                elif url == hop2:
                    return MagicMock(status_code=302, headers={"Location": hop3}, text="")
                elif url == hop3:
                    return MagicMock(status_code=302, headers={"Location": hop4}, text="")
                return MagicMock(status_code=200, headers={}, text="multi-hop-done")

            mock_session.get.side_effect = mock_multi_hop
            res_multi = client.get_cached_or_fetch(hop1, headers=sens_headers)
            self.assertEqual(res_multi.text, "multi-hop-done")
            self.assertEqual(len(captured_requests), 4)

            # Hop 1 -> Hop 2 (same origin): sensitive headers preserved
            self.assertIn("Authorization", captured_requests[1][1])
            # Hop 2 -> Hop 3 (cross origin): sensitive headers stripped
            self.assertNotIn("Authorization", captured_requests[2][1])
            self.assertNotIn("Cookie", captured_requests[2][1])
            # Hop 3 -> Hop 4 (cross origin): sensitive headers remain stripped
            self.assertNotIn("Authorization", captured_requests[3][1])
            self.assertNotIn("Cookie", captured_requests[3][1])
            self.assertEqual(captured_requests[3][1].get("Accept"), "application/json")

            # 4. Redirect Hop Limit Exceeded (> 5 hops)
            mock_session.get.side_effect = lambda u, **kw: MagicMock(
                status_code=302, headers={"Location": u + "-next"}, text=""
            )
            res_loop = client.get_cached_or_fetch("https://api.example.com/loop")
            self.assertEqual(res_loop.status_code, 0)
            self.assertIn("too many redirects", res_loop.error.lower())

            conn.close()


    def test_65_dns_ssrf_and_rebinding_protection(self) -> None:
        """
        Phase 3.1.1 Requirement 3: DNS-Based SSRF Protection & DNS-Rebinding Prevention.
        Verifies:
          1. Public hostname resolving to public IP is allowed.
          2. Public hostname resolving to private IP is rejected.
          3. Mixed DNS answers (one public, one private) are rejected.
          4. DNS answer changing between validation and connection (rebinding) is rejected.
          5. Unsafe destination reached via redirect is rejected.
          6. All prohibited IPv4 and IPv6 ranges are tested individually:
             - loopback (127.0.0.1, ::1)
             - private (10.0.0.1, 172.16.0.1, 192.168.1.1, fd00::1)
             - link-local (169.254.1.1, fe80::1)
             - CGNAT (100.64.0.1, 100.127.255.254)
             - multicast (224.0.0.1, ff02::1)
             - reserved/unspecified (0.0.0.0, ::, 240.0.0.1)
             - IPv4-mapped IPv6 (::ffff:127.0.0.1, ::ffff:10.0.0.1)
             - cloud metadata (169.254.169.254, fd00:ec2::254, 100.100.100.200, metadata.google.internal)
          No real network requests are made.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            conn = sqlite3.connect(str(Path(tmpdir) / "test_dns_ssrf.db"))

            # --- 1. Public Hostname Resolving to Public IP (Allowed) ---
            dns_table = {
                "public.example.com": ["93.184.216.34"],
                "private.example.com": ["10.0.0.5"],
                "mixed.example.com": ["93.184.216.34", "192.168.1.100"],
                "cgnat.example.com": ["100.64.0.50"],
                "metadata-v6.internal": ["fd00:ec2::254"],
                "cloud-metadata.ali": ["100.100.100.200"],
            }
            mock_resolver = lambda host: dns_table.get(host.lower(), [])

            is_safe, err = validate_request_url("http://public.example.com/api", dns_resolver=mock_resolver)
            self.assertTrue(is_safe)
            self.assertIsNone(err)

            # --- 2. Public Hostname Resolving to Private IP (Rejected) ---
            is_safe_priv, err_priv = validate_request_url("http://private.example.com/api", dns_resolver=mock_resolver)
            self.assertFalse(is_safe_priv)
            self.assertIn("blocked unsafe destination", err_priv.lower())
            self.assertIn("prohibited private network address", err_priv.lower())

            # --- 3. Mixed DNS Answers (Public + Private -> Rejected) ---
            is_safe_mixed, err_mixed = validate_request_url("http://mixed.example.com/api", dns_resolver=mock_resolver)
            self.assertFalse(is_safe_mixed)
            self.assertIn("blocked unsafe destination", err_mixed.lower())
            self.assertIn("prohibited private network address", err_mixed.lower())

            # Verify in CachedHttpClient with mock session
            mock_session = MagicMock()
            client = CachedHttpClient(
                conn=conn, session=mock_session, dns_resolver=mock_resolver, sleep_fn=lambda s: None
            )
            res_mixed = client.get_cached_or_fetch("http://mixed.example.com/feed")
            self.assertEqual(res_mixed.status_code, 0)
            self.assertIn("blocked unsafe destination", res_mixed.error.lower())
            self.assertEqual(mock_session.get.call_count, 0)

            # --- 4. DNS Rebinding Simulation (Answer changes between validation and connection) ---
            rebind_counter = {"count": 0}
            def rebinding_dns(h):
                rebind_counter["count"] += 1
                if rebind_counter["count"] == 1:
                    return ["93.184.216.34"]  # Public IP during validation
                return ["127.0.0.1"]          # Private IP at connection time!

            # Validation with rebinding resolver allows initial step
            is_v, _ = validate_request_url("http://rebind.example.com/data", dns_resolver=rebinding_dns)
            self.assertTrue(is_v)

            # But when connection is established through SafeHTTPAdapter, it catches the rebinding and fails closed!
            adapter = SafeHTTPAdapter(dns_resolver=rebinding_dns)
            test_session = requests.Session()
            test_session.trust_env = False
            test_session.mount("http://", adapter)
            try:
                with self.assertRaises(requests.exceptions.ConnectionError) as cm:
                    test_session.get("http://rebind.example.com/data", timeout=0.1)
                self.assertIn("blocked unsafe destination", str(cm.exception).lower())
            finally:
                test_session.close()

            # --- 5. Unsafe Destination Reached Via Redirect ---
            redirect_dns = {
                "safe.example.com": ["93.184.216.34"],
                "internal-admin.corp": ["10.50.60.70"],
            }
            client_redir = CachedHttpClient(
                conn=conn,
                session=mock_session,
                dns_resolver=lambda h: redirect_dns.get(h.lower(), []),
                sleep_fn=lambda s: None,
            )
            mock_session.get.side_effect = [
                MagicMock(status_code=302, headers={"Location": "http://internal-admin.corp/secrets"}, text=""),
            ]
            res_redir_ssrf = client_redir.get_cached_or_fetch("http://safe.example.com/feed")
            self.assertEqual(res_redir_ssrf.status_code, 0)
            self.assertIn("blocked unsafe redirect destination", res_redir_ssrf.error.lower())
            self.assertIn("internal-admin.corp", res_redir_ssrf.error.lower())

            # --- 6. Exhaustive Range Testing of All Prohibited IP Categories ---
            prohibited_cases = [
                # Loopback
                ("127.0.0.1", "loopback"),
                ("127.100.200.1", "loopback"),
                ("::1", "loopback"),
                # Private RFC 1918 & RFC 4193
                ("10.0.0.1", "private"),
                ("10.255.255.255", "private"),
                ("172.16.0.1", "private"),
                ("172.31.255.255", "private"),
                ("192.168.0.1", "private"),
                ("192.168.255.255", "private"),
                ("fd00::1", "private"),
                ("fc00::1", "private"),
                # Link-local RFC 3927 & RFC 4291
                ("169.254.1.1", "link-local"),
                ("fe80::1", "link-local"),
                # Carrier-Grade NAT (CGNAT) RFC 6598
                ("100.64.0.1", "carrier-grade nat"),
                ("100.127.255.254", "carrier-grade nat"),
                # Multicast
                ("224.0.0.1", "multicast"),
                ("239.255.255.255", "multicast"),
                ("ff00::1", "multicast"),
                ("ff02::1", "multicast"),
                # Reserved & Unspecified
                ("0.0.0.0", "unspecified/private"),
                ("::", "unspecified/private"),
                ("240.0.0.1", "reserved"),
                # IPv4-mapped IPv6
                ("::ffff:127.0.0.1", "ipv4-mapped ipv6"),
                ("::ffff:10.0.0.1", "ipv4-mapped ipv6"),
                ("::ffff:169.254.169.254", "ipv4-mapped ipv6"),
                ("::ffff:192.168.1.1", "ipv4-mapped ipv6"),
                # Cloud metadata IPs & Hostnames
                ("169.254.169.254", "cloud metadata"),
                ("fd00:ec2::254", "cloud metadata"),
                ("100.100.100.200", "cloud metadata"),
            ]
            for bad_ip, cat_name in prohibited_cases:
                is_proh, reason = is_prohibited_ip(bad_ip)
                self.assertTrue(is_proh, f"Expected {bad_ip} ({cat_name}) to be prohibited, but was allowed!")
                self.assertIsNotNone(reason)

            # Metadata hostnames
            for m_host in ("metadata.google.internal", "metadata.azure.com", "localhost"):
                is_safe_host, h_err = validate_request_url(f"http://{m_host}/data")
                self.assertFalse(is_safe_host, f"Expected {m_host} to be prohibited, but was allowed!")
                self.assertIn("blocked unsafe destination", h_err.lower())

            # Allowed public IPs
            allowed_cases = ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "2001:4860:4860::8888"]
            for good_ip in allowed_cases:
                is_proh, reason = is_prohibited_ip(good_ip)
                self.assertFalse(is_proh, f"Expected {good_ip} to be allowed, but was prohibited: {reason}")

            conn.close()


    def test_66_deferred_retry_persistence_and_restart(self) -> None:
        """
        Phase 3.1.1 Requirement 4: Deferred Retry Persistence and Eligibility.
        Verifies:
          1. Deferred Retry-After state survives application restart (via persistent SQLite http_cache).
          2. Invocations before retry_eligible_at DO NOT send upstream requests prematurely.
          3. Invocations after retry_eligible_at has elapsed are eligible to retry normally.
          4. Deferred requests are NEVER marked as successful synchronizations.
          5. When an eligible retry succeeds (200 OK), the deferred state in SQLite is cleared.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_deferred_persist.db"
            conn1 = sqlite3.connect(str(db_path))
            legacy_db = ThreatIntelDB(db_path=db_path)
            CTIGraphDB(conn=conn1)

            mock_session1 = MagicMock()
            client1 = CachedHttpClient(
                conn=conn1,
                session=mock_session1,
                sleep_fn=lambda s: None,
                max_retry_after_wait=60.0,
            )

            test_url = "https://api.greynoise.io/v3/community/198.51.100.10"
            # Server returns HTTP 429 with Retry-After: 3600 (1 hour delay)
            resp_429 = MagicMock(
                status_code=429,
                headers={"Retry-After": "3600"},
                text='{"message": "rate limit exceeded, please wait 3600s"}',
            )
            mock_session1.get.return_value = resp_429

            metrics1 = SourceSyncMetrics(source_id="greynoise-community", start_time="2026-11-07T12:00:00Z")
            res_defer1 = client1.get_cached_or_fetch(test_url, source_id="greynoise-community", metrics=metrics1)
            metrics1.finalize()

            self.assertEqual(res_defer1.status_code, 429)
            self.assertTrue(res_defer1.is_deferred)
            self.assertEqual(res_defer1.retry_after_delay, 3600.0)
            self.assertIsNotNone(res_defer1.retry_eligible_at)
            self.assertEqual(metrics1.status, "DEFERRED")

            # Verify persisted in SQLite http_cache
            cur1 = conn1.cursor()
            def_row = cur1.execute(
                "SELECT status_code, is_deferred, retry_eligible_at, expires_at FROM http_cache WHERE url = ?",
                (test_url,),
            ).fetchone()
            self.assertIsNotNone(def_row)
            self.assertEqual(def_row[0], 429)
            self.assertEqual(def_row[1], 1)
            self.assertEqual(def_row[2], res_defer1.retry_eligible_at)

            # Close client1 and database connection (simulate complete process termination)
            conn1.close()

            # --- Restart Application Simulation ---
            conn2 = sqlite3.connect(str(db_path))
            mock_session2 = MagicMock()
            client2 = CachedHttpClient(
                conn=conn2,
                session=mock_session2,
                sleep_fn=lambda s: None,
                max_retry_after_wait=60.0,
            )

            # 2. Invocation BEFORE retry_eligible_at MUST NOT contact upstream server
            mock_session2.get.reset_mock()
            metrics2 = SourceSyncMetrics(source_id="greynoise-community", start_time="2026-11-07T12:05:00Z")
            res_premature = client2.get_cached_or_fetch(test_url, source_id="greynoise-community", metrics=metrics2)
            metrics2.finalize()

            # Upstream server was NOT called!
            self.assertEqual(mock_session2.get.call_count, 0)
            self.assertEqual(res_premature.status_code, 429)
            self.assertTrue(res_premature.is_deferred)
            self.assertTrue(res_premature.from_cache)
            self.assertEqual(metrics2.status, "DEFERRED")

            # 4. Sync Run with Deferred Source is NEVER marked SUCCESS
            summary = SyncRunSummary(run_timestamp="2026-11-07T12:05:00Z", start_time="2026-11-07T12:05:00Z")
            summary.add_source_metrics(metrics2)
            summary.finalize()
            self.assertNotEqual(summary.overall_status, "SUCCESS")
            self.assertIn(summary.overall_status, ("FAILED", "PARTIAL_SUCCESS"))

            # 3. Simulate Deferral Duration Elapsed
            # Update SQLite expires_at and retry_eligible_at to past timestamp
            past_ts = "2020-01-01T00:00:00Z"
            conn2.execute(
                "UPDATE http_cache SET expires_at = ?, retry_eligible_at = ? WHERE url = ?",
                (past_ts, past_ts, test_url),
            )
            conn2.commit()

            # Upstream server now succeeds with HTTP 200 OK
            mock_session2.get.return_value = MagicMock(
                status_code=200,
                headers={"ETag": '"fresh-gn-v1"'},
                text='{"ip": "198.51.100.10", "noise": true}',
            )

            metrics3 = SourceSyncMetrics(source_id="greynoise-community", start_time="2026-11-07T13:01:00Z")
            res_retry_success = client2.get_cached_or_fetch(test_url, source_id="greynoise-community", metrics=metrics3)
            metrics3.finalize(new_records=1)

            # Upstream request was dispatched!
            self.assertEqual(mock_session2.get.call_count, 1)
            self.assertEqual(res_retry_success.status_code, 200)
            self.assertFalse(res_retry_success.from_cache)
            self.assertFalse(res_retry_success.is_deferred)
            self.assertEqual(metrics3.status, "SUCCESS")

            # 5. Deferred state in SQLite is cleared and replaced with valid 200 cache entry
            cur2 = conn2.cursor()
            cached_rows = cur2.execute(
                "SELECT status_code, is_deferred, retry_eligible_at, response_body FROM http_cache WHERE url = ?",
                (test_url,),
            ).fetchall()
            self.assertEqual(len(cached_rows), 1)
            self.assertEqual(cached_rows[0][0], 200)
            self.assertEqual(cached_rows[0][1], 0)
            self.assertIsNone(cached_rows[0][2])
            self.assertIn("198.51.100.10", cached_rows[0][3])

            conn2.close()
            legacy_db.close()


    def test_67_migration_v5_and_rollback_recovery(self) -> None:
        """
        Phase 3.1.2 Area B: Database Schema Alignment, Migration v5, and Rollback Recovery.
        Verifies:
          1. Pre-migration backup creation with bitwise SHA-256 and PRAGMA integrity_check verification.
          2. Non-destructive evolution of `http_cache` from 9 columns to 13 columns
             (vary_headers, vary_input_hash, retry_eligible_at, is_deferred).
          3. Index creation for `idx_http_cache_url_method` and `idx_http_cache_deferred`.
          4. Zero historical row loss across all existing core database tables.
          5. Foreign key integrity and SQLite pragma integrity validation.
          6. Idempotent re-run detection ('already_applied').
          7. Deterministic rollback to verified pre-migration backup matching exact SHA-256.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            disposable_db = Path(tmpdir) / "disposable_test.db"
            tdb = ThreatIntelDB(db_path=disposable_db)
            CTIGraphDB(tdb.conn)
            # Legacy 9-column http_cache table before v5 alignment
            tdb.conn.execute(
                """
                CREATE TABLE http_cache (
                    cache_key TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    method TEXT DEFAULT 'GET',
                    status_code INTEGER,
                    etag TEXT,
                    last_modified TEXT,
                    response_body TEXT,
                    fetched_at TEXT,
                    expires_at TEXT
                )
                """
            )
            tdb.conn.execute(
                "INSERT INTO http_cache (cache_key, url, status_code, fetched_at) VALUES (?, ?, ?, ?)",
                ("k1", "https://example.com/feed", 200, "2026-11-01T00:00:00Z"),
            )
            tdb.conn.commit()
            tdb.close()

            # Pre-migration verification
            pre_ok, pre_msg = verify_sqlite_integrity(disposable_db)
            self.assertTrue(pre_ok, f"Pre-migration integrity check failed: {pre_msg}")

            conn = sqlite3.connect(str(disposable_db))
            try:
                pre_counts = {
                    r[0]: conn.execute(f"SELECT COUNT(*) FROM {r[0]}").fetchone()[0]
                    for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()
                }
            finally:
                conn.close()


            # Execute Migration v5
            mig_res = run_phase3_1_2_migration(disposable_db, backup_dir=Path(tmpdir) / "backups")
            self.assertEqual(mig_res["status"], "applied")
            self.assertEqual(mig_res["version"], MIGRATION_V5_VERSION)
            self.assertEqual(mig_res["name"], MIGRATION_V5_NAME)
            self.assertEqual(mig_res["backup_sha256"], compute_file_sha256(Path(mig_res["backup_path"])))

            # Verify 13 columns in http_cache
            conn = sqlite3.connect(str(disposable_db))
            cache_cols = [r[1] for r in conn.execute("PRAGMA table_info(http_cache)").fetchall()]
            self.assertEqual(len(cache_cols), 13)
            for expected_col in ("vary_headers", "vary_input_hash", "retry_eligible_at", "is_deferred"):
                self.assertIn(expected_col, cache_cols)

            # Verify indexes
            idx_names = [r[1] for r in conn.execute("PRAGMA index_list(http_cache)").fetchall()]
            self.assertIn("idx_http_cache_url_method", idx_names)
            self.assertIn("idx_http_cache_deferred", idx_names)

            # Verify zero row loss across all tables
            post_counts = {
                r[0]: conn.execute(f"SELECT COUNT(*) FROM {r[0]}").fetchone()[0]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()
            }
            for tbl, cnt in pre_counts.items():
                if tbl == "schema_migrations":
                    self.assertEqual(post_counts[tbl], cnt + 1)
                else:
                    self.assertEqual(post_counts[tbl], cnt, f"Table count changed unexpectedly for {tbl}")

            # Verify foreign keys & integrity
            fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            self.assertEqual(len(fk_violations), 0)
            int_row = conn.execute("PRAGMA integrity_check").fetchone()
            self.assertEqual(int_row[0].lower(), "ok")
            conn.close()


            # Idempotent re-run
            second_res = run_phase3_1_2_migration(disposable_db, backup_dir=Path(tmpdir) / "backups")
            self.assertEqual(second_res["status"], "already_applied")

            # Deterministic rollback verification
            rb_res = rollback_phase3_1_2_migration(disposable_db)
            self.assertEqual(rb_res["sha256"], mig_res["backup_sha256"])
            rb_ok, rb_msg = verify_sqlite_integrity(disposable_db)
            self.assertTrue(rb_ok)
            conn_rb = sqlite3.connect(str(disposable_db))
            rb_cols = [r[1] for r in conn_rb.execute("PRAGMA table_info(http_cache)").fetchall()]
            self.assertEqual(len(rb_cols), 9)
            conn_rb.close()


    def test_68_credential_isolation_comprehensive(self) -> None:
        """
        Phase 3.1.2 Area A: Credential Isolation Across Redirects & Auth-Context Protection.
        Verifies:
          1. Centralized sensitive-header policy matching case-insensitively across all standard & vendor headers.
          2. Source-specific custom sensitive auth header stripping across cross-origin hops.
          3. Session-level default header, session auth (session.auth), and session cookie (session.cookies)
             stripping across cross-origin hops via WireInspectorAdapter.
          4. Same-origin credential preservation on same-origin redirects.
          5. Multi-hop redirect safety (same-origin -> cross-origin -> redirect back).
          6. Raw credential non-persistence in SQLite database/logs and auth-context cache isolation.
          7. Wire-level verification: tests inspect the actual PreparedRequest received by destination adapter.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            conn = sqlite3.connect(str(Path(tmpdir) / "test_cred_iso.db"))

            class WireInspectorAdapter(HTTPAdapter):
                def __init__(self):
                    super().__init__()
                    self.received_requests = []

                def send(self, request, **kwargs):
                    self.received_requests.append(request)
                    resp = requests.Response()
                    resp.request = request
                    url = request.url

                    if url == "https://api.example.com/same-origin-start":
                        resp.status_code = 302
                        resp.headers["Location"] = "https://api.example.com/same-origin-target"
                        resp._content = b""
                    elif url == "https://api.example.com/cross-origin-start":
                        resp.status_code = 302
                        resp.headers["Location"] = "https://cdn.external-provider.net/data.json"
                        resp._content = b""
                    elif url == "https://multihop.example.com/hop1":
                        resp.status_code = 302
                        resp.headers["Location"] = "https://multihop.example.com/hop2"
                        resp._content = b""
                    elif url == "https://multihop.example.com/hop2":
                        resp.status_code = 302
                        resp.headers["Location"] = "https://untrusted-hop.net/hop3"
                        resp._content = b""
                    elif url == "https://untrusted-hop.net/hop3":
                        resp.status_code = 302
                        resp.headers["Location"] = "https://multihop.example.com/target"
                        resp._content = b""
                    else:
                        resp.status_code = 200
                        resp.headers["Content-Type"] = "application/json"
                        resp._content = b'{"status": "ok"}'
                    return resp

            session = requests.Session()
            session.trust_env = False
            wire_adapter = WireInspectorAdapter()
            session.mount("https://", wire_adapter)

            # Set session-level credentials at all levels
            session.headers["Authorization"] = "Bearer session_token_secret"
            session.headers["X-API-KEY"] = "session_api_key_secret"
            session.headers["X-Custom-Client"] = "client-safe-value"
            session.auth = ("alice", "session_password_secret")
            session.cookies.set("session_sid", "cookie_secret_12345")

            client = CachedHttpClient(
                conn=conn,
                session=session,
                custom_sensitive_headers=["X-Custom-Secret", "X-Vendor-Token"],
                source_auth_headers={"special-src": ["X-Source-Secret"]},
                sleep_fn=lambda s: None,
            )

            # --- 1. Same-Origin Redirect Preserves Credentials ---
            wire_adapter.received_requests.clear()
            res_same = client.get_cached_or_fetch(
                "https://api.example.com/same-origin-start",
                headers={"X-Req-Trace": "trace-111", "X-Custom-Secret": "req_secret_val"},
            )
            self.assertEqual(res_same.status_code, 200)
            self.assertEqual(len(wire_adapter.received_requests), 2)
            hop2 = wire_adapter.received_requests[1]
            self.assertEqual(hop2.url, "https://api.example.com/same-origin-target")
            self.assertIn("Authorization", hop2.headers)
            self.assertIn("Cookie", hop2.headers)
            self.assertEqual(hop2.headers.get("X-API-KEY"), "session_api_key_secret")
            self.assertEqual(hop2.headers.get("X-Custom-Secret"), "req_secret_val")
            self.assertEqual(hop2.headers.get("X-Req-Trace"), "trace-111")
            self.assertEqual(hop2.headers.get("X-Custom-Client"), "client-safe-value")

            # --- 2. Cross-Origin Redirect Strips ALL Sensitive Headers & Session Auth/Cookies ---
            wire_adapter.received_requests.clear()
            mixed_case_sensitive = {
                "Authorization": "Bearer explicit_token",
                "Proxy-Authorization": "Basic proxy_secret",
                "Cookie": "explicit_cookie=abc",
                "Set-Cookie": "malicious_cookie=xyz",
                "X-Api-Key": "key_mixed",
                "API-Key": "key_api",
                "api-key": "key_lower",
                "apikey": "key_single",
                "Auth-Key": "auth_key_val",
                "X-Auth-Token": "auth_token_val",
                "X-OTX-API-KEY": "otx_key_val",
                "X-VT-APIKEY": "vt_key_val",
                "key": "gn_key_val",
                "X-Custom-Secret": "secret_vendor_token",
                "X-Source-Secret": "secret_source_token",
                "User-Agent": "CloudSentinel/3.1.2",
                "Accept": "application/json",
                "X-Safe-Audit-Id": "audit-uuid-9999",
            }

            res_cross = client.get_cached_or_fetch(
                "https://api.example.com/cross-origin-start",
                headers=mixed_case_sensitive,
                source_id="special-src",
            )
            self.assertEqual(res_cross.status_code, 200)
            self.assertEqual(len(wire_adapter.received_requests), 2)
            dest_req = wire_adapter.received_requests[1]
            self.assertEqual(dest_req.url, "https://cdn.external-provider.net/data.json")

            dest_hdrs_lower = {k.lower(): v for k, v in dest_req.headers.items()}

            # Verify every sensitive header is completely absent from the wire request
            for sensitive_name in (
                "authorization", "proxy-authorization", "cookie", "set-cookie",
                "x-api-key", "api-key", "apikey", "auth-key", "x-auth-token",
                "x-otx-api-key", "x-vt-apikey", "key", "x-custom-secret", "x-source-secret",
            ):
                self.assertNotIn(sensitive_name, dest_hdrs_lower, f"Sensitive header {sensitive_name} was NOT stripped on cross-origin redirect!")

            # Verify safe non-auth headers are preserved
            self.assertEqual(dest_req.headers.get("Accept"), "application/json")
            self.assertEqual(dest_req.headers.get("User-Agent"), "CloudSentinel/3.1.2")
            self.assertEqual(dest_req.headers.get("X-Safe-Audit-Id"), "audit-uuid-9999")
            self.assertEqual(dest_req.headers.get("X-Custom-Client"), "client-safe-value")

            # Verify session credentials were not destroyed on the session itself
            self.assertIn("session_sid", session.cookies)
            self.assertEqual(session.auth, ("alice", "session_password_secret"))

            # --- 3. Multi-Hop Redirect Chain ---
            wire_adapter.received_requests.clear()
            client.get_cached_or_fetch(
                "https://multihop.example.com/hop1",
                headers={"X-Custom-Secret": "multi_secret", "Accept": "application/json"},
            )
            self.assertEqual(len(wire_adapter.received_requests), 4)
            # Hop 1 (start on multihop.example.com) -> credentials present
            self.assertIn("x-custom-secret", {k.lower() for k in wire_adapter.received_requests[0].headers})
            # Hop 2 (multihop.example.com/hop2, same origin) -> credentials present
            self.assertIn("x-custom-secret", {k.lower() for k in wire_adapter.received_requests[1].headers})
            # Hop 3 (untrusted-hop.net, cross origin) -> credentials stripped
            self.assertNotIn("x-custom-secret", {k.lower() for k in wire_adapter.received_requests[2].headers})
            self.assertNotIn("authorization", {k.lower() for k in wire_adapter.received_requests[2].headers})
            # Hop 4 (redirected back to multihop.example.com from untrusted) -> credentials NOT resurrected
            self.assertNotIn("x-custom-secret", {k.lower() for k in wire_adapter.received_requests[3].headers})
            self.assertNotIn("authorization", {k.lower() for k in wire_adapter.received_requests[3].headers})

            # --- 4. Raw Credential Non-Persistence & Cache Isolation Between Auth Contexts ---
            k1 = client._make_key("GET", "https://api.example.com/feed", headers={"X-Api-Key": "user-A-secret"})
            k2 = client._make_key("GET", "https://api.example.com/feed", headers={"X-Api-Key": "user-B-secret"})
            k_pub = client._make_key("GET", "https://api.example.com/feed", headers={})
            self.assertNotEqual(k1, k2, "Cache keys for different credentials MUST NOT collide!")
            self.assertNotEqual(k1, k_pub, "Cache keys for authenticated vs public requests MUST NOT collide!")

            raw_secrets = ["user-A-secret", "user-B-secret", "explicit_token", "cookie_secret_12345"]
            cur = conn.cursor()
            for row in cur.execute("SELECT * FROM http_cache").fetchall():
                row_str = " ".join(str(c) for c in row)
                for secret in raw_secrets:
                    self.assertNotIn(secret, row_str)

            conn.close()


    def test_69_socket_level_dns_pinning_and_ssrf_hardening(self) -> None:
        """
        Phase 3.1.2 Area C: Actual Socket-Level DNS Pinning, Rebinding & Proxy Security.
        Verifies:
          1. Actual socket creation receives the pinned IP address directly.
          2. HTTPS SNI and certificate hostname matching preserve original hostname (not the IP).
          3. IPv6 destination pinning works cleanly with bracketed and unbracketed addresses.
          4. Mixed public and private DNS answers fail closed before connection.
          5. DNS rebinding fails closed at socket connection time.
          6. Cloud metadata endpoints (IPv4 & IPv6) fail closed.
          7. DNS failure or empty answers fail closed gracefully.
          8. Proxy configurations fail closed at session, adapter, and connection levels.
        """
        dns_table = {
            "safe.cloudsentinel.io": ["93.184.216.34"],
            "ipv6.cloudsentinel.io": ["2606:2800:220:1:248:1893:25c8:1946"],
            "mixed.cloudsentinel.io": ["93.184.216.34", "127.0.0.1"],
            "empty.cloudsentinel.io": [],
        }

        def mock_dns(h: str) -> List[str]:
            if h.lower() == "error.cloudsentinel.io":
                import socket
                raise socket.gaierror("Name or service not known")
            return list(dns_table.get(h.lower(), []))

        # --- 1. Socket-Level Connection Receives Pinned IP Directly ---
        http_conn = SafeHTTPConnection("safe.cloudsentinel.io", 80)
        http_conn.dns_resolver = mock_dns
        http_conn.allow_local = False

        with patch("urllib3.util.connection.create_connection") as mock_create_conn:
            mock_create_conn.return_value = MagicMock()
            sock = http_conn._new_conn()
            self.assertIsNotNone(sock)
            # Address passed to create_connection must be the pinned IP!
            self.assertEqual(mock_create_conn.call_count, 1)
            target_addr = mock_create_conn.call_args[0][0]
            self.assertEqual(target_addr, ("93.184.216.34", 80))
            self.assertEqual(http_conn.pinned_ip, "93.184.216.34")

        # --- 2. HTTPS SNI and Certificate Hostname Matching Preservation ---
        https_conn = SafeHTTPSConnection("safe.cloudsentinel.io", 443)
        https_conn.dns_resolver = mock_dns
        https_conn.allow_local = False

        with patch("urllib3.util.connection.create_connection") as mock_create_conn_ssl:
            mock_create_conn_ssl.return_value = MagicMock()
            ssl_sock = https_conn._new_conn()
            self.assertIsNotNone(ssl_sock)
            target_addr_ssl = mock_create_conn_ssl.call_args[0][0]
            self.assertEqual(target_addr_ssl, ("93.184.216.34", 443))
            self.assertEqual(https_conn.server_hostname, "safe.cloudsentinel.io")
            self.assertEqual(https_conn.host, "safe.cloudsentinel.io")
            self.assertEqual(https_conn.pinned_ip, "93.184.216.34")

        # --- 3. IPv6 Destination Pinning & Bracket Handling ---
        v6_conn = SafeHTTPSConnection("ipv6.cloudsentinel.io", 443)
        v6_conn.dns_resolver = mock_dns
        with patch("urllib3.util.connection.create_connection") as mock_create_conn_v6:
            mock_create_conn_v6.return_value = MagicMock()
            v6_sock = v6_conn._new_conn()
            self.assertIsNotNone(v6_sock)
            self.assertEqual(mock_create_conn_v6.call_args[0][0], ("2606:2800:220:1:248:1893:25c8:1946", 443))
            self.assertEqual(v6_conn.pinned_ip, "2606:2800:220:1:248:1893:25c8:1946")

        # Bracketed literal
        is_safe_b6, ips_b6 = resolve_and_validate_destination("[2606:2800:220:1:248:1893:25c8:1946]")
        self.assertTrue(is_safe_b6)
        self.assertEqual(ips_b6, ["2606:2800:220:1:248:1893:25c8:1946"])

        # --- 4. Mixed Public & Private DNS Answers Fail Closed ---
        is_safe_mixed, err_mixed = resolve_and_validate_destination("mixed.cloudsentinel.io", dns_resolver=mock_dns)
        self.assertFalse(is_safe_mixed)
        self.assertIn("prohibited ip 127.0.0.1", str(err_mixed).lower())

        mixed_conn = SafeHTTPConnection("mixed.cloudsentinel.io", 80)
        mixed_conn.dns_resolver = mock_dns
        with self.assertRaises(requests.exceptions.ConnectionError) as cm_mix:
            mixed_conn._new_conn()
        self.assertIn("blocked unsafe destination", str(cm_mix.exception).lower())

        # --- 5. DNS Rebinding at Connection Time Fails Closed ---
        rebind_state = {"count": 0}
        def rebinding_resolver(h):
            rebind_state["count"] += 1
            if rebind_state["count"] == 1:
                return ["93.184.216.34"]
            return ["169.254.169.254"]

        # Step 1: Pre-connection URL validation sees benign IP
        is_v, _ = validate_request_url("http://rebind.example.com/data", dns_resolver=rebinding_resolver)
        self.assertTrue(is_v)

        # Step 2: At connection time, DNS rebinds to prohibited metadata IP -> fails closed
        rebind_conn = SafeHTTPConnection("rebind.example.com", 80)
        rebind_conn.dns_resolver = rebinding_resolver
        with self.assertRaises(requests.exceptions.ConnectionError) as cm_rebind:
            rebind_conn._new_conn()
        self.assertIn("blocked unsafe destination", str(cm_rebind.exception).lower())

        # --- 6. Cloud Metadata IPv4, IPv6, and Hostnames Fail Closed ---
        for meta_dest in ("169.254.169.254", "[fd00:ec2::254]", "100.100.100.200", "metadata.google.internal", "metadata.azure.com"):
            is_m_safe, m_err = resolve_and_validate_destination(meta_dest)
            self.assertFalse(is_m_safe, f"{meta_dest} should be rejected as cloud metadata!")

        # --- 7. DNS Failure or Empty Answers Fail Closed ---
        err_conn = SafeHTTPConnection("error.cloudsentinel.io", 80)
        err_conn.dns_resolver = mock_dns
        with self.assertRaises(requests.exceptions.ConnectionError) as cm_err:
            err_conn._new_conn()
        self.assertIn("dns resolution failed", str(cm_err.exception).lower())

        empty_conn = SafeHTTPConnection("empty.cloudsentinel.io", 80)
        empty_conn.dns_resolver = mock_dns
        with self.assertRaises(requests.exceptions.ConnectionError) as cm_empty:
            empty_conn._new_conn()
        self.assertIn("returned no addresses", str(cm_empty.exception).lower())

        # --- 8. Proxy Fail-Closed Enforcement ---
        # A. Connection level
        proxy_conn = SafeHTTPConnection("safe.cloudsentinel.io", 80)
        proxy_conn.proxy = "http://proxy.corp:8080"
        with self.assertRaises(requests.exceptions.ConnectionError) as cm_p1:
            proxy_conn._new_conn()
        self.assertIn("unsupported proxy configuration", str(cm_p1.exception).lower())

        # B. Adapter level
        adapter = SafeHTTPAdapter()
        with self.assertRaises(requests.exceptions.ConnectionError) as cm_p2:
            adapter.send(MagicMock(), proxies={"http": "http://proxy.corp:8080"})
        self.assertIn("unsupported proxy configuration", str(cm_p2.exception).lower())

        # C. Client / Session level
        with tempfile.TemporaryDirectory() as tmpdir:
            c_conn = sqlite3.connect(str(Path(tmpdir) / "test_proxy.db"))
            sess_proxy = requests.Session()
            sess_proxy.proxies = {"http": "http://proxy.corp:8080"}
            proxy_client = CachedHttpClient(conn=c_conn, session=sess_proxy)
            with self.assertRaises(requests.exceptions.ConnectionError) as cm_p3:
                proxy_client.get_cached_or_fetch("https://safe.cloudsentinel.io/data")
            self.assertIn("unsupported proxy configuration", str(cm_p3.exception).lower())
            c_conn.close()


    def test_70_platform_lookup_isolation_and_unknown_platforms(self) -> None:
        """
        Phase 4B.1 P0: Correct Cloud Platform Entity Resolution.
        Requirements:
          - AWS, Azure, GCP, and Kubernetes never resolve to unrelated ATT&CK techniques (T1580).
          - Platform searches resolve to explicit, correctly typed platform entities.
          - Unknown platforms return an explicit not-found/unresolved result (None).
          - No silent entity creation during lookup.
        """
        # 1. Active Database check: AWS/Azure/GCP/Kubernetes must not hijack to T1580
        active_db = Path(__file__).resolve().parent / "data" / "threat_intel.db"
        if active_db.exists():
            conn_active = sqlite3.connect(str(active_db))
            graph_active = CTIGraphDB(conn_active)
            try:
                for plat_query in ("AWS", "Azure", "GCP", "Kubernetes"):
                    res = graph_active.find_entity(plat_query)
                    # Platform queries must NEVER hijack to T1580 or any attack-pattern/technique;
                    # when present, they may only resolve to canonical platform identity entities.
                    if res is not None:
                        self.assertNotEqual(
                            res.get("entity_type"),
                            "attack-pattern",
                            f"Platform query '{plat_query}' hijacked to attack-pattern {res.get('canonical_name')}",
                        )
                        self.assertFalse(
                            str(res.get("canonical_name", "")).startswith("T1580"),
                            f"Platform query '{plat_query}' hijacked to T1580",
                        )

                # Strict attack-pattern scope for AWS must also be None
                self.assertIsNone(graph_active.find_entity("AWS", entity_type="attack-pattern"))

                # Unknown platform must return None
                self.assertIsNone(graph_active.find_entity("NonExistentCloudProvider999"))
                self.assertIsNone(graph_active.find_entity("RandomPlatformXYZ"))
            finally:
                conn_active.close()

        # 1b. Unseeded DB check: platforms absent from graph return None with zero silent entity creation
        with tempfile.TemporaryDirectory() as tmpdir_unseeded:
            conn_u = sqlite3.connect(str(Path(tmpdir_unseeded) / "unseeded_plat.db"))
            try:
                gdb_u = CTIGraphDB(conn_u)
                gdb_u.upsert_entity(entity_type="attack-pattern", canonical_name="T1580", source_id="test")
                before_cnt = conn_u.execute("SELECT COUNT(*) FROM entities").fetchone()[0]
                for plat_query in ("AWS", "Azure", "GCP", "Kubernetes"):
                    self.assertIsNone(gdb_u.find_entity(plat_query))
                after_cnt = conn_u.execute("SELECT COUNT(*) FROM entities").fetchone()[0]
                self.assertEqual(before_cnt, after_cnt)
            finally:
                conn_u.close()

        # 2. In an environment with seeded doctrinal platforms:
        with tempfile.TemporaryDirectory() as tmpdir:
            conn = sqlite3.connect(str(Path(tmpdir) / "plat_test.db"))
            graph_db = CTIGraphDB(conn)
            seed_doctrinal_knowledge_base(graph_db)

            # AWS resolves to Amazon Web Services (identity: cloud-service-provider)
            aws_ent = graph_db.find_entity("AWS")
            self.assertIsNotNone(aws_ent)
            self.assertEqual(aws_ent["canonical_name"], "Amazon Web Services")
            self.assertEqual(aws_ent["entity_type"], "identity")
            self.assertEqual(aws_ent["sub_type"], "cloud-service-provider")

            # Azure resolves to Microsoft Azure (identity: cloud-service-provider)
            azure_ent = graph_db.find_entity("Azure")
            self.assertIsNotNone(azure_ent)
            self.assertEqual(azure_ent["canonical_name"], "Microsoft Azure")
            self.assertEqual(azure_ent["entity_type"], "identity")

            # GCP resolves to Google Cloud Platform (identity: cloud-service-provider)
            gcp_ent = graph_db.find_entity("GCP")
            self.assertIsNotNone(gcp_ent)
            self.assertEqual(gcp_ent["canonical_name"], "Google Cloud Platform")
            self.assertEqual(gcp_ent["entity_type"], "identity")

            # Kubernetes resolves to Kubernetes (identity: container-platform)
            k8s_ent = graph_db.find_entity("Kubernetes")
            self.assertIsNotNone(k8s_ent)
            self.assertEqual(k8s_ent["canonical_name"], "Kubernetes")
            self.assertEqual(k8s_ent["entity_type"], "identity")
            self.assertEqual(k8s_ent["sub_type"], "container-platform")

            # Scoped lookup with incorrect entity type returns None
            self.assertIsNone(graph_db.find_entity("AWS", entity_type="attack-pattern"))
            self.assertIsNone(graph_db.find_entity("AWS", entity_type="threat-actor"))
            self.assertIsNone(graph_db.find_entity("AWS", entity_type="malware"))

            # T1580 still resolves to T1580 attack pattern
            t1580 = graph_db.find_entity("T1580")
            self.assertIsNotNone(t1580)
            self.assertEqual(t1580["entity_type"], "attack-pattern")
            self.assertEqual(t1580["canonical_name"], "T1580 - Cloud Infrastructure Discovery")

            # Unknown platform returns None
            self.assertIsNone(graph_db.find_entity("UnknownPlatform777"))
            conn.close()


    def test_71_cve_exploitation_correlation_context_guardrails(self) -> None:
        """
        Phase 4B.1 P0: Correct CVE Exploitation Correlation.
        Requirements:
          - A CVE mention must not automatically establish exploitation.
          - Casual mentions, patch announcements, mitigations, and unaffected statements
            do NOT create EXPLOITS relationships.
          - Explicit active exploitation claims create ASSESSED relationships (evidence_grade 4),
            NEVER CONFIRMED from text alone.
          - Threat actor propagation is marked as ASSESSED with needs_review = True.
        """
        # 1. Unit tests for evaluate_cve_exploitation_context
        # Casual mention
        res_casual = evaluate_cve_exploitation_context(
            "This report discusses network architecture and mentions CVE-2024-3400 as an example of enterprise interfaces.",
            "CVE-2024-3400"
        )
        self.assertTrue(res_casual["has_cve"])
        self.assertFalse(res_casual["is_exploited"])
        self.assertEqual(res_casual["context_category"], "CASUAL_MENTION")

        # Patch announcement
        res_patch = evaluate_cve_exploitation_context(
            "Palo Alto Networks published a security advisory and released a hotfix patch for CVE-2024-3400 in PAN-OS.",
            "CVE-2024-3400"
        )
        self.assertTrue(res_patch["has_cve"])
        self.assertFalse(res_patch["is_exploited"])
        self.assertEqual(res_patch["context_category"], "PATCH_OR_MITIGATION")

        # Mitigation / workaround statement
        res_mit = evaluate_cve_exploitation_context(
            "Mitigation guidance: apply the temporary workaround for CVE-2024-3400 until firmware is updated.",
            "CVE-2024-3400"
        )
        self.assertTrue(res_mit["has_cve"])
        self.assertFalse(res_mit["is_exploited"])
        self.assertEqual(res_mit["context_category"], "PATCH_OR_MITIGATION")

        # Unaffected statement
        res_unaff = evaluate_cve_exploitation_context(
            "Our perimeter systems were audited and confirmed not affected by CVE-2024-3400.",
            "CVE-2024-3400"
        )
        self.assertTrue(res_unaff["has_cve"])
        self.assertFalse(res_unaff["is_exploited"])
        self.assertTrue(res_unaff.get("is_negated"))
        self.assertEqual(res_unaff["context_category"], "NOT_AFFECTED")

        # Explicit active exploitation claim
        res_exploit = evaluate_cve_exploitation_context(
            "Adversaries conducted active zero-day in-the-wild exploitation of CVE-2024-3400 to deploy backdoors.",
            "CVE-2024-3400"
        )
        self.assertTrue(res_exploit["has_cve"])
        self.assertTrue(res_exploit["is_exploited"])
        self.assertEqual(res_exploit["context_category"], "EXPLICIT_EXPLOITATION")
        self.assertEqual(res_exploit["epistemic_claim"], "ASSESSED")
        self.assertEqual(res_exploit["evidence_grade"], 4)

        # 2. Graph correlation integration test
        with tempfile.TemporaryDirectory() as tmpdir:
            conn = sqlite3.connect(str(Path(tmpdir) / "cve_corr_test.db"))
            graph_db = CTIGraphDB(conn)

            # Ingest CVE
            cve_id, _ = graph_db.upsert_entity(
                entity_type="vulnerability",
                canonical_name="CVE-2024-3400",
                source_id="cisa-kev",
                attributes={"cve_existence_status": "VERIFIED_EXISTENCE", "in_cisa_kev": True},
            )

            # Case A: Campaign with casual CVE mention -> must NOT create EXPLOITS edge
            camp_casual_id, _ = graph_db.upsert_entity(
                entity_type="campaign",
                canonical_name="Campaign Alpha Casual",
                source_id="test-feed",
                description="General threat intelligence summary referencing CVE-2024-3400 in historical comparison.",
            )

            correlator = IntelligenceCorrelator(graph_db)
            correlator._correlate_campaigns_and_vulnerabilities()

            rels_casual = [
                r for r in graph_db.get_entity_relationships(camp_casual_id)
                if r["relationship_type"] == "EXPLOITS"
            ]
            self.assertEqual(len(rels_casual), 0, "Casual mention should not create an EXPLOITS relationship!")

            # Case B: Campaign with patch announcement -> must NOT create EXPLOITS edge
            camp_patch_id, _ = graph_db.upsert_entity(
                entity_type="campaign",
                canonical_name="Campaign Beta Patch",
                source_id="test-feed",
                description="Vendor security bulletin: recommended update and patch released for CVE-2024-3400.",
            )
            correlator._correlate_campaigns_and_vulnerabilities()
            rels_patch = [
                r for r in graph_db.get_entity_relationships(camp_patch_id)
                if r["relationship_type"] == "EXPLOITS"
            ]
            self.assertEqual(len(rels_patch), 0, "Patch announcement should not create an EXPLOITS relationship!")

            # Case C: Campaign with explicit exploitation claims
            camp_exploit_id, _ = graph_db.upsert_entity(
                entity_type="campaign",
                canonical_name="Campaign Gamma Exploit",
                source_id="test-feed",
                description="Active zero-day in-the-wild exploitation of CVE-2024-3400 across target infrastructure.",
            )
            # Link campaign to a threat actor
            actor_id, _ = graph_db.upsert_entity(
                entity_type="threat-actor",
                canonical_name="TestActorVolt",
                source_id="mitre-attack",
            )
            graph_db.upsert_relationship(
                source_id=camp_exploit_id,
                relationship_type="ATTRIBUTED_TO",
                target_id=actor_id,
                evidence_source_id="mitre-attack",
                epistemic_claim="CONFIRMED",
                evidence_snippet="Attributed to TestActorVolt",
            )

            new_links = correlator._correlate_campaigns_and_vulnerabilities()
            self.assertGreaterEqual(new_links, 1)

            # Campaign -> EXPLOITS -> CVE must be ASSESSED (Grade 4), NEVER CONFIRMED from text alone
            camp_rels = [
                r for r in graph_db.get_entity_relationships(camp_exploit_id)
                if r["relationship_type"] == "EXPLOITS"
            ]
            self.assertEqual(len(camp_rels), 1)
            self.assertEqual(camp_rels[0]["epistemic_status"], "ASSESSED")
            self.assertNotEqual(camp_rels[0]["epistemic_status"], "CONFIRMED")
            self.assertIn("CVE-2024-3400", camp_rels[0]["target_name"])

            # Propagated Actor -> EXPLOITS -> CVE must be ASSESSED with needs_review = 1
            actor_cve_rels = [
                r for r in graph_db.get_entity_relationships(actor_id)
                if r["relationship_type"] == "EXPLOITS"
            ]
            self.assertEqual(len(actor_cve_rels), 1)
            self.assertEqual(actor_cve_rels[0]["epistemic_status"], "ASSESSED")
            self.assertEqual(actor_cve_rels[0]["needs_review"], 1, "Indirect actor exploitation must require review!")

            conn.close()


    def test_72_commodity_tool_attribution_suppression_and_supported_relationships(self) -> None:
        """
        Phase 4B.1 P0: Prevent Unsupported Commodity-Tool Attribution.
        Requirements:
          - Commodity tool usage is not sufficient evidence of actor identity.
          - Suppress unsupported automated attribution into verified actor findings.
          - Shared tool usage creates an unresolved hypothesis (needs_review = 1, epistemic_status = INFERRED, confidence <= 35.0).
          - Supported relationships (Actor -> USES -> Tool) remain intact.
          - Exclusive non-commodity malware creates ASSESSED attribution.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            conn = sqlite3.connect(str(Path(tmpdir) / "commodity_attr.db"))
            graph_db = CTIGraphDB(conn)

            # Seed 2 actors both using Cobalt Strike (commodity tool)
            actor1_id, _ = graph_db.upsert_entity(entity_type="threat-actor", canonical_name="GroupOne", source_id="test")
            actor2_id, _ = graph_db.upsert_entity(entity_type="threat-actor", canonical_name="GroupTwo", source_id="test")

            cs_id, _ = graph_db.upsert_entity(
                entity_type="malware",
                canonical_name="Cobalt Strike",
                source_id="mitre-attack",
                attributes={"is_commodity": True},
            )

            # Actor1 -> USES -> Cobalt Strike (CONFIRMED)
            graph_db.upsert_relationship(
                source_id=actor1_id, relationship_type="USES", target_id=cs_id,
                evidence_source_id="mitre-attack", epistemic_claim="CONFIRMED",
                evidence_snippet="MITRE documents GroupOne using Cobalt Strike."
            )
            # Actor2 -> USES -> Cobalt Strike (CONFIRMED)
            graph_db.upsert_relationship(
                source_id=actor2_id, relationship_type="USES", target_id=cs_id,
                evidence_source_id="mitre-attack", epistemic_claim="CONFIRMED",
                evidence_snippet="MITRE documents GroupTwo using Cobalt Strike."
            )

            # Ingest technical indicator for Cobalt Strike
            ioc_cs_id, _ = graph_db.upsert_entity(
                entity_type="indicator",
                canonical_name="198.51.100.22",
                source_id="abusech-threatfox",
                sub_type="ipv4-addr",
            )
            graph_db.upsert_relationship(
                source_id=ioc_cs_id, relationship_type="INDICATES", target_id=cs_id,
                evidence_source_id="abusech-threatfox", epistemic_claim="CONFIRMED",
                evidence_snippet="ThreatFox C2 beacon match for Cobalt Strike."
            )

            # Ingest exclusive non-commodity malware (e.g. ProprietaryImplant used only by GroupOne)
            prop_mw_id, _ = graph_db.upsert_entity(
                entity_type="malware",
                canonical_name="ProprietaryImplant",
                source_id="vendor-report",
                attributes={"is_commodity": False},
            )
            graph_db.upsert_relationship(
                source_id=actor1_id, relationship_type="USES", target_id=prop_mw_id,
                evidence_source_id="vendor-report", epistemic_claim="CONFIRMED",
                evidence_snippet="Exclusive proprietary implant of GroupOne."
            )
            ioc_prop_id, _ = graph_db.upsert_entity(
                entity_type="indicator",
                canonical_name="198.51.100.33",
                source_id="abusech-threatfox",
                sub_type="ipv4-addr",
            )
            graph_db.upsert_relationship(
                source_id=ioc_prop_id, relationship_type="INDICATES", target_id=prop_mw_id,
                evidence_source_id="abusech-threatfox", epistemic_claim="CONFIRMED",
                evidence_snippet="ThreatFox match for ProprietaryImplant."
            )

            correlator = IntelligenceCorrelator(graph_db)
            correlator.run_all_correlations()

            # 1. Supported tool relationships remain intact
            uses_rels = [
                r for r in graph_db.get_entity_relationships(actor1_id)
                if r["relationship_type"] == "USES" and r["target_id"] == cs_id
            ]
            self.assertEqual(len(uses_rels), 1)
            self.assertEqual(uses_rels[0]["epistemic_status"], "CONFIRMED")

            # 2. Cobalt Strike indicator attribution: must be an unresolved hypothesis
            cs_attr_rels = [
                r for r in graph_db.get_entity_relationships(ioc_cs_id)
                if r["relationship_type"] == "ATTRIBUTED_TO"
            ]
            for r in cs_attr_rels:
                self.assertEqual(r["epistemic_status"], "INFERRED")
                self.assertEqual(r["needs_review"], 1, "Commodity tool attribution must be flagged needs_review!")
                self.assertLessEqual(r["confidence_score"], 35.0)

            # 3. Investigation Dossier check: CTIInvestigator must EXCLUDE commodity tool attributions
            # from verified threat actor findings!
            investigator = CTIInvestigator(db=graph_db, correlator=correlator)
            dossier_cs = investigator.investigate("198.51.100.22")
            self.assertIsNotNone(dossier_cs)
            # Verified Threat Actors in Section 3 must NOT contain GroupOne or GroupTwo from Cobalt Strike alone
            self.assertEqual(
                len(dossier_cs["3_associated_threat_actors"]), 0,
                "Commodity tool indicator must NOT produce verified threat actor findings!"
            )
            # Must appear in unresolved relationships
            unresolved = dossier_cs.get("unresolved_relationships_for_review", [])
            self.assertGreaterEqual(len(unresolved), 1)

            # 4. In contrast, exclusive malware DOES attribute to GroupOne as ASSESSED (> 60.0)
            prop_attr_rels = [
                r for r in graph_db.get_entity_relationships(ioc_prop_id)
                if r["relationship_type"] == "ATTRIBUTED_TO"
            ]
            self.assertEqual(len(prop_attr_rels), 1)
            self.assertEqual(prop_attr_rels[0]["target_name"], "GroupOne")
            self.assertEqual(prop_attr_rels[0]["epistemic_status"], "ASSESSED")
            self.assertEqual(prop_attr_rels[0]["needs_review"], 0)
            self.assertGreater(prop_attr_rels[0]["confidence_score"], 60.0)

            dossier_prop = investigator.investigate("198.51.100.33")
            self.assertIsNotNone(dossier_prop)
            self.assertEqual(len(dossier_prop["3_associated_threat_actors"]), 1)
            self.assertEqual(dossier_prop["3_associated_threat_actors"][0]["canonical_name"], "GroupOne")

            conn.close()


    def test_73_information_credibility_integration_and_unknown_handling(self) -> None:
        """
        Phase 4B.1 P0: Incorporate Information Credibility into Confidence Assessment.
        Requirements:
          - Admiralty ratings (1-6) are ordinal categories, not probabilities.
          - Information credibility transparently contributes to composite confidence.
          - UNKNOWN credibility is preserved as UNKNOWN and does not inflate confidence.
          - Qualitative confidence bands (VERY_HIGH, HIGH, MODERATE, LOW, VERY_LOW) are exposed.
          - Explainability: contributing dimensions are inspectable.
        """
        # 1. Information credibility ordinal weights and band mapping
        cred1 = compute_information_credibility(["1"])
        self.assertEqual(cred1["information_credibility"], 1.00)
        self.assertEqual(cred1["best_credibility"], "1")
        self.assertEqual(cred1["credibility_band"], "CONFIRMED")
        self.assertTrue(cred1["is_assessed"])
        self.assertFalse(cred1["is_unknown"])

        cred2 = compute_information_credibility(["2"])
        self.assertEqual(cred2["information_credibility"], 0.85)
        self.assertEqual(cred2["credibility_band"], "PROBABLY_TRUE")

        cred5 = compute_information_credibility(["5"])
        self.assertEqual(cred5["information_credibility"], 0.30)
        self.assertEqual(cred5["credibility_band"], "IMPROBABLE")

        # UNKNOWN credibility check: must be marked unassessed and baseline 0.40
        cred_unk = compute_information_credibility(["UNKNOWN"])
        self.assertEqual(cred_unk["information_credibility"], 0.40)
        self.assertTrue(cred_unk["is_unknown"])
        self.assertFalse(cred_unk["is_assessed"])
        self.assertEqual(cred_unk["credibility_band"], "UNKNOWN")

        cred_empty = compute_information_credibility([])
        self.assertEqual(cred_empty["information_credibility"], 0.40)
        self.assertTrue(cred_empty["is_unknown"])

        # 2. Entity confidence incorporation
        # Entity with Credibility 1 vs Credibility 5 (all else equal)
        score_high = compute_entity_confidence(
            entity_type="threat-actor",
            sub_type="intrusion-set",
            admiralty_ratings=["B"],
            credibility_ratings=["1"],  # Confirmed
            independent_source_count=1,
            last_seen_at=None,
        )
        score_low = compute_entity_confidence(
            entity_type="threat-actor",
            sub_type="intrusion-set",
            admiralty_ratings=["B"],
            credibility_ratings=["5"],  # Improbable
            independent_source_count=1,
            last_seen_at=None,
        )
        # S_rel=0.85, E_conf=0.84
        # High: 0.40*0.85 + 0.25*1.00 + 0.35*0.84 = 0.34 + 0.25 + 0.294 = 0.884 -> 88.4 (VERY_HIGH)
        # Low:  0.40*0.85 + 0.25*0.30 + 0.35*0.84 = 0.34 + 0.075 + 0.294 = 0.709 -> 70.9 (HIGH)
        self.assertGreater(
            score_high["confidence_score"], score_low["confidence_score"] + 15.0,
            "Credibility 1 must yield significantly higher confidence than Credibility 5!"
        )
        self.assertIn("confidence_band", score_high)
        self.assertEqual(score_high["confidence_band"], "VERY_HIGH")
        self.assertEqual(score_low["confidence_band"], "HIGH")

        # Entity with UNKNOWN credibility must not exceed Credibility 1
        score_unk = compute_entity_confidence(
            entity_type="threat-actor",
            sub_type="intrusion-set",
            admiralty_ratings=["B"],
            credibility_ratings=["UNKNOWN"],
            independent_source_count=1,
            last_seen_at=None,
        )
        self.assertLess(score_unk["confidence_score"], score_high["confidence_score"])
        self.assertTrue(score_unk["information_credibility"]["is_unknown"])

        # 3. Relationship confidence incorporation
        rel_high = compute_relationship_confidence(
            relationship_type="EXPLOITS",
            epistemic_status="ASSESSED",
            admiralty_ratings=["B"],
            credibility_ratings=["1"],
            independent_source_count=1,
        )
        rel_low = compute_relationship_confidence(
            relationship_type="EXPLOITS",
            epistemic_status="ASSESSED",
            admiralty_ratings=["B"],
            credibility_ratings=["5"],
            independent_source_count=1,
        )
        self.assertGreater(
            rel_high["confidence_score"], rel_low["confidence_score"] + 10.0,
            "Relationship with Credibility 1 must have higher confidence than Credibility 5!"
        )
        self.assertIn("confidence_band", rel_high)
        self.assertIn(rel_high["confidence_band"], ("VERY_HIGH", "HIGH"))

        # Explainability check: all components inspectable
        for k in ("source_reliability", "information_credibility", "evidence_confidence", "confidence_band"):
            self.assertIn(k, score_high)
            self.assertIn(k, rel_high)


    def test_74_generic_alias_ambiguity_and_curated_alias_resolution(self) -> None:
        """
        Phase 4B.1 P0: Protect Ambiguous Generic Aliases.
        Requirements:
          - Generic dictionary terms (beacon, zinc) do NOT resolve to specific threat entities
            without explicit entity-type scoping or context.
          - Unscoped lookup returns None / ambiguous.
          - Scoped lookup (entity_type='malware' or 'threat-actor') resolves properly.
          - Curated, non-generic aliases (e.g. Midnight Blizzard, G0016) resolve directly.
          - Free-text entity scanner skips generic terms without domain context keywords.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            conn = sqlite3.connect(str(Path(tmpdir) / "alias_ambig_test.db"))
            graph_db = CTIGraphDB(conn)

            # Ingest Cobalt Strike with alias 'beacon'
            cs_id, _ = graph_db.upsert_entity(
                entity_type="malware",
                canonical_name="Cobalt Strike",
                source_id="mitre-attack",
                aliases=["Beacon", "CobaltStrike"],
            )

            # Ingest Lazarus Group with alias 'zinc'
            laz_id, _ = graph_db.upsert_entity(
                entity_type="threat-actor",
                canonical_name="Lazarus Group",
                source_id="mitre-attack",
                aliases=["ZINC", "HIDDEN COBRA"],
            )

            # Ingest APT29 with non-generic curated aliases
            apt29_id, _ = graph_db.upsert_entity(
                entity_type="threat-actor",
                canonical_name="APT29",
                source_id="mitre-attack",
                aliases=["Midnight Blizzard", "Cozy Bear", "G0016"],
            )

            # --- 1. Unscoped Generic Alias Lookups: Must Be Guarded ---
            matches_beacon = graph_db.get_alias_matches("beacon")
            self.assertTrue(matches_beacon["is_ambiguous"])
            self.assertEqual(matches_beacon["ambiguity_reason"], "GENERIC_DICTIONARY_TERM_WITHOUT_TYPE_SCOPE")
            self.assertIsNone(graph_db.resolve_alias("beacon"))
            self.assertIsNone(graph_db.find_entity("beacon"))

            matches_zinc = graph_db.get_alias_matches("zinc")
            self.assertTrue(matches_zinc["is_ambiguous"])
            self.assertEqual(matches_zinc["ambiguity_reason"], "GENERIC_DICTIONARY_TERM_WITHOUT_TYPE_SCOPE")
            self.assertIsNone(graph_db.resolve_alias("zinc"))
            self.assertIsNone(graph_db.find_entity("zinc"))

            # --- 2. Scoped Generic Alias Lookups: Resolve Safely ---
            scoped_beacon_matches = graph_db.get_alias_matches("beacon", entity_type="malware")
            self.assertFalse(scoped_beacon_matches["is_ambiguous"])
            self.assertEqual(graph_db.resolve_alias("beacon", entity_type="malware"), cs_id)
            cs_found = graph_db.find_entity("beacon", entity_type="malware")
            self.assertIsNotNone(cs_found)
            self.assertEqual(cs_found["canonical_name"], "Cobalt Strike")

            scoped_zinc_matches = graph_db.get_alias_matches("zinc", entity_type="threat-actor")
            self.assertFalse(scoped_zinc_matches["is_ambiguous"])
            self.assertEqual(graph_db.resolve_alias("zinc", entity_type="threat-actor"), laz_id)
            laz_found = graph_db.find_entity("zinc", entity_type="threat-actor")
            self.assertIsNotNone(laz_found)
            self.assertEqual(laz_found["canonical_name"], "Lazarus Group")

            # --- 3. Curated Non-Generic Aliases: Resolve Directly Without Type Scope ---
            for syn in ("Midnight Blizzard", "Cozy Bear", "G0016", "HIDDEN COBRA", "CobaltStrike"):
                ent = graph_db.find_entity(syn)
                self.assertIsNotNone(ent, f"Failed to resolve curated alias '{syn}'")

            # --- 4. Free-Text Scanner Guardrail (match_known_entities_in_text) ---
            # Plain dictionary use of 'beacon' or 'zinc' must NOT trigger entity matches
            txt_benign_beacon = "The network monitoring tool recorded a routine heartbeat beacon from internal hosts."
            matched_benign_beacon = match_known_entities_in_text(graph_db, txt_benign_beacon)
            self.assertEqual(len(matched_benign_beacon), 0, "Benign 'beacon' text should not match Cobalt Strike!")

            txt_benign_zinc = "Analysis showed elevated zinc trace levels in physical water quality samples."
            matched_benign_zinc = match_known_entities_in_text(graph_db, txt_benign_zinc)
            self.assertEqual(len(matched_benign_zinc), 0, "Benign 'zinc' text should not match Lazarus Group!")

            # Contextual security use DOES trigger matches
            txt_sec_beacon = "The threat actor deployed a Cobalt Strike beacon payload on infected domain controllers."
            matched_sec_beacon = match_known_entities_in_text(graph_db, txt_sec_beacon)
            self.assertEqual(len(matched_sec_beacon), 1)
            self.assertEqual(matched_sec_beacon[0]["canonical_name"], "Cobalt Strike")

            txt_sec_zinc = "The DPRK threat actor known as ZINC conducted an intrusion targeting aerospace engineers."
            matched_sec_zinc = match_known_entities_in_text(graph_db, txt_sec_zinc)
            self.assertEqual(len(matched_sec_zinc), 1)
            self.assertEqual(matched_sec_zinc[0]["canonical_name"], "Lazarus Group")

            conn.close()


    def test_75_provenance_preservation_and_review_state_filtering(self) -> None:
        """
        Phase 4B.1 P0: Provenance Preservation & Review-State Filtering.
        Requirements:
          - Historical source claims and original raw identifiers remain unaltered.
          - Unverified and needs_review relationships stay out of verified findings.
          - Conflicting intelligence is flagged and alerts surfaced.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            conn = sqlite3.connect(str(Path(tmpdir) / "provenance_test.db"))
            graph_db = CTIGraphDB(conn)

            # Ingest indicator with raw observable and provenance
            raw_c2 = "hxxps://malicious-c2.corp-attack.net:8443/api/v1/session"
            canon_c2 = "https://malicious-c2.corp-attack.net:8443/api/v1/session"
            eid, is_new = graph_db.upsert_entity(
                entity_type="indicator",
                canonical_name=canon_c2,
                original_value=raw_c2,
                source_id="abusech-threatfox",
                sub_type="url",
                description="ThreatFox live C2 feed",
            )
            self.assertTrue(is_new)
            ent = graph_db.find_entity(eid)
            self.assertEqual(ent["original_value"], raw_c2, "Original defanged string must be preserved!")
            self.assertEqual(ent["canonical_name"], canon_c2)

            # Ingest a threat actor
            act_id, _ = graph_db.upsert_entity(
                entity_type="threat-actor",
                canonical_name="AdversaryOmega",
                source_id="mandiant-rss",
            )

            # Link with needs_review = 1 (unverified/needs review)
            graph_db.upsert_relationship(
                source_id=eid,
                relationship_type="ATTRIBUTED_TO",
                target_id=act_id,
                evidence_source_id="mandiant-rss",
                epistemic_claim="UNVERIFIED",
                evidence_snippet="Preliminary uncorroborated report note linking C2 to AdversaryOmega.",
                needs_review=True,
            )

            # Ingest a malware entity linked with CONFIRMED status
            mw_id, _ = graph_db.upsert_entity(
                entity_type="malware",
                canonical_name="VerifiedTrojan",
                source_id="abusech-threatfox",
            )
            graph_db.upsert_relationship(
                source_id=eid,
                relationship_type="INDICATES",
                target_id=mw_id,
                evidence_source_id="abusech-threatfox",
                epistemic_claim="CONFIRMED",
                evidence_snippet="ThreatFox vetted signature match.",
            )

            # Run investigation on indicator
            investigator = CTIInvestigator(db=graph_db)
            dossier = investigator.investigate(canon_c2)
            self.assertIsNotNone(dossier)

            # Verified Malware family in Section 4 must be present
            self.assertEqual(len(dossier["4_malware_and_tools"]), 1)
            self.assertEqual(dossier["4_malware_and_tools"][0]["canonical_name"], "VerifiedTrojan")

            # Verified Threat Actors in Section 3 must be EMPTY because the ATTRIBUTED_TO edge is needs_review
            self.assertEqual(len(dossier["3_associated_threat_actors"]), 0)

            # The unverified edge must be captured in unresolved relationships
            unresolved = dossier.get("unresolved_relationships_for_review", [])
            self.assertEqual(len(unresolved), 1)
            self.assertEqual(unresolved[0]["canonical_name"], "AdversaryOmega")

            # Conflicts and gaps must highlight review filtering
            gaps = " ".join(dossier.get("13_conflicting_or_missing_information", []))
            self.assertIn("Excluded from active ATT&CK mappings", gaps)

            conn.close()


    def test_76_interaction_and_epistemic_safety(self) -> None:
        """
        Phase 4B.1: Cross-Component Interaction and Defense-in-Depth Verification.
        Verifies that corrections in one module do not reintroduce false correlations
        through another:
          - A campaign mentioning cloud platforms (AWS, Azure) and CVEs in patch/advisory
            context does NOT resolve to T1580, does NOT create EXPLOITS edges, and does NOT
            falsely attribute commodity tool indicators.
          - Multi-source corroboration promotion preserves guardrails and never promotes
            needs_review or invalid relationships.
          - Qualitative confidence bands and information credibility remain inspectable.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            conn = sqlite3.connect(str(Path(tmpdir) / "interaction_test.db"))
            graph_db = CTIGraphDB(conn)
            seed_doctrinal_knowledge_base(graph_db)

            # Ingest CVE with valid format and unknown existence
            cve_id, _ = graph_db.upsert_entity(
                entity_type="vulnerability",
                canonical_name="CVE-2024-3400",
                source_id="test-advisory",
                attributes={"cve_existence_status": "UNKNOWN_EXISTENCE", "in_cisa_kev": False},
            )

            # Ingest a campaign discussing AWS, Azure, and a patch for CVE-2024-3400
            camp_id, _ = graph_db.upsert_entity(
                entity_type="campaign",
                canonical_name="Cloud Advisory Campaign",
                source_id="test-advisory",
                description=(
                    "Vendor advisory regarding AWS and Azure cloud environments: "
                    "recommending security updates and patch installation for CVE-2024-3400."
                ),
            )

            # Ingest a commodity tool (Cobalt Strike) and an indicator
            cs_ent = graph_db.find_entity("Cobalt Strike")
            self.assertIsNotNone(cs_ent)
            ioc_id, _ = graph_db.upsert_entity(
                entity_type="indicator",
                canonical_name="198.51.100.88",
                source_id="test-feed",
                sub_type="ipv4-addr",
            )
            graph_db.upsert_relationship(
                source_id=ioc_id,
                relationship_type="INDICATES",
                target_id=cs_ent["id"],
                evidence_source_id="test-feed",
                epistemic_claim="CONFIRMED",
                evidence_snippet="Beacon traffic detected",
            )

            correlator = IntelligenceCorrelator(graph_db)
            correlator.run_all_correlations()

            # 1. AWS query must resolve to Amazon Web Services, NOT T1580
            aws_res = graph_db.find_entity("AWS")
            self.assertEqual(aws_res["canonical_name"], "Amazon Web Services")
            self.assertNotEqual(aws_res["canonical_name"], "T1580 - Cloud Infrastructure Discovery")

            # 2. Campaign must NOT exploit CVE-2024-3400 because context was patch guidance
            camp_cve_rels = [
                r for r in graph_db.get_entity_relationships(camp_id)
                if r["relationship_type"] == "EXPLOITS"
            ]
            self.assertEqual(len(camp_cve_rels), 0)

            # 3. Commodity tool indicator attribution must be needs_review = 1 and INFERRED
            ioc_attr = [
                r for r in graph_db.get_entity_relationships(ioc_id)
                if r["relationship_type"] == "ATTRIBUTED_TO"
            ]
            for r in ioc_attr:
                self.assertEqual(r["epistemic_status"], "INFERRED")
                self.assertEqual(r["needs_review"], 1)

            # 4. Multi-source promotion must NOT promote needs_review relationships
            promoted = correlator._promote_multi_source_corroborations()
            self.assertEqual(promoted, 0)

            # 5. Full dossier investigation on campaign
            investigator = CTIInvestigator(db=graph_db, correlator=correlator)
            dossier = investigator.investigate("Cloud Advisory Campaign")
            self.assertIsNotNone(dossier)
            # Vulnerabilities list must be empty (no false EXPLOITS edge)
            self.assertEqual(len(dossier["8_exploited_vulnerabilities"]), 0)

            conn.close()


    def test_77_persistent_commodity_attribution_and_rescore_invariance(self) -> None:
        """
        Phase 4B.1.2 P0: Persist commodity-tool attribution safeguards.
        Invariant: An inferred commodity-tool attribution relationship must never exceed
        the 35.0 confidence cap upon reload, single rescore, repeated rescore, evidence update,
        or batch rescoring. Ordinary non-commodity relationships must not be capped.
        """
        conn = sqlite3.connect(":memory:")
        db = CTIGraphDB(conn)

        # 1. Register threat actors, commodity malware, exclusive malware, indicator
        db.upsert_entity(entity_type="threat-actor", canonical_name="APT29", source_id="test")
        db.upsert_entity(entity_type="threat-actor", canonical_name="FIN7", source_id="test")
        db.upsert_entity(entity_type="malware", canonical_name="Cobalt Strike", source_id="test")
        db.upsert_entity(entity_type="malware", canonical_name="CustomExclusiveImplant", source_id="test")
        db.upsert_entity(entity_type="indicator", canonical_name="198.51.100.55", sub_type="ipv4-addr", source_id="test")
        db.upsert_entity(entity_type="indicator", canonical_name="198.51.100.99", sub_type="ipv4-addr", source_id="test")

        act_apt29 = db.find_entity("APT29")
        act_fin7 = db.find_entity("FIN7")
        mw_cs = db.find_entity("Cobalt Strike")
        mw_ex = db.find_entity("CustomExclusiveImplant")
        ioc_cs = db.find_entity("198.51.100.55")
        ioc_ex = db.find_entity("198.51.100.99")

        # Actors use tools
        db.upsert_relationship(source_id=act_apt29["id"], relationship_type="USES", target_id=mw_cs["id"], evidence_source_id="test", evidence_snippet="Uses CS", epistemic_claim="CONFIRMED")
        db.upsert_relationship(source_id=act_fin7["id"], relationship_type="USES", target_id=mw_cs["id"], evidence_source_id="test", evidence_snippet="Uses CS", epistemic_claim="CONFIRMED")
        db.upsert_relationship(source_id=act_apt29["id"], relationship_type="USES", target_id=mw_ex["id"], evidence_source_id="test", evidence_snippet="Exclusive implant", epistemic_claim="CONFIRMED")

        # Indicators indicate tools
        db.upsert_relationship(source_id=ioc_cs["id"], relationship_type="INDICATES", target_id=mw_cs["id"], evidence_source_id="test", evidence_snippet="CS beacon", epistemic_claim="CONFIRMED")
        db.upsert_relationship(source_id=ioc_ex["id"], relationship_type="INDICATES", target_id=mw_ex["id"], evidence_source_id="test", evidence_snippet="Exclusive beacon", epistemic_claim="CONFIRMED")

        # Run correlation
        corr = IntelligenceCorrelator(db)
        corr.run_all_correlations()

        # Check commodity attribution
        cs_rels = [r for r in db.get_entity_relationships(ioc_cs["id"]) if r["relationship_type"] == "ATTRIBUTED_TO"]
        self.assertGreaterEqual(len(cs_rels), 1)
        for r in cs_rels:
            # Persistent column must be 1
            self.assertEqual(r["via_commodity_tool"], 1)
            self.assertEqual(r["needs_review"], 1)
            self.assertLessEqual(r["confidence_score"], 35.0)
            self.assertLessEqual(r["attribution_confidence_score"], 35.0)

            # Invariant: Recompute score repeatedly
            for _ in range(5):
                db._recompute_relationship_score(r["id"])
                reloaded = conn.execute("SELECT * FROM relationships WHERE id = ?", (r["id"],)).fetchone()
                self.assertEqual(reloaded["via_commodity_tool"], 1)
                self.assertLessEqual(reloaded["confidence_score"], 35.0)
                self.assertLessEqual(reloaded["attribution_confidence_score"], 35.0)

            # Invariant: Update evidence without resetting via_commodity_tool
            db.upsert_relationship(
                source_id=r["source_id"],
                relationship_type=r["relationship_type"],
                target_id=r["target_id"],
                evidence_source_id="new-feed",
                evidence_snippet="Additional telemetry corroboration",
                epistemic_claim="REPORTED",
            )
            reloaded_after_ev = conn.execute("SELECT * FROM relationships WHERE id = ?", (r["id"],)).fetchone()
            self.assertEqual(reloaded_after_ev["via_commodity_tool"], 1)
            self.assertLessEqual(reloaded_after_ev["confidence_score"], 35.0)

        # Check exclusive tool attribution (NOT commodity, NOT capped at 35.0)
        ex_rels = [r for r in db.get_entity_relationships(ioc_ex["id"]) if r["relationship_type"] == "ATTRIBUTED_TO"]
        self.assertGreaterEqual(len(ex_rels), 1)
        for r in ex_rels:
            self.assertEqual(r["via_commodity_tool"], 0)
            self.assertGreater(r["confidence_score"], 35.0)

        conn.close()


    def test_78_stix21_export_unverified_exclusion_and_review_mode(self) -> None:
        """
        Phase 4B.1.2 P0: Prevent unverified STIX export leakage.
        Verifies:
        - By default (include_unverified=False), review-flagged and commodity-inferred
          relationships are excluded.
        - Verified relationships (Actor USES Tool) are NOT excluded solely because of tool.
        - Opt-in review export (include_unverified=True) preserves hypotheses with custom extension properties.
        - No dangling references appear in either mode.
        """
        entities = [
            {"id": "act-1", "entity_type": "threat-actor", "canonical_name": "APT29", "created_at": "2026-11-01T00:00:00Z", "confidence_score": 85.0},
            {"id": "mw-1", "entity_type": "malware", "canonical_name": "Cobalt Strike", "created_at": "2026-11-01T00:00:00Z", "confidence_score": 80.0},
            {"id": "ind-1", "entity_type": "indicator", "canonical_name": "198.51.100.1", "sub_type": "ipv4-addr", "created_at": "2026-11-01T00:00:00Z", "confidence_score": 75.0},
        ]
        relationships = [
            # 1. Verified relationship involving commodity tool
            {
                "id": "rel-uses",
                "source_id": "act-1",
                "relationship_type": "USES",
                "target_id": "mw-1",
                "created_at": "2026-11-01T00:00:00Z",
                "confidence_score": 80.0,
                "epistemic_status": "CONFIRMED",
                "needs_review": 0,
                "via_commodity_tool": 0,
            },
            # 2. Inferred review-flagged commodity attribution
            {
                "id": "rel-attr",
                "source_id": "ind-1",
                "relationship_type": "ATTRIBUTED_TO",
                "target_id": "act-1",
                "created_at": "2026-11-01T00:00:00Z",
                "confidence_score": 35.0,
                "epistemic_status": "INFERRED",
                "needs_review": 1,
                "via_commodity_tool": 1,
            },
            # 3. Explicit UNVERIFIED relationship
            {
                "id": "rel-unv",
                "source_id": "mw-1",
                "relationship_type": "COMMUNICATES_WITH",
                "target_id": "ind-1",
                "created_at": "2026-11-01T00:00:00Z",
                "confidence_score": 25.0,
                "epistemic_status": "UNVERIFIED",
                "needs_review": 1,
                "via_commodity_tool": 0,
            },
        ]

        # Mode A: Default Safe Export
        bundle_default = export_stix21_bundle(entities, relationships, include_unverified=False)
        self.assertNotIn("x_cloud_sentinel_review_bundle", bundle_default)
        exported_rel_types = [obj.get("relationship_type") for obj in bundle_default["objects"] if obj.get("type") == "relationship"]
        # Only 'uses' must be exported; 'attributed-to' and 'communicates-with' must be excluded!
        self.assertEqual(exported_rel_types, ["uses"])
        exported_ids = {obj["id"] for obj in bundle_default["objects"]}
        for obj in bundle_default["objects"]:
            if obj["type"] == "relationship":
                self.assertIn(obj["source_ref"], exported_ids)
                self.assertIn(obj["target_ref"], exported_ids)

        # Mode B: Opt-In Review Export
        bundle_review = export_stix21_bundle(entities, relationships, include_unverified=True)
        self.assertTrue(bundle_review.get("x_cloud_sentinel_review_bundle"))
        rev_rel_objects = [obj for obj in bundle_review["objects"] if obj.get("type") == "relationship"]
        self.assertEqual(len(rev_rel_objects), 3)

        attr_obj = next(obj for obj in rev_rel_objects if obj["relationship_type"] == "attributed-to")
        self.assertTrue(attr_obj.get("x_cloud_sentinel_needs_review"))
        self.assertTrue(attr_obj.get("x_cloud_sentinel_via_commodity_tool"))
        self.assertTrue(attr_obj.get("x_cloud_sentinel_unresolved"))


    def test_79_admiralty_credibility_semantics_and_zero_unknown_inflation(self) -> None:
        """
        Phase 4B.1.2 P0: Correct Admiralty Information Credibility semantics.
        """
        # Ratings 1-5 assessed weights
        self.assertEqual(compute_information_credibility(["1"])["information_credibility"], 1.00)
        self.assertEqual(compute_information_credibility(["2"])["information_credibility"], 0.85)
        self.assertEqual(compute_information_credibility(["3"])["information_credibility"], 0.70)
        self.assertEqual(compute_information_credibility(["4"])["information_credibility"], 0.50)
        self.assertEqual(compute_information_credibility(["5"])["information_credibility"], 0.30)

        # Rating 6: Indeterminate (Truth cannot be judged)
        cred6 = compute_information_credibility(["6"])
        self.assertEqual(cred6["information_credibility"], 0.40)
        self.assertFalse(cred6["is_assessed"])
        self.assertTrue(cred6["is_unknown"])
        self.assertEqual(cred6["credibility_band"], "TRUTH_CANNOT_BE_JUDGED")

        # UNKNOWN credibility alone
        cred_unk = compute_information_credibility(["UNKNOWN"])
        self.assertEqual(cred_unk["information_credibility"], 0.40)
        self.assertFalse(cred_unk["is_assessed"])
        self.assertTrue(cred_unk["is_unknown"])

        # P0 Mandatory Requirement: compute_information_credibility(['5', 'UNKNOWN'])
        # MUST NOT produce a higher assessed credibility score than rating 5 alone!
        cred5_unk = compute_information_credibility(["5", "UNKNOWN"])
        self.assertLessEqual(cred5_unk["information_credibility"], 0.30)
        self.assertEqual(cred5_unk["information_credibility"], 0.30)
        self.assertEqual(cred5_unk["best_credibility"], "5")
        self.assertTrue(cred5_unk["is_assessed"])
        self.assertFalse(cred5_unk["is_unknown"])

        # Rating 5 combined with Rating 6 must NOT inflate score
        cred5_6 = compute_information_credibility(["5", "6"])
        self.assertLessEqual(cred5_6["information_credibility"], 0.30)
        self.assertEqual(cred5_6["information_credibility"], 0.30)

        # Conflicting ratings: 1 vs 5
        cred_conflict = compute_information_credibility(["1", "5"])
        self.assertTrue(cred_conflict["has_conflict"])
        self.assertLessEqual(cred_conflict["information_credibility"], 0.50)
        self.assertEqual(cred_conflict["credibility_band"], "CONFLICTING")

        # Multiple identical ratings
        cred_multi = compute_information_credibility(["2", "2", "2"])
        self.assertEqual(cred_multi["information_credibility"], 0.85)
        self.assertFalse(cred_multi["has_conflict"])


    def test_80_cve_contextual_categories_and_research_differentiation(self) -> None:
        """
        Phase 4B.1.2 P0: Contextual categories and exploit research differentiation.
        """
        # 1. Published PoC
        r1 = evaluate_cve_exploitation_context("A proof-of-concept exploit for CVE-2024-3400 was published.", "CVE-2024-3400")
        self.assertEqual(r1["context_category"], "POC_AVAILABLE")
        self.assertFalse(r1["is_exploited"])

        # 2. Weaponized PoC on GitHub
        r2 = evaluate_cve_exploitation_context("A weaponized proof-of-concept exploit for CVE-2024-3400 was published on GitHub.", "CVE-2024-3400")
        self.assertEqual(r2["context_category"], "POC_AVAILABLE")
        self.assertFalse(r2["is_exploited"])

        # 3. Controlled laboratory demonstration
        r3 = evaluate_cve_exploitation_context("Researchers demonstrated zero-day exploitation in a controlled laboratory environment for CVE-2024-3400.", "CVE-2024-3400")
        self.assertEqual(r3["context_category"], "LAB_DEMONSTRATION")
        self.assertFalse(r3["is_exploited"])

        # 4. Authorized penetration testing exercise
        r4 = evaluate_cve_exploitation_context("Authorized penetration testing exercise demonstrated exploit payload against CVE-2024-3400.", "CVE-2024-3400")
        self.assertEqual(r4["context_category"], "LAB_DEMONSTRATION")
        self.assertFalse(r4["is_exploited"])

        # 5. Simulated exploitation
        r5 = evaluate_cve_exploitation_context("Red team simulated exploitation of CVE-2024-3400 in a testbed.", "CVE-2024-3400")
        self.assertEqual(r5["context_category"], "LAB_DEMONSTRATION")
        self.assertFalse(r5["is_exploited"])

        # 6. Real-world in-the-wild exploitation
        r6 = evaluate_cve_exploitation_context("Security researchers observed CVE-2024-3400 being exploited in the wild against internet-facing devices.", "CVE-2024-3400")
        self.assertEqual(r6["context_category"], "EXPLICIT_EXPLOITATION")
        self.assertTrue(r6["is_exploited"])
        self.assertEqual(r6["evidence_grade"], 4)
        self.assertEqual(r6["epistemic_claim"], "ASSESSED")

        # 7. Historical exploitation followed by patching
        r7 = evaluate_cve_exploitation_context("CVE-2024-3400 was exploited in the wild in 2024, but the affected systems have since been patched.", "CVE-2024-3400")
        self.assertEqual(r7["context_category"], "HISTORICAL_EXPLOITATION")
        self.assertFalse(r7["is_exploited"])

        # 8. Conditional exploitation
        r8 = evaluate_cve_exploitation_context("If attackers exploit CVE-2024-3400, they could gain remote access.", "CVE-2024-3400")
        self.assertEqual(r8["context_category"], "CONDITIONAL_EXPLOITATION")
        self.assertFalse(r8["is_exploited"])

        # 9. Explicit negation
        r9 = evaluate_cve_exploitation_context("Our investigation found no evidence of exploitation of CVE-2024-3400.", "CVE-2024-3400")
        self.assertEqual(r9["context_category"], "NOT_AFFECTED")
        self.assertFalse(r9["is_exploited"])

        # 10. Patch announcement
        r10 = evaluate_cve_exploitation_context("Update available for CVE-2024-3400. Administrators should install the latest security update.", "CVE-2024-3400")
        self.assertEqual(r10["context_category"], "PATCH_OR_MITIGATION")
        self.assertFalse(r10["is_exploited"])


    def test_81_cve_sentence_boundaries_and_claim_conflict_preservation(self) -> None:
        """
        Phase 4B.1.2 P0: Sentence boundaries and conflict preservation.
        """
        # 1. Cross-CVE isolation: Sentence 1 negation for CVE-A does not suppress Sentence 2 positive claim for CVE-B
        multi_cve_text = (
            "Our investigation found no evidence of exploitation of CVE-2024-1111. "
            "However, security researchers observed CVE-2024-3400 being actively exploited in the wild."
        )
        res_a = evaluate_cve_exploitation_context(multi_cve_text, "CVE-2024-1111")
        res_b = evaluate_cve_exploitation_context(multi_cve_text, "CVE-2024-3400")
        self.assertEqual(res_a["context_category"], "NOT_AFFECTED")
        self.assertFalse(res_a["is_exploited"])
        self.assertEqual(res_b["context_category"], "EXPLICIT_EXPLOITATION")
        self.assertTrue(res_b["is_exploited"])

        # 2. Multi-occurrence: Early casual mention does not suppress later active exploitation in paragraph 3
        distant_mention_text = (
            "CVE-2024-3400 was analyzed in the introductory background. "
            + (" " * 400)
            + "Later telemetry confirmed adversaries actively exploited CVE-2024-3400 in the wild."
        )
        res_dist = evaluate_cve_exploitation_context(distant_mention_text, "CVE-2024-3400")
        self.assertEqual(res_dist["context_category"], "EXPLICIT_EXPLOITATION")
        self.assertTrue(res_dist["is_exploited"])

        # 3. Conflicting claims across sentences for same CVE
        conflict_text = (
            "Vendor A observed active in-the-wild exploitation of CVE-2024-3400 against cloud perimeter appliances. "
            "Vendor B investigated and found no evidence of active exploitation of CVE-2024-3400 in the fleet."
        )
        res_conf = evaluate_cve_exploitation_context(conflict_text, "CVE-2024-3400")
        self.assertEqual(res_conf["context_category"], "CONFLICTING_REPORTS")
        self.assertTrue(res_conf["has_conflict"])
        self.assertFalse(res_conf["is_exploited"])


    def test_82_generic_alias_local_context_window_and_benign_rejection(self) -> None:
        """
        Phase 4B.1.2 P1: Local context window for generic aliases.
        """
        conn = sqlite3.connect(":memory:")
        db = CTIGraphDB(conn)

        db.upsert_entity(entity_type="malware", canonical_name="Cobalt Strike", source_id="test")
        cs_ent = db.find_entity("Cobalt Strike")
        db.add_alias(cs_ent["id"], "beacon", source_id="curated")

        # 1. Benign IoT status beacon with 'payload' and 'framework' words in text must NOT match Cobalt Strike
        iot_text = "The AWS IoT status beacon transmits an MQTT sensor payload to the cloud monitoring framework."
        matches_iot = match_known_entities_in_text(db, iot_text)
        self.assertEqual(len(matches_iot), 0, "Benign IoT status beacon must not match Cobalt Strike!")

        # 2. Cobalt Strike beacon in local security context DOES match
        sec_text = "The incident response team detected a Cobalt Strike beacon executing on an enterprise workstation."
        matches_sec = match_known_entities_in_text(db, sec_text)
        self.assertEqual(len(matches_sec), 1)
        self.assertEqual(matches_sec[0]["canonical_name"], "Cobalt Strike")

        # 3. C2 beacon in local context DOES match
        c2_text = "Outbound HTTPS telemetry revealed an active C2 beacon communicating with an external VPS."
        matches_c2 = match_known_entities_in_text(db, c2_text)
        self.assertEqual(len(matches_c2), 1)
        self.assertEqual(matches_c2[0]["canonical_name"], "Cobalt Strike")

        # 4. Distant security context (> 120 chars) does not match
        distant_text = "A beacon was detected in the zone. " + (" " * 350) + "The threat report discussed a C2 framework."
        matches_dist = match_known_entities_in_text(db, distant_text)
        self.assertEqual(len(matches_dist), 0)

        # 5. Distinctive curated alias (e.g. 'midnight blizzard') matches without requiring local keywords
        db.upsert_entity(entity_type="threat-actor", canonical_name="APT29", source_id="test")
        apt29 = db.find_entity("APT29")
        db.add_alias(apt29["id"], "midnight blizzard", source_id="curated")
        curated_text = "Recent telemetry observed activity attributed to Midnight Blizzard."
        matches_curated = match_known_entities_in_text(db, curated_text)
        self.assertEqual(len(matches_curated), 1)
        self.assertEqual(matches_curated[0]["canonical_name"], "APT29")

        conn.close()


    def test_83_migration_v6_and_rollback_transactional_safety(self) -> None:
        """
        Phase 4B.1.2: Transactional database migration v6 and rollback.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            test_db = Path(tmpdir) / "test_v6.db"
            tdb = ThreatIntelDB(db_path=test_db)
            gdb = CTIGraphDB(tdb.conn)
            s1, _ = gdb.upsert_entity(entity_type="threat-actor", canonical_name="APT29", source_id="mitre-attack")
            s2, _ = gdb.upsert_entity(entity_type="malware", canonical_name="Cobalt Strike", source_id="mitre-attack")
            gdb.upsert_relationship(
                source_id=s1,
                relationship_type="USES",
                target_id=s2,
                evidence_source_id="mitre-attack",
                evidence_snippet="Fixture relationship",
            )
            tdb.conn.commit()
            tdb.close()

            # Apply Migration v6
            res = run_phase4b1_2_migration(test_db, backup_dir=Path(tmpdir) / "backups")
            self.assertEqual(res["status"], "applied")
            self.assertEqual(res["version"], 6)
            self.assertEqual(res["name"], MIGRATION_V6_NAME)

            conn_post = sqlite3.connect(str(test_db))
            post_cols = [r[1] for r in conn_post.execute("PRAGMA table_info(relationships)").fetchall()]
            self.assertIn("via_commodity_tool", post_cols)

            fk = conn_post.execute("PRAGMA foreign_key_check").fetchall()
            self.assertEqual(len(fk), 0)

            integ = conn_post.execute("PRAGMA integrity_check").fetchone()[0]
            self.assertEqual(integ, "ok")

            v6_row = conn_post.execute("SELECT version, name FROM schema_migrations WHERE version = 6").fetchone()
            self.assertIsNotNone(v6_row)
            conn_post.close()

            # Test Rollback again
            rb = rollback_phase4b1_2_migration(
                test_db, backup_path=Path(res["backup_path"]), expected_sha256=res["backup_sha256"]
            )
            self.assertEqual(rb["integrity_check"], "ok")
            conn_rb = sqlite3.connect(str(test_db))
            v_after = [r[0] for r in conn_rb.execute("SELECT version FROM schema_migrations").fetchall()]
            self.assertNotIn(6, v_after)
            conn_rb.close()


    def test_84_relationship_validity_intervals_and_temporal_states(self) -> None:
        """
        Phase 4B.2.1 Verification:
          - Requirement 1: Single relationship with 1 validity interval.
          - Requirement 2: Single relationship with multiple disjoint validity intervals.
          - Requirement 3: Historical interval availability after later interval inserted.
          - Requirement 4: Unknown validity does not become current.
          - Requirement 5: Open-ended intervals (valid_from set, valid_until None).
          - Requirement 6: Invalid date ranges rejected (valid_from > valid_until).
          - Requirement 7: Overlapping intervals preserve separate provenance.
        """
        conn = sqlite3.connect(":memory:")
        db = CTIGraphDB(conn)

        # Create two test entities
        src_id, _ = db.upsert_entity(entity_type="threat-actor", canonical_name="APT29", source_id="test")
        tgt_id, _ = db.upsert_entity(entity_type="malware", canonical_name="WellMess", source_id="test")

        # 1. Single relationship with 1 validity interval (Requirement 1)
        rel_id, is_new = db.upsert_relationship(
            source_id=src_id,
            relationship_type="USES",
            target_id=tgt_id,
            evidence_source_id="mandiant-rss",
            evidence_snippet="APT29 observed deploying WellMess in 2020 campaign.",
            valid_from="2020-01-01T00:00:00Z",
            valid_until="2020-06-30T23:59:59Z",
            temporal_status="HISTORICAL",
        )
        self.assertTrue(is_new)
        intervals = db.get_relationship_validity_intervals(rel_id)
        self.assertEqual(len(intervals), 1)
        self.assertEqual(intervals[0]["temporal_status"], "HISTORICAL")
        self.assertEqual(intervals[0]["valid_from"], "2020-01-01T00:00:00Z")
        self.assertEqual(intervals[0]["valid_until"], "2020-06-30T23:59:59Z")
        self.assertEqual(intervals[0]["source_id"], "mandiant-rss")
        self.assertIsNotNone(intervals[0]["evidence_id"])

        # 2. Add a second disjoint validity interval for the same relationship (Requirement 2)
        int2_id = db.upsert_relationship_validity(
            relationship_id=rel_id,
            valid_from="2023-01-01T00:00:00Z",
            valid_until="2023-12-31T23:59:59Z",
            temporal_status="HISTORICAL",
            source_id="wiz-rss",
            evidence_snippet="Wiz research observed renewed WellMess deployment by APT29.",
        )
        self.assertTrue(int2_id.startswith("validity--"))

        intervals_post = db.get_relationship_validity_intervals(rel_id)
        self.assertEqual(len(intervals_post), 2)
        rel_count = conn.execute("SELECT COUNT(*) FROM relationships WHERE id = ?", (rel_id,)).fetchone()[0]
        self.assertEqual(rel_count, 1)

        # 3. Verify earlier historical interval was not erased or mutated by inserting later interval (Requirement 3)
        self.assertEqual(intervals_post[0]["valid_from"], "2020-01-01T00:00:00Z")
        self.assertEqual(intervals_post[0]["temporal_status"], "HISTORICAL")
        self.assertEqual(intervals_post[1]["valid_from"], "2023-01-01T00:00:00Z")
        self.assertEqual(intervals_post[1]["temporal_status"], "HISTORICAL")

        # 4. Unknown validity does not become current (Requirement 4)
        tgt_cve, _ = db.upsert_entity(entity_type="vulnerability", canonical_name="CVE-2023-38606", source_id="test")
        rel_cve, _ = db.upsert_relationship(
            source_id=src_id,
            relationship_type="EXPLOITS",
            target_id=tgt_cve,
            evidence_source_id="cisa-kev",
            evidence_snippet="CISA KEV catalog lists exploitation without precise observation window.",
        )
        cve_intervals = db.get_relationship_validity_intervals(rel_cve)
        self.assertEqual(len(cve_intervals), 1)
        self.assertEqual(cve_intervals[0]["temporal_status"], "UNKNOWN")
        self.assertIsNone(cve_intervals[0]["valid_from"])
        self.assertIsNone(cve_intervals[0]["valid_until"])

        # 5. Open-ended interval without explicit status remains UNKNOWN (Phase 4B.2.1.1 Remediation A)
        int_open_id = db.upsert_relationship_validity(
            relationship_id=rel_id,
            valid_from="2024-01-01T00:00:00Z",
            valid_until=None,
            source_id="datadog-rss",
            evidence_snippet="Ongoing campaign active as of 2024.",
        )
        all_intervals = db.get_relationship_validity_intervals(rel_id)
        self.assertEqual(len(all_intervals), 3)
        open_int = [i for i in all_intervals if i["id"] == int_open_id][0]
        self.assertEqual(open_int["temporal_status"], "UNKNOWN", "Open-ended interval without explicit current assertion must remain UNKNOWN")
        self.assertIsNone(open_int["valid_until"])

        # 5b. Open-ended interval with explicit CURRENT assertion
        int_current_id = db.upsert_relationship_validity(
            relationship_id=rel_id,
            valid_from="2024-06-01T00:00:00Z",
            valid_until=None,
            temporal_status="CURRENT",
            source_id="datadog-rss",
            evidence_snippet="Explicitly confirmed active C2 communication at reference time.",
        )
        all_intervals_curr = db.get_relationship_validity_intervals(rel_id)
        curr_int = [i for i in all_intervals_curr if i["id"] == int_current_id][0]
        self.assertEqual(curr_int["temporal_status"], "CURRENT")

        # 6. Invalid date ranges rejected (Requirement 6)
        inv_check = validate_validity_interval(
            valid_from="2024-01-01T00:00:00Z",
            valid_until="2022-01-01T00:00:00Z",
        )
        self.assertFalse(inv_check["is_valid"])
        self.assertIn("cannot be after", inv_check["rejection_reason"])

        with self.assertRaises(ValueError):
            db.upsert_relationship_validity(
                relationship_id=rel_id,
                valid_from="2024-01-01T00:00:00Z",
                valid_until="2022-01-01T00:00:00Z",
            )

        with self.assertRaises(sqlite3.IntegrityError):
            with conn:
                conn.execute(
                    """
                    INSERT INTO relationship_validity (
                        id, relationship_id, valid_from, valid_until, temporal_status, created_at, updated_at
                    ) VALUES ('validity--invalid', ?, '2025-01-01', '2024-01-01', 'HISTORICAL', 'now', 'now')
                    """,
                    (rel_id,),
                )

        # 7. Overlapping intervals preserve separate provenance (Requirement 7)
        int_overlap1 = db.upsert_relationship_validity(
            relationship_id=rel_id,
            valid_from="2022-06-01T00:00:00Z",
            valid_until="2022-12-01T00:00:00Z",
            temporal_status="HISTORICAL",
            source_id="mandiant-rss",
            evidence_snippet="Mandiant observed summer 2022 activity.",
        )
        int_overlap2 = db.upsert_relationship_validity(
            relationship_id=rel_id,
            valid_from="2022-08-01T00:00:00Z",
            valid_until="2022-10-01T00:00:00Z",
            temporal_status="HISTORICAL",
            source_id="unit42-rss",
            evidence_snippet="Unit 42 corroboration of Q3 2022 telemetry.",
        )
        self.assertNotEqual(int_overlap1, int_overlap2)
        final_ints = db.get_relationship_validity_intervals(rel_id)
        ids = {i["id"] for i in final_ints}
        self.assertIn(int_overlap1, ids)
        self.assertIn(int_overlap2, ids)

        conn.close()


    def test_85_timestamp_provenance_and_nullable_observed_at(self) -> None:
        """
        Phase 4B.2.1 Verification:
          - Requirement 8: Missing observed_at remains NULL.
          - Requirement 9: Collection time does not populate observed_at.
          - Requirement 10: Publication time distinct from observation time.
          - Requirement 12: Undated evidence remains temporally unknown.
        """
        conn = sqlite3.connect(":memory:")
        db = CTIGraphDB(conn)

        src_id, _ = db.upsert_entity(entity_type="threat-actor", canonical_name="Volt Typhoon", source_id="test")
        tgt_id, _ = db.upsert_entity(entity_type="attack-pattern", canonical_name="Valid Accounts", attributes={"mitre_id": "T1078"}, source_id="test")

        # 1. Undated evidence: missing observed_at remains NULL and does not adopt collected_at (Requirements 8, 9)
        rel_id, _ = db.upsert_relationship(
            source_id=src_id,
            relationship_type="USES_TECHNIQUE",
            target_id=tgt_id,
            evidence_source_id="cisa-advisories",
            evidence_snippet="Volt Typhoon abuses valid administrative credentials.",
            collected_at="2026-11-01T12:00:00Z",
        )

        ev_row = conn.execute("SELECT * FROM relationship_evidence WHERE relationship_id = ?", (rel_id,)).fetchone()
        self.assertIsNone(ev_row["observed_at"], "observed_at must remain NULL when not provided")
        self.assertEqual(ev_row["collected_at"], "2026-11-01T12:00:00Z")
        self.assertNotEqual(ev_row["observed_at"], ev_row["collected_at"])

        # Undated evidence interval is UNKNOWN (Requirement 12)
        intervals = db.get_relationship_validity_intervals(rel_id)
        self.assertEqual(len(intervals), 1)
        self.assertEqual(intervals[0]["temporal_status"], "UNKNOWN")

        # 2. Evidence with publication time distinct from observation time (Requirement 10)
        tgt_cve, _ = db.upsert_entity(entity_type="vulnerability", canonical_name="CVE-2024-3400", source_id="test")
        rel_cve, _ = db.upsert_relationship(
            source_id=src_id,
            relationship_type="EXPLOITS",
            target_id=tgt_cve,
            evidence_source_id="unit42-rss",
            evidence_snippet="Unit 42 report published April 2024 analyzes telemetry observed in March 2024.",
            published_at="2024-04-12T15:30:00Z",
            first_observed_at="2024-03-26T00:00:00Z",
            last_observed_at="2024-04-10T23:59:59Z",
            observed_at="2024-03-26T00:00:00Z",
            collected_at="2026-11-02T08:00:00Z",
        )

        ev_row2 = conn.execute(
            "SELECT published_at, observed_at, first_observed_at, last_observed_at, collected_at "
            "FROM relationship_evidence WHERE relationship_id = ?",
            (rel_cve,),
        ).fetchone()
        self.assertEqual(ev_row2["published_at"], "2024-04-12T15:30:00Z")
        self.assertEqual(ev_row2["observed_at"], "2024-03-26T00:00:00Z")
        self.assertEqual(ev_row2["first_observed_at"], "2024-03-26T00:00:00Z")
        self.assertEqual(ev_row2["last_observed_at"], "2024-04-10T23:59:59Z")
        self.assertEqual(ev_row2["collected_at"], "2026-11-02T08:00:00Z")

        self.assertNotEqual(ev_row2["published_at"], ev_row2["observed_at"])
        self.assertNotEqual(ev_row2["collected_at"], ev_row2["published_at"])
        self.assertNotEqual(ev_row2["collected_at"], ev_row2["observed_at"])

        conn.close()


    def test_86_relationship_timestamp_aggregation_min_max(self) -> None:
        """
        Verify relationship first/last observed and reported timestamp aggregation.
        Earliest first_observed_at and latest last_observed_at are preserved when new evidence arrives.
        """
        conn = sqlite3.connect(":memory:")
        db = CTIGraphDB(conn)

        src_id, _ = db.upsert_entity(entity_type="threat-actor", canonical_name="Lazarus Group", source_id="test")
        tgt_id, _ = db.upsert_entity(entity_type="malware", canonical_name="DTrack", source_id="test")

        # Initial evidence: observed 2022-06-01 to 2022-08-01
        rel_id, _ = db.upsert_relationship(
            source_id=src_id,
            relationship_type="USES",
            target_id=tgt_id,
            evidence_source_id="mandiant-rss",
            evidence_snippet="Report A: activity in mid-2022.",
            first_observed_at="2022-06-01T00:00:00Z",
            last_observed_at="2022-08-01T00:00:00Z",
            first_reported_at="2022-08-15T00:00:00Z",
            last_reported_at="2022-08-15T00:00:00Z",
        )

        r_init = conn.execute("SELECT * FROM relationships WHERE id = ?", (rel_id,)).fetchone()
        self.assertEqual(r_init["first_observed_at"], "2022-06-01T00:00:00Z")
        self.assertEqual(r_init["last_observed_at"], "2022-08-01T00:00:00Z")

        # Second evidence arrives with EARLIER observation (2021-01-01) and LATER observation (2023-01-01)
        db.upsert_relationship(
            source_id=src_id,
            relationship_type="USES",
            target_id=tgt_id,
            evidence_source_id="wiz-rss",
            evidence_snippet="Report B: expanded historical and recent analysis.",
            first_observed_at="2021-01-01T00:00:00Z",
            last_observed_at="2023-01-01T00:00:00Z",
            first_reported_at="2021-02-01T00:00:00Z",
            last_reported_at="2023-02-01T00:00:00Z",
        )

        r_agg = conn.execute("SELECT * FROM relationships WHERE id = ?", (rel_id,)).fetchone()
        self.assertEqual(r_agg["first_observed_at"], "2021-01-01T00:00:00Z", "first_observed_at should take the earliest value")
        self.assertEqual(r_agg["last_observed_at"], "2023-01-01T00:00:00Z", "last_observed_at should take the latest value")
        self.assertEqual(r_agg["first_reported_at"], "2021-02-01T00:00:00Z")
        self.assertEqual(r_agg["last_reported_at"], "2023-02-01T00:00:00Z")

        conn.close()


    def test_87_stix21_export_temporal_intervals(self) -> None:
        """
        Phase 4B.2.1: Verify STIX 2.1 serialization includes temporal validity metadata,
        start_time, stop_time, and custom extension properties.
        """
        entities = [
            {
                "id": "threat-actor--6ba7b810-9dad-11d1-80b4-00c04fd430c8",
                "entity_type": "threat-actor",
                "canonical_name": "Lazarus Group",
                "created_at": "2020-01-01T00:00:00Z",
                "first_seen_at": "2020-01-01T00:00:00Z",
                "last_seen_at": "2024-01-01T00:00:00Z",
            },
            {
                "id": "malware--6ba7b810-9dad-11d1-80b4-00c04fd430c9",
                "entity_type": "malware",
                "canonical_name": "DTrack",
                "created_at": "2020-01-01T00:00:00Z",
                "first_seen_at": "2020-01-01T00:00:00Z",
                "last_seen_at": "2024-01-01T00:00:00Z",
            },
        ]

        relationships = [
            {
                "id": "relationship--6ba7b810-9dad-11d1-80b4-00c04fd430ca",
                "source_id": entities[0]["id"],
                "target_id": entities[1]["id"],
                "relationship_type": "USES",
                "created_at": "2020-01-01T00:00:00Z",
                "confidence_score": 85.0,
                "epistemic_status": "CONFIRMED",
                "validity_intervals": [
                    {
                        "id": "validity--0001",
                        "valid_from": "2020-03-01T00:00:00Z",
                        "valid_until": "2020-09-01T00:00:00Z",
                        "temporal_status": "HISTORICAL",
                        "source_id": "mandiant-rss",
                        "evidence_snippet": "First wave in 2020.",
                    },
                    {
                        "id": "validity--0002",
                        "valid_from": "2022-01-01T00:00:00Z",
                        "valid_until": "2022-06-01T00:00:00Z",
                        "temporal_status": "HISTORICAL",
                        "source_id": "wiz-rss",
                        "evidence_snippet": "Second wave in 2022.",
                    },
                ],
            }
        ]

        bundle = export_stix21_bundle(entities, relationships)
        rel_objs = [o for o in bundle["objects"] if o["type"] == "relationship"]
        self.assertEqual(len(rel_objs), 1)
        rel_obj = rel_objs[0]

        # Phase 4B.2.1.1 Remediation B: Disjoint intervals must NOT produce a continuous standard STIX range!
        self.assertNotIn("start_time", rel_obj, "start_time must be omitted for disjoint intervals to avoid false continuity")
        self.assertNotIn("stop_time", rel_obj, "stop_time must be omitted for disjoint intervals to avoid false continuity")
        self.assertEqual(rel_obj["x_cloud_sentinel_temporal_status"], "HISTORICAL")
        self.assertIn("x_cloud_sentinel_validity_intervals", rel_obj)
        self.assertEqual(len(rel_obj["x_cloud_sentinel_validity_intervals"]), 2)

        # Single continuous interval DOES populate standard start_time and stop_time
        single_rel = [
            {
                "id": "relationship--6ba7b810-9dad-11d1-80b4-00c04fd430ca",
                "source_id": entities[0]["id"],
                "target_id": entities[1]["id"],
                "relationship_type": "USES",
                "created_at": "2020-01-01T00:00:00Z",
                "confidence_score": 85.0,
                "epistemic_status": "CONFIRMED",
                "validity_intervals": [
                    {
                        "id": "validity--0001",
                        "valid_from": "2020-03-01T00:00:00Z",
                        "valid_until": "2020-09-01T00:00:00Z",
                        "temporal_status": "HISTORICAL",
                        "source_id": "mandiant-rss",
                        "evidence_id": 42,
                        "evidence_snippet": "Continuous 2020 wave.",
                    }
                ],
            }
        ]
        bundle_single = export_stix21_bundle(entities, single_rel)
        single_obj = [o for o in bundle_single["objects"] if o["type"] == "relationship"][0]
        self.assertEqual(single_obj["start_time"], "2020-03-01T00:00:00Z")
        self.assertEqual(single_obj["stop_time"], "2020-09-01T00:00:00Z")
        self.assertEqual(single_obj["x_cloud_sentinel_validity_intervals"][0]["evidence_id"], 42)


    def test_88_active_database_v7_schema_and_provenance(self) -> None:
        """
        Phase 4B.2.1 Active Database Integrity & Provenance Audit:
          - Requirement 11: Existing evidence IDs and provenance survive migration.
          - Requirement 16: Existing relationships and evidence intact.
          - Requirement 17: Foreign-key checks pass (0 violations).
          - Requirement 18: SQLite integrity check passes ('ok').
        """
        conn = sqlite3.connect(f"file:{self._fixture_db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row

        # 1. SQLite PRAGMA checks
        integ = [r[0] for r in conn.execute("PRAGMA integrity_check").fetchall()]
        self.assertEqual(integ, ["ok"])

        fks = conn.execute("PRAGMA foreign_key_check").fetchall()
        self.assertEqual(len(fks), 0, f"Expected 0 foreign key violations, found: {fks}")

        # 2. Table row count invariants
        counts = {
            r[0]: conn.execute(f"SELECT COUNT(*) FROM {r[0]}").fetchone()[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()
        }
        self.assertGreaterEqual(counts["entities"], 220)
        self.assertGreaterEqual(counts["relationships"], 264)
        self.assertGreaterEqual(counts["relationship_evidence"], 265)
        self.assertGreaterEqual(counts["relationship_validity"], 264)
        self.assertGreaterEqual(counts["schema_migrations"], 7)

        # 3. Verify schema migrations record
        v7_mig = conn.execute("SELECT * FROM schema_migrations WHERE version = 7").fetchone()
        self.assertIsNotNone(v7_mig)
        self.assertEqual(v7_mig["name"], MIGRATION_V7_NAME)

        # 4. Verify all validity intervals in active DB have valid temporal_status values
        val_rows = conn.execute("SELECT temporal_status FROM relationship_validity").fetchall()
        self.assertGreaterEqual(len(val_rows), 264)
        self.assertTrue(all(r["temporal_status"] in ("CURRENT", "HISTORICAL", "UNKNOWN") for r in val_rows))

        # 5. Verify relationship_evidence.observed_at is nullable (notnull == 0)
        re_info = {
            r[1]: r[3] for r in conn.execute("PRAGMA table_info(relationship_evidence)").fetchall()
        }
        self.assertEqual(re_info.get("observed_at"), 0, "observed_at column must be nullable")

        conn.close()


    def test_89_migration_v7_idempotence_and_rollback_safety(self) -> None:
        """
        Phase 4B.2.1: Transactional migration v7 execution, idempotency, and rollback.
          - Requirement 13: Migration v7 applies successfully.
          - Requirement 14: Re-running migration is idempotent.
          - Requirement 15: Rollback works on disposable test database.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            test_db = Path(tmpdir) / "test_v7.db"
            tdb = ThreatIntelDB(db_path=test_db)
            gdb = CTIGraphDB(tdb.conn)
            s1, _ = gdb.upsert_entity(entity_type="threat-actor", canonical_name="APT29", source_id="mitre-attack")
            s2, _ = gdb.upsert_entity(entity_type="tool", canonical_name="Mimikatz", source_id="mitre-attack")
            gdb.upsert_relationship(
                source_id=s1,
                relationship_type="USES",
                target_id=s2,
                evidence_source_id="mitre-attack",
                evidence_snippet="Fixture relationship",
            )
            tdb.conn.commit()
            tdb.close()

            # Apply Migration v7 (Requirement 13)
            res = run_phase4b2_1_migration(test_db, backup_dir=Path(tmpdir) / "backups")
            self.assertEqual(res["status"], "applied")
            self.assertEqual(res["version"], 7)
            self.assertEqual(res["name"], MIGRATION_V7_NAME)

            # Idempotency check: run migration again (Requirement 14)
            res2 = run_phase4b2_1_migration(test_db, backup_dir=Path(tmpdir) / "backups")
            self.assertEqual(res2["status"], "already_applied")
            self.assertEqual(res2["version"], 7)

            # Verify post-migration integrity on test copy
            conn_post = sqlite3.connect(str(test_db))
            try:
                integ = conn_post.execute("PRAGMA integrity_check").fetchone()[0]
                self.assertEqual(integ, "ok")
                fks = conn_post.execute("PRAGMA foreign_key_check").fetchall()
                self.assertEqual(len(fks), 0)
            finally:
                conn_post.close()

            # Rollback verification (Requirement 15)
            rb_res = rollback_phase4b2_1_migration(test_db)
            self.assertEqual(rb_res["integrity_check"], "ok")
            conn_pre = sqlite3.connect(str(test_db))
            try:
                versions = [r[0] for r in conn_pre.execute("SELECT version FROM schema_migrations").fetchall()]
                self.assertNotIn(7, versions)
            finally:
                conn_pre.close()


    def test_90_open_ended_interval_semantics_and_defaults(self) -> None:
        """
        Phase 4B.2.1.1 Remediation A:
          - Open-ended interval with no explicit current assertion remains UNKNOWN.
          - Open-ended interval with explicit supporting current assertion may be CURRENT.
          - Missing start and end boundaries remain UNKNOWN.
          - A historical bounded interval remains HISTORICAL.
          - Collection time alone cannot establish CURRENT.
          - Publication time alone cannot establish CURRENT.
          - Existing explicit assertions survive reload and update.
        """
        conn = sqlite3.connect(":memory:")
        db = CTIGraphDB(conn)

        src_id, _ = db.upsert_entity(entity_type="threat-actor", canonical_name="Midnight Blizzard", source_id="test")
        tgt_id, _ = db.upsert_entity(entity_type="tool", canonical_name="Rclone", source_id="test")

        # 1. Open-ended interval without explicit status: valid_from present, valid_until absent -> UNKNOWN
        rel_id1, _ = db.upsert_relationship(
            source_id=src_id,
            relationship_type="USES",
            target_id=tgt_id,
            evidence_source_id="mandiant-rss",
            evidence_snippet="Midnight Blizzard used Rclone starting early 2023.",
            valid_from="2023-01-01T00:00:00Z",
            valid_until=None,
        )
        ints1 = db.get_relationship_validity_intervals(rel_id1)
        self.assertEqual(len(ints1), 1)
        self.assertEqual(ints1[0]["temporal_status"], "UNKNOWN", "Open-ended interval without explicit CURRENT assertion must default to UNKNOWN")
        self.assertEqual(ints1[0]["valid_from"], "2023-01-01T00:00:00Z")
        self.assertIsNone(ints1[0]["valid_until"])

        # 2. Open-ended interval with explicit supporting CURRENT assertion
        rel_id2, _ = db.upsert_relationship(
            source_id=src_id,
            relationship_type="USES",
            target_id=tgt_id,
            evidence_source_id="wiz-rss",
            evidence_snippet="Current ongoing telemetry confirms active usage.",
            valid_from="2024-01-01T00:00:00Z",
            valid_until=None,
            temporal_status="CURRENT",
        )
        ints2 = db.get_relationship_validity_intervals(rel_id2)
        curr_ints = [i for i in ints2 if i["valid_from"] == "2024-01-01T00:00:00Z"]
        self.assertEqual(len(curr_ints), 1)
        self.assertEqual(curr_ints[0]["temporal_status"], "CURRENT")

        # 3. Missing start and end boundaries remain UNKNOWN
        tgt_id2, _ = db.upsert_entity(entity_type="identity", canonical_name="Government Sector", source_id="test")
        rel_id3, _ = db.upsert_relationship(
            source_id=src_id,
            relationship_type="TARGETS",
            target_id=tgt_id2,
            evidence_source_id="mandiant-rss",
            evidence_snippet="Undated historical targeting mention.",
        )
        ints3 = db.get_relationship_validity_intervals(rel_id3)
        self.assertEqual(len(ints3), 1)
        self.assertEqual(ints3[0]["temporal_status"], "UNKNOWN")
        self.assertIsNone(ints3[0]["valid_from"])
        self.assertIsNone(ints3[0]["valid_until"])

        # 4. Historical bounded interval remains HISTORICAL
        rel_id4, _ = db.upsert_relationship(
            source_id=src_id,
            relationship_type="TARGETS",
            target_id=tgt_id2,
            evidence_source_id="mandiant-rss",
            evidence_snippet="Targeting restricted to 2021 election cycle.",
            valid_from="2021-01-01T00:00:00Z",
            valid_until="2021-12-31T23:59:59Z",
        )
        ints4 = db.get_relationship_validity_intervals(rel_id4)
        hist_ints = [i for i in ints4 if i["valid_from"] == "2021-01-01T00:00:00Z"]
        self.assertEqual(len(hist_ints), 1)
        self.assertEqual(hist_ints[0]["temporal_status"], "HISTORICAL")

        # 5. Collection time & publication time alone cannot establish CURRENT
        tgt_cve, _ = db.upsert_entity(entity_type="vulnerability", canonical_name="CVE-2024-21111", source_id="test")
        rel_id5, _ = db.upsert_relationship(
            source_id=src_id,
            relationship_type="EXPLOITS",
            target_id=tgt_cve,
            evidence_source_id="unit42-rss",
            evidence_snippet="Article published today with collection timestamp.",
            published_at="2026-11-07T12:00:00Z",
            collected_at="2026-11-07T21:00:00Z",
        )
        ints5 = db.get_relationship_validity_intervals(rel_id5)
        self.assertEqual(len(ints5), 1)
        self.assertEqual(ints5[0]["temporal_status"], "UNKNOWN", "Collection/publication time alone must NEVER establish CURRENT")

        # 6. Existing explicit assertions survive update and reload
        db.upsert_relationship_validity(
            relationship_id=rel_id5,
            valid_from="2024-03-01T00:00:00Z",
            valid_until="2024-05-01T00:00:00Z",
            temporal_status="HISTORICAL",
            source_id="unit42-rss",
            evidence_snippet="Confirmed spring 2024 campaign.",
        )
        reloaded_ints = db.get_relationship_validity_intervals(rel_id5)
        self.assertEqual(len(reloaded_ints), 2)
        stat_set = {i["temporal_status"] for i in reloaded_ints}
        self.assertIn("UNKNOWN", stat_set)
        self.assertIn("HISTORICAL", stat_set)

        conn.close()


    def test_91_explicit_current_assertion_and_contradiction(self) -> None:
        """
        Phase 4B.2.1.1 Remediation A:
          - Valid explicit CURRENT assertion when uncontradicted.
          - Rejection of contradictory CURRENT assertion when valid_until is before reference_time.
          - Rejection of invalid temporal status values.
          - Explicit reference_time parameter semantics without implicit system clock reliance.
        """
        conn = sqlite3.connect(":memory:")
        db = CTIGraphDB(conn)

        src_id, _ = db.upsert_entity(entity_type="threat-actor", canonical_name="Volt Typhoon", source_id="test")
        tgt_id, _ = db.upsert_entity(entity_type="attack-pattern", canonical_name="Valid Accounts", source_id="test")

        rel_id, _ = db.upsert_relationship(
            source_id=src_id,
            relationship_type="USES_TECHNIQUE",
            target_id=tgt_id,
            evidence_source_id="cisa-advisories",
            evidence_snippet="Volt Typhoon active technique.",
        )

        # 1. Valid explicit CURRENT assertion with open-ended interval
        ref_now = dt.datetime(2026, 11, 7, 12, 0, 0, tzinfo=dt.timezone.utc)
        int_id = db.upsert_relationship_validity(
            relationship_id=rel_id,
            valid_from="2026-01-01T00:00:00Z",
            valid_until=None,
            temporal_status="CURRENT",
            reference_time=ref_now,
        )
        self.assertTrue(int_id.startswith("validity--"))

        # 2. Rejection of contradictory CURRENT assertion when valid_until < reference_time
        past_ref = dt.datetime(2026, 11, 7, 12, 0, 0, tzinfo=dt.timezone.utc)
        chk_contradiction = validate_validity_interval(
            valid_from="2021-01-01T00:00:00Z",
            valid_until="2022-01-01T00:00:00Z",
            temporal_status="CURRENT",
            reference_time=past_ref,
        )
        self.assertFalse(chk_contradiction["is_valid"])
        self.assertIn("Contradictory temporal assertion", chk_contradiction["rejection_reason"])

        with self.assertRaises(ValueError):
            db.upsert_relationship_validity(
                relationship_id=rel_id,
                valid_from="2021-01-01T00:00:00Z",
                valid_until="2022-01-01T00:00:00Z",
                temporal_status="CURRENT",
                reference_time=past_ref,
            )

        # 3. Rejection of invalid temporal status string
        chk_invalid = validate_validity_interval(
            valid_from="2024-01-01T00:00:00Z",
            valid_until=None,
            temporal_status="ACTIVE",
        )
        self.assertFalse(chk_invalid["is_valid"])
        self.assertIn("Invalid temporal_status", chk_invalid["rejection_reason"])

        conn.close()


    def test_92_stix_fidelity_single_vs_disjoint_and_export_guardrails(self) -> None:
        """
        Phase 4B.2.1.1 Remediation B:
          - One bounded interval serializes accurately.
          - One open-ended UNKNOWN interval does not imply current validity.
          - Two disjoint intervals do not produce a continuous standard STIX range.
          - Interval provenance (evidence_id, source_id, evidence_snippet) survives export.
          - Multiple intervals preserve their individual boundaries.
          - Existing verified relationship export behaviour remains intact.
          - Default export continues excluding unresolved relationships according to Phase 4B.1.2 guardrails.
          - Explicit review export continues preserving review metadata.
        """
        entities = [
            {
                "id": "threat-actor--6ba7b810-9dad-11d1-80b4-00c04fd430c8",
                "entity_type": "threat-actor",
                "canonical_name": "Lazarus Group",
                "created_at": "2020-01-01T00:00:00Z",
                "first_seen_at": "2020-01-01T00:00:00Z",
                "last_seen_at": "2026-01-01T00:00:00Z",
            },
            {
                "id": "malware--6ba7b810-9dad-11d1-80b4-00c04fd430c9",
                "entity_type": "malware",
                "canonical_name": "DTrack",
                "created_at": "2020-01-01T00:00:00Z",
                "first_seen_at": "2020-01-01T00:00:00Z",
                "last_seen_at": "2026-01-01T00:00:00Z",
            },
        ]

        # Case 1: One bounded interval serializes accurately
        rel_bounded = [
            {
                "id": "relationship--6ba7b810-9dad-11d1-80b4-00c04fd430ca",
                "source_id": entities[0]["id"],
                "target_id": entities[1]["id"],
                "relationship_type": "USES",
                "confidence_score": 90.0,
                "epistemic_status": "CONFIRMED",
                "created_at": "2020-01-01T00:00:00Z",
                "validity_intervals": [
                    {
                        "id": "validity--0001",
                        "valid_from": "2021-01-01T00:00:00Z",
                        "valid_until": "2021-12-31T23:59:59Z",
                        "temporal_status": "HISTORICAL",
                        "source_id": "mandiant-rss",
                        "evidence_id": 101,
                        "evidence_snippet": "2021 bounded operation.",
                    }
                ],
            }
        ]
        bundle1 = export_stix21_bundle(entities, rel_bounded)
        rel1 = [o for o in bundle1["objects"] if o["type"] == "relationship"][0]
        self.assertEqual(rel1["start_time"], "2021-01-01T00:00:00Z")
        self.assertEqual(rel1["stop_time"], "2021-12-31T23:59:59Z")
        self.assertEqual(rel1["x_cloud_sentinel_temporal_status"], "HISTORICAL")

        # Case 2: One open-ended UNKNOWN interval does not imply current validity
        rel_open_unk = [
            {
                "id": "relationship--6ba7b810-9dad-11d1-80b4-00c04fd430ca",
                "source_id": entities[0]["id"],
                "target_id": entities[1]["id"],
                "relationship_type": "USES",
                "confidence_score": 90.0,
                "epistemic_status": "CONFIRMED",
                "created_at": "2020-01-01T00:00:00Z",
                "validity_intervals": [
                    {
                        "id": "validity--0002",
                        "valid_from": "2023-01-01T00:00:00Z",
                        "valid_until": None,
                        "temporal_status": "UNKNOWN",
                        "source_id": "mandiant-rss",
                        "evidence_id": 102,
                        "evidence_snippet": "Open-ended start date without confirmed ongoing activity.",
                    }
                ],
            }
        ]
        bundle2 = export_stix21_bundle(entities, rel_open_unk)
        rel2 = [o for o in bundle2["objects"] if o["type"] == "relationship"][0]
        self.assertEqual(rel2["start_time"], "2023-01-01T00:00:00Z")
        self.assertNotIn("stop_time", rel2)
        self.assertEqual(rel2["x_cloud_sentinel_temporal_status"], "UNKNOWN")

        # Case 3: Two disjoint intervals do NOT produce a continuous standard STIX range
        rel_disjoint = [
            {
                "id": "relationship--6ba7b810-9dad-11d1-80b4-00c04fd430ca",
                "source_id": entities[0]["id"],
                "target_id": entities[1]["id"],
                "relationship_type": "USES",
                "confidence_score": 90.0,
                "epistemic_status": "CONFIRMED",
                "created_at": "2020-01-01T00:00:00Z",
                "validity_intervals": [
                    {
                        "id": "validity--0001",
                        "valid_from": "2021-01-01T00:00:00Z",
                        "valid_until": "2022-01-01T00:00:00Z",
                        "temporal_status": "HISTORICAL",
                        "source_id": "mandiant-rss",
                        "evidence_id": 101,
                        "evidence_snippet": "First period.",
                    },
                    {
                        "id": "validity--0002",
                        "valid_from": "2024-01-01T00:00:00Z",
                        "valid_until": "2025-01-01T00:00:00Z",
                        "temporal_status": "HISTORICAL",
                        "source_id": "wiz-rss",
                        "evidence_id": 102,
                        "evidence_snippet": "Second period.",
                    },
                ],
            }
        ]
        bundle3 = export_stix21_bundle(entities, rel_disjoint)
        rel3 = [o for o in bundle3["objects"] if o["type"] == "relationship"][0]
        self.assertNotIn("start_time", rel3, "Disjoint periods must omit top-level start_time")
        self.assertNotIn("stop_time", rel3, "Disjoint periods must omit top-level stop_time")
        self.assertEqual(len(rel3["x_cloud_sentinel_validity_intervals"]), 2)
        invs = rel3["x_cloud_sentinel_validity_intervals"]
        self.assertEqual(invs[0]["valid_from"], "2021-01-01T00:00:00Z")
        self.assertEqual(invs[0]["valid_until"], "2022-01-01T00:00:00Z")
        self.assertEqual(invs[0]["evidence_id"], 101)
        self.assertEqual(invs[1]["valid_from"], "2024-01-01T00:00:00Z")
        self.assertEqual(invs[1]["valid_until"], "2025-01-01T00:00:00Z")
        self.assertEqual(invs[1]["evidence_id"], 102)

        # Case 4: Guardrail export filtering for unresolved/commodity relationships
        unresolved_rel = [
            {
                "id": "relationship--6ba7b810-9dad-11d1-80b4-00c04fd430cb",
                "source_id": entities[0]["id"],
                "target_id": entities[1]["id"],
                "relationship_type": "USES",
                "confidence_score": 45.0,
                "epistemic_status": "UNVERIFIED",
                "needs_review": True,
                "via_commodity_tool": True,
                "created_at": "2020-01-01T00:00:00Z",
            }
        ]
        bundle_default = export_stix21_bundle(entities, unresolved_rel, include_unverified=False)
        self.assertEqual(len([o for o in bundle_default["objects"] if o["type"] == "relationship"]), 0)

        bundle_review = export_stix21_bundle(entities, unresolved_rel, include_unverified=True)
        self.assertEqual(len([o for o in bundle_review["objects"] if o["type"] == "relationship"]), 1)
        r_unres = [o for o in bundle_review["objects"] if o["type"] == "relationship"][0]
        self.assertTrue(r_unres["x_cloud_sentinel_needs_review"])
        self.assertTrue(r_unres["x_cloud_sentinel_via_commodity_tool"])


    def test_93_backup_reconciliation_verification(self) -> None:
        """
        Phase 4B.2.1.1 Remediation C:
          - Verifies existence and exact SHA-256 of pre-v7 backup against source DB.
          - Reconciles structural schema differences between pre-v7 and post-v7 states.
          - Proves zero record or content loss across relationship_evidence and relationships.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            test_db = Path(tmpdir) / "reconcile_v7.db"
            bkp_dir = Path(tmpdir) / "backups"
            tdb = ThreatIntelDB(db_path=test_db)
            gdb = CTIGraphDB(tdb.conn)
            s1, _ = gdb.upsert_entity(entity_type="threat-actor", canonical_name="APT29", source_id="mitre-attack")
            s2, _ = gdb.upsert_entity(entity_type="malware", canonical_name="SUNBURST", source_id="mitre-attack")
            gdb.upsert_relationship(
                source_id=s1,
                relationship_type="USES",
                target_id=s2,
                evidence_source_id="mitre-attack",
                evidence_snippet="APT29 used SUNBURST backdoor.",
            )
            tdb.conn.commit()
            tdb.close()

            mig_res = run_phase4b2_1_migration(test_db, backup_dir=bkp_dir)
            self.assertEqual(mig_res["status"], "applied")

            b_path = Path(mig_res["backup_path"])
            self.assertTrue(b_path.exists(), "Pre-v7 backup must exist")
            self.assertEqual(compute_file_sha256(b_path), mig_res["backup_sha256"])

            conn1 = sqlite3.connect(str(b_path))
            conn2 = sqlite3.connect(str(test_db))
            try:
                conn1.row_factory = sqlite3.Row
                conn2.row_factory = sqlite3.Row

                # 1. Zero data loss across relationship_evidence
                ev1 = [dict(r) for r in conn1.execute("SELECT * FROM relationship_evidence ORDER BY id").fetchall()]
                ev2 = [dict(r) for r in conn2.execute("SELECT * FROM relationship_evidence ORDER BY id").fetchall()]
                self.assertEqual(len(ev1), len(ev2))
                self.assertEqual(ev1, ev2)

                # 2. Zero data loss across relationships
                rel1 = [dict(r) for r in conn1.execute("SELECT * FROM relationships ORDER BY id").fetchall()]
                rel2 = [dict(r) for r in conn2.execute("SELECT * FROM relationships ORDER BY id").fetchall()]
                self.assertEqual(len(rel1), len(rel2))
                self.assertEqual(rel1, rel2)

                # 3. Schema reconciliation: post-v7 observed_at is nullable & relationship_validity exists
                re_info2 = {r["name"]: r["notnull"] for r in conn2.execute("PRAGMA table_info(relationship_evidence)").fetchall()}
                self.assertEqual(re_info2["observed_at"], 0, "Post-v7 observed_at must be nullable")
                val_tbl2 = conn2.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='relationship_validity'").fetchone()
                self.assertIsNotNone(val_tbl2, "Post-v7 database has relationship_validity table")
            finally:
                conn1.close()
                conn2.close()


    def test_94_graph_db_readonly_mode_lifecycle_and_invariants(self) -> None:
        """
        Phase 4B.2.2.1 Workstream A:
          - Read-only connection succeeds with CTIGraphDB(read_only=True).
          - Performs zero DDL and zero source writes.
          - Read queries work without error.
          - Write methods through CTIGraphDB fail with RuntimeError.
          - Write attempts through SQLite fail with OperationalError.
          - Incompatible / uninitialized schema fails cleanly with RuntimeError.
        """
        ro_conn = sqlite3.connect(f"file:{self._fixture_db_path}?mode=ro", uri=True)
        try:
            db_ro = CTIGraphDB(ro_conn, read_only=True)
            self.assertTrue(db_ro.read_only)

            # 1. Read queries work
            ent = db_ro.find_entity("APT28")
            self.assertIsNotNone(ent)
            summary = db_ro.get_graph_summary()
            self.assertGreaterEqual(summary["total_entities"], 220)
            self.assertGreaterEqual(summary["total_relationships"], 264)

            # 2. Application-level write prevention
            with self.assertRaises(RuntimeError):
                db_ro.upsert_entity(entity_type="malware", canonical_name="BlockedMalware", source_id="analyst")

            with self.assertRaises(RuntimeError):
                db_ro.upsert_relationship(
                    source_id=ent["id"],
                    relationship_type="USES",
                    target_id=ent["id"],
                    evidence_source_id="analyst",
                    evidence_snippet="blocked",
                )

            with self.assertRaises(RuntimeError):
                db_ro.upsert_relationship_validity(
                    relationship_id="relationship--dummy",
                    temporal_status="CURRENT",
                )

            with self.assertRaises(RuntimeError):
                db_ro.add_alias("alias", "APT28", "threat-actor", "system")

            with self.assertRaises(RuntimeError):
                db_ro.register_source("new-source", "New Source")

            # 3. SQLite engine-level write prevention
            with self.assertRaises(sqlite3.OperationalError):
                ro_conn.execute("INSERT INTO sources (id, name) VALUES ('illegal', 'illegal')")
        finally:
            ro_conn.close()

        # 4. Incompatible schema rejection
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_db = Path(tmpdir) / "empty.db"
            conn_bad = sqlite3.connect(str(bad_db))
            conn_bad.execute("CREATE TABLE dummy (col INT)")
            conn_bad.close()

            conn_bad_ro = sqlite3.connect(f"file:{bad_db}?mode=ro", uri=True)
            try:
                with self.assertRaises(RuntimeError) as ctx:
                    CTIGraphDB(conn_bad_ro, read_only=True)
                self.assertIn("missing required tables", str(ctx.exception))
            finally:
                conn_bad_ro.close()


    def test_95_readonly_investigation_and_sha_immutability(self) -> None:
        """
        Phase 4B.2.2.1 Workstream A:
          - End-to-end 15-section investigation runs against active DB in read-only mode.
          - Active database SHA-256 remains 100% byte-for-byte identical before and after.
        """
        active_db = self._fixture_db_path
        with open(active_db, "rb") as f:
            sha_pre = hashlib.sha256(f.read()).hexdigest()

        ro_conn = sqlite3.connect(f"file:{active_db}?mode=ro", uri=True)
        try:
            db_ro = CTIGraphDB(ro_conn, read_only=True)
            investigator = CTIInvestigator(db=db_ro, collector=None, correlator=None)
            res = investigator.investigate("APT29", live_enrich=False, use_llm=False)
            self.assertIsNotNone(res)
            self.assertEqual(res["2_entity_profile"]["canonical_name"], "APT29")
            self.assertIn("1_executive_summary", res)
            self.assertIn("12_intelligence_confidence", res)
        finally:
            ro_conn.close()

        with open(active_db, "rb") as f:
            sha_post = hashlib.sha256(f.read()).hexdigest()

        self.assertEqual(sha_pre, sha_post, "Active database SHA-256 must be byte-for-byte identical before and after read-only investigation")


if __name__ == "__main__":
    unittest.main()
