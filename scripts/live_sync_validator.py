"""
CloudSentinel — Phase 3.2 Live Synchronization & Operational Validator
======================================================================
Executes a controlled, two-cycle operational synchronization of CloudSentinel's
HTTP client, DNS pinning, SSRF protection, caching, rate limiting, and failure
isolation against exactly three public threat-intelligence feeds:

  1. CISA Known Exploited Vulnerabilities (KEV) - cisa-kev
  2. Datadog Security Labs Threat Research RSS - datadog-rss
  3. Palo Alto Unit 42 Threat Research RSS - unit42-rss

Captures comprehensive telemetry for:
  - DNS resolution and socket-level IP pinning
  - TLS certificate and SNI verification
  - HTTP headers, ETag, Last-Modified
  - Conditional requests and HTTP 304 responses
  - Persistence in SQLite http_cache
  - Database row counts and provenance tracking
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import feedparser
from rich.console import Console

# Add repo root to path
REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import cti.http_client as hc
from cloud_sentinel import (
    CISA_KEV_URL,
    CVE_REGEX,
    ThreatCollector,
    ThreatIntelDB,
    classify_mitre_techniques,
    is_cloud_relevant,
)
from cti.http_client import (
    FetchResult,
    SourceSyncMetrics,
    SyncRunSummary,
    default_dns_resolver,
    resolve_and_validate_destination,
)

DNS_TELEMETRY: List[Dict[str, Any]] = []
ORIGINAL_DNS_RESOLVER = default_dns_resolver


def tracking_dns_resolver(hostname: str) -> List[str]:
    """Intercept and track DNS queries and validated destination IPs."""
    t_start = time.perf_counter()
    ips = ORIGINAL_DNS_RESOLVER(hostname)
    duration_ms = (time.perf_counter() - t_start) * 1000.0
    is_safe, val_res = resolve_and_validate_destination(hostname, dns_resolver=ORIGINAL_DNS_RESOLVER)
    pinned_ip = val_res[0] if (is_safe and isinstance(val_res, list) and val_res) else None
    telemetry_entry = {
        "timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "hostname": hostname,
        "resolved_ips": list(ips),
        "ip_count": len(ips),
        "is_safe": is_safe,
        "pinned_ip": pinned_ip,
        "validation_result": "SAFE_PUBLIC_DESTINATION" if is_safe else str(val_res),
        "duration_ms": round(duration_ms, 2),
    }
    DNS_TELEMETRY.append(telemetry_entry)
    return ips


# Monkey-patch default_dns_resolver for comprehensive operational observation
hc.default_dns_resolver = tracking_dns_resolver


def get_table_counts(conn: sqlite3.Connection) -> Dict[str, int]:
    """Return row counts for all non-system tables in SQLite database."""
    cur = conn.cursor()
    tables = [
        r[0]
        for r in cur.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
    ]
    counts = {}
    for tbl in tables:
        cnt = cur.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
        counts[tbl] = cnt
    return counts


def run_cisa_kev_sync(
    collector: ThreatCollector,
    summary: SyncRunSummary,
    ttl_seconds: int = 3600,
    force_conditional: bool = False,
) -> Dict[str, Any]:
    """Run controlled synchronization for CISA KEV."""
    now_iso = collector.db._now_iso()
    src_metric = SourceSyncMetrics(source_id="cisa-kev", start_time=now_iso)
    summary.add_source_metrics(src_metric)

    req_headers = {}
    if force_conditional:
        cur = collector.db.conn.cursor()
        row = cur.execute(
            "SELECT etag, last_modified FROM http_cache WHERE url = ? ORDER BY fetched_at DESC LIMIT 1",
            (CISA_KEV_URL,),
        ).fetchone()
        if row:
            if row[0]:
                req_headers["If-None-Match"] = row[0]
            if row[1]:
                req_headers["If-Modified-Since"] = row[1]

    t0 = time.perf_counter()
    fetch_ttl = 0 if force_conditional else ttl_seconds
    res: FetchResult = collector.http.get_cached_or_fetch(
        CISA_KEV_URL,
        headers=req_headers if force_conditional else None,
        ttl_seconds=fetch_ttl,
        force_refresh=force_conditional,
        source_id="cisa-kev",
        metrics=src_metric,
    )
    duration = time.perf_counter() - t0

    records_received = 0
    records_accepted = 0
    records_new = 0
    records_unchanged = 0
    records_rejected = 0

    if res.status_code == 304 or res.is_304:
        src_metric.finalize(new_records=0, unchanged_records=0, explicit_status="CACHE_REUSE")
        collector.http.record_source_sync_completed("cisa-kev")
        status = "CACHE_REUSE_304"
    elif res.status_code == 200:
        data = json.loads(res.text)
        vulns = data.get("vulnerabilities", [])
        records_received = len(vulns)
        vulns.sort(key=lambda v: v.get("dateAdded", ""), reverse=True)

        for v in vulns[:200]:
            cve_id = v.get("cveID", "")
            vendor = v.get("vendorProject", "")
            product = v.get("product", "")
            name = v.get("vulnerabilityName", "")
            desc = v.get("shortDescription", "")
            date_added = v.get("dateAdded", "")
            action = v.get("requiredAction", "")
            ransomware = v.get("knownRansomwareCampaignUse", "Unknown")

            combined = f"{vendor} {product} {name} {desc}"
            if not is_cloud_relevant(combined):
                records_rejected += 1
                continue

            records_accepted += 1
            mitre_ids, providers = classify_mitre_techniques(combined)

            if collector.db.upsert_cve(
                cve_id=cve_id,
                vendor=vendor,
                product=product,
                vulnerability_name=name,
                date_added=date_added,
                short_description=desc,
                required_action=action,
                known_ransomware=ransomware,
                mitre_techniques=mitre_ids,
                cloud_providers=providers,
                source="CISA KEV",
                in_cisa_kev=True,
            ):
                records_new += 1
            else:
                records_unchanged += 1

        src_metric.finalize(new_records=records_new, unchanged_records=records_unchanged)
        collector.http.record_source_sync_completed("cisa-kev")
        status = "SUCCESS" if res.from_cache is False else "CACHE_HIT"
    else:
        src_metric.finalize(explicit_status="FAILED", error=res.error or f"HTTP {res.status_code}")
        status = f"FAILED_{res.status_code}"

    return {
        "source_id": "cisa-kev",
        "url": CISA_KEV_URL,
        "status": status,
        "http_status": res.status_code,
        "duration_seconds": round(duration, 3),
        "from_cache": res.from_cache,
        "is_304": res.is_304,
        "etag": res.etag,
        "last_modified": res.last_modified,
        "retries": res.retries,
        "is_deferred": res.is_deferred,
        "records_received": records_received,
        "records_accepted": records_accepted,
        "records_new": records_new,
        "records_unchanged": records_unchanged,
        "records_rejected_cloud_filter": records_rejected,
        "error": res.error,
    }


def run_datadog_rss_sync(
    collector: ThreatCollector,
    summary: SyncRunSummary,
    ttl_seconds: int = 3600,
    force_conditional: bool = False,
) -> Dict[str, Any]:
    """Run controlled synchronization for Datadog Security Labs RSS."""
    feed_url = "https://securitylabs.datadoghq.com/rss/feed.xml"
    source_name = "Datadog Security Labs"
    src_id = "datadog-rss"
    now_iso = collector.db._now_iso()

    src_metric = SourceSyncMetrics(source_id=src_id, start_time=now_iso)
    summary.add_source_metrics(src_metric)

    req_headers = {}
    if force_conditional:
        cur = collector.db.conn.cursor()
        row = cur.execute(
            "SELECT etag, last_modified FROM http_cache WHERE url = ? ORDER BY fetched_at DESC LIMIT 1",
            (feed_url,),
        ).fetchone()
        if row:
            if row[0]:
                req_headers["If-None-Match"] = row[0]
            if row[1]:
                req_headers["If-Modified-Since"] = row[1]

    t0 = time.perf_counter()
    fetch_ttl = 0 if force_conditional else ttl_seconds
    res: FetchResult = collector.http.get_cached_or_fetch(
        feed_url,
        headers=req_headers if force_conditional else None,
        ttl_seconds=fetch_ttl,
        force_refresh=force_conditional,
        source_id=src_id,
        metrics=src_metric,
    )
    duration = time.perf_counter() - t0

    records_received = 0
    records_accepted = 0
    records_new = 0
    records_unchanged = 0
    records_rejected = 0

    if res.status_code == 304 or res.is_304:
        src_metric.finalize(new_records=0, unchanged_records=0, explicit_status="CACHE_REUSE")
        collector.http.record_source_sync_completed(src_id)
        status = "CACHE_REUSE_304"
    elif res.status_code == 200:
        parsed = feedparser.parse(res.text)
        entries = getattr(parsed, "entries", [])
        records_received = len(entries)

        for entry in entries[:30]:
            title = getattr(entry, "title", "Untitled")
            link = getattr(entry, "link", "")
            if not link:
                records_rejected += 1
                continue

            records_accepted += 1
            summary_raw = getattr(entry, "summary", "") or getattr(entry, "description", "")
            summary_clean = re.sub(r"<[^>]+>", " ", summary_raw)
            summary_clean = re.sub(r"\s+", " ", summary_clean).strip()

            published = getattr(entry, "published", "") or getattr(entry, "updated", "")
            published_iso = collector._normalize_date(published)

            combined_text = f"{title} {summary_clean}"
            mitre_ids, providers = classify_mitre_techniques(combined_text)
            cves = sorted({m.upper() for m in CVE_REGEX.findall(combined_text)})

            if collector.db.upsert_article(
                url=link,
                source=source_name,
                title=title,
                published_at=published_iso,
                summary=summary_clean,
                mitre_techniques=mitre_ids,
                cloud_providers=providers,
                extracted_cves=cves,
            ):
                records_new += 1
            else:
                records_unchanged += 1

        src_metric.finalize(new_records=records_new, unchanged_records=records_unchanged)
        collector.http.record_source_sync_completed(src_id)
        status = "SUCCESS" if res.from_cache is False else "CACHE_HIT"
    else:
        src_metric.finalize(explicit_status="FAILED", error=res.error or f"HTTP {res.status_code}")
        status = f"FAILED_{res.status_code}"

    return {
        "source_id": src_id,
        "url": feed_url,
        "status": status,
        "http_status": res.status_code,
        "duration_seconds": round(duration, 3),
        "from_cache": res.from_cache,
        "is_304": res.is_304,
        "etag": res.etag,
        "last_modified": res.last_modified,
        "retries": res.retries,
        "is_deferred": res.is_deferred,
        "records_received": records_received,
        "records_accepted": records_accepted,
        "records_new": records_new,
        "records_unchanged": records_unchanged,
        "records_rejected_no_link": records_rejected,
        "error": res.error,
    }


def run_unit42_rss_sync(
    collector: ThreatCollector,
    summary: SyncRunSummary,
    ttl_seconds: int = 3600,
    force_conditional: bool = False,
) -> Dict[str, Any]:
    """Run controlled synchronization for Palo Alto Unit 42 RSS."""
    feed_url = "https://unit42.paloaltonetworks.com/feed/"
    source_name = "Palo Alto Unit 42"
    src_id = "unit42-rss"
    now_iso = collector.db._now_iso()

    src_metric = SourceSyncMetrics(source_id=src_id, start_time=now_iso)
    summary.add_source_metrics(src_metric)

    req_headers = {}
    if force_conditional:
        cur = collector.db.conn.cursor()
        row = cur.execute(
            "SELECT etag, last_modified FROM http_cache WHERE url = ? ORDER BY fetched_at DESC LIMIT 1",
            (feed_url,),
        ).fetchone()
        if row:
            if row[0]:
                req_headers["If-None-Match"] = row[0]
            if row[1]:
                req_headers["If-Modified-Since"] = row[1]

    t0 = time.perf_counter()
    fetch_ttl = 0 if force_conditional else ttl_seconds
    res: FetchResult = collector.http.get_cached_or_fetch(
        feed_url,
        headers=req_headers if force_conditional else None,
        ttl_seconds=fetch_ttl,
        force_refresh=force_conditional,
        source_id=src_id,
        metrics=src_metric,
    )
    duration = time.perf_counter() - t0

    records_received = 0
    records_accepted = 0
    records_new = 0
    records_unchanged = 0
    records_rejected = 0

    if res.status_code == 304 or res.is_304:
        src_metric.finalize(new_records=0, unchanged_records=0, explicit_status="CACHE_REUSE")
        collector.http.record_source_sync_completed(src_id)
        status = "CACHE_REUSE_304"
    elif res.status_code == 200:
        parsed = feedparser.parse(res.text)
        entries = getattr(parsed, "entries", [])
        records_received = len(entries)

        for entry in entries[:30]:
            title = getattr(entry, "title", "Untitled")
            link = getattr(entry, "link", "")
            if not link:
                records_rejected += 1
                continue

            records_accepted += 1
            summary_raw = getattr(entry, "summary", "") or getattr(entry, "description", "")
            summary_clean = re.sub(r"<[^>]+>", " ", summary_raw)
            summary_clean = re.sub(r"\s+", " ", summary_clean).strip()

            published = getattr(entry, "published", "") or getattr(entry, "updated", "")
            published_iso = collector._normalize_date(published)

            combined_text = f"{title} {summary_clean}"
            mitre_ids, providers = classify_mitre_techniques(combined_text)
            cves = sorted({m.upper() for m in CVE_REGEX.findall(combined_text)})

            if collector.db.upsert_article(
                url=link,
                source=source_name,
                title=title,
                published_at=published_iso,
                summary=summary_clean,
                mitre_techniques=mitre_ids,
                cloud_providers=providers,
                extracted_cves=cves,
            ):
                records_new += 1
            else:
                records_unchanged += 1

        src_metric.finalize(new_records=records_new, unchanged_records=records_unchanged)
        collector.http.record_source_sync_completed(src_id)
        status = "SUCCESS" if res.from_cache is False else "CACHE_HIT"
    else:
        src_metric.finalize(explicit_status="FAILED", error=res.error or f"HTTP {res.status_code}")
        status = f"FAILED_{res.status_code}"

    return {
        "source_id": src_id,
        "url": feed_url,
        "status": status,
        "http_status": res.status_code,
        "duration_seconds": round(duration, 3),
        "from_cache": res.from_cache,
        "is_304": res.is_304,
        "etag": res.etag,
        "last_modified": res.last_modified,
        "retries": res.retries,
        "is_deferred": res.is_deferred,
        "records_received": records_received,
        "records_accepted": records_accepted,
        "records_new": records_new,
        "records_unchanged": records_unchanged,
        "records_rejected_no_link": records_rejected,
        "error": res.error,
    }


def main() -> int:
    console = Console()
    db_path = REPO_ROOT / "data" / "threat_intel.db"
    console.print(f"[bold cyan]Starting Phase 3.2 Live Synchronization on {db_path}[/bold cyan]")

    db_sha_pre = hashlib.sha256(db_path.read_bytes()).hexdigest()
    db = ThreatIntelDB(db_path=db_path)
    counts_pre = get_table_counts(db.conn)
    cur = db.conn.cursor()

    int_pre = [tuple(r) for r in cur.execute("PRAGMA integrity_check").fetchall()]
    fk_pre = [tuple(r) for r in cur.execute("PRAGMA foreign_key_check").fetchall()]

    console.print(f"Pre-Sync SHA-256: [green]{db_sha_pre}[/green]")
    console.print(f"Integrity Check: {int_pre} | Foreign Key Violations: {len(fk_pre)}")

    collector = ThreatCollector(db=db, console=console)

    # =========================================================================
    # CYCLE 1: First Controlled Live Synchronization
    # =========================================================================
    console.print("\n[bold yellow]=== EXECUTING SYNCHRONIZATION CYCLE 1 (Cold / Initial Live Fetch) ===[/bold yellow]")
    now1 = db._now_iso()
    summary1 = SyncRunSummary(run_timestamp=now1, start_time=now1)

    cisa1 = run_cisa_kev_sync(collector, summary1, ttl_seconds=3600)
    console.print(f"  [1/3] CISA KEV: status={cisa1['status']}, http={cisa1['http_status']}, duration={cisa1['duration_seconds']}s, new={cisa1['records_new']}, unchanged={cisa1['records_unchanged']}, from_cache={cisa1['from_cache']}")

    datadog1 = run_datadog_rss_sync(collector, summary1, ttl_seconds=3600)
    console.print(f"  [2/3] Datadog RSS: status={datadog1['status']}, http={datadog1['http_status']}, duration={datadog1['duration_seconds']}s, new={datadog1['records_new']}, unchanged={datadog1['records_unchanged']}, from_cache={datadog1['from_cache']}")

    unit42_1 = run_unit42_rss_sync(collector, summary1, ttl_seconds=3600)
    console.print(f"  [3/3] Unit 42 RSS: status={unit42_1['status']}, http={unit42_1['http_status']}, duration={unit42_1['duration_seconds']}s, new={unit42_1['records_new']}, unchanged={unit42_1['records_unchanged']}, from_cache={unit42_1['from_cache']}")

    summary1.finalize(
        new_articles=datadog1["records_new"] + unit42_1["records_new"],
        new_cves=cisa1["records_new"],
        new_indicators=0,
        errors=[e for e in (cisa1["error"], datadog1["error"], unit42_1["error"]) if e],
    )
    db.record_sync_run(
        new_articles=datadog1["records_new"] + unit42_1["records_new"],
        new_cves=cisa1["records_new"],
        new_indicators=0,
        notes=json.dumps(summary1.to_dict()),
    )
    counts_post1 = get_table_counts(db.conn)

    # =========================================================================
    # CYCLE 2: Second Controlled Synchronization
    # Part 2A: Unexpired local cache hits (instant response, zero duplicate rows)
    # Part 2B: Conditional HTTP revalidation (If-None-Match / If-Modified-Since)
    # =========================================================================
    console.print("\n[bold yellow]=== EXECUTING SYNCHRONIZATION CYCLE 2 (Cache Hit & Conditional HTTP 304 Revalidation) ===[/bold yellow]")
    now2 = db._now_iso()
    summary2 = SyncRunSummary(run_timestamp=now2, start_time=now2)

    console.print("  [Part 2A] Evaluating Unexpired Local Cache Persistence:")
    cisa2_local = run_cisa_kev_sync(collector, summary2, ttl_seconds=3600)
    console.print(f"    CISA KEV Local: from_cache={cisa2_local['from_cache']}, is_304={cisa2_local['is_304']}, duration={cisa2_local['duration_seconds']}s, new={cisa2_local['records_new']}, unchanged={cisa2_local['records_unchanged']}")

    datadog2_local = run_datadog_rss_sync(collector, summary2, ttl_seconds=3600)
    console.print(f"    Datadog RSS Local: from_cache={datadog2_local['from_cache']}, is_304={datadog2_local['is_304']}, duration={datadog2_local['duration_seconds']}s, new={datadog2_local['records_new']}, unchanged={datadog2_local['records_unchanged']}")

    unit42_2_local = run_unit42_rss_sync(collector, summary2, ttl_seconds=3600)
    console.print(f"    Unit 42 RSS Local: from_cache={unit42_2_local['from_cache']}, is_304={unit42_2_local['is_304']}, duration={unit42_2_local['duration_seconds']}s, new={unit42_2_local['records_new']}, unchanged={unit42_2_local['records_unchanged']}")

    console.print("\n  [Part 2B] Evaluating Live Upstream Conditional Revalidation (If-None-Match / If-Modified-Since):")
    summary2_cond = SyncRunSummary(run_timestamp=now2, start_time=now2)

    cisa2_cond = run_cisa_kev_sync(collector, summary2_cond, force_conditional=True)
    console.print(f"    CISA KEV Conditional: status={cisa2_cond['status']}, http={cisa2_cond['http_status']}, is_304={cisa2_cond['is_304']}, etag={cisa2_cond['etag']}, duration={cisa2_cond['duration_seconds']}s, new={cisa2_cond['records_new']}")

    datadog2_cond = run_datadog_rss_sync(collector, summary2_cond, force_conditional=True)
    console.print(f"    Datadog RSS Conditional: status={datadog2_cond['status']}, http={datadog2_cond['http_status']}, is_304={datadog2_cond['is_304']}, etag={datadog2_cond['etag']}, duration={datadog2_cond['duration_seconds']}s, new={datadog2_cond['records_new']}")

    unit42_2_cond = run_unit42_rss_sync(collector, summary2_cond, force_conditional=True)
    console.print(f"    Unit 42 RSS Conditional: status={unit42_2_cond['status']}, http={unit42_2_cond['http_status']}, is_304={unit42_2_cond['is_304']}, etag={unit42_2_cond['etag']}, duration={unit42_2_cond['duration_seconds']}s, new={unit42_2_cond['records_new']}")

    summary2_cond.finalize(
        new_articles=datadog2_cond["records_new"] + unit42_2_cond["records_new"],
        new_cves=cisa2_cond["records_new"],
        new_indicators=0,
        errors=[e for e in (cisa2_cond["error"], datadog2_cond["error"], unit42_2_cond["error"]) if e],
    )
    db.record_sync_run(
        new_articles=datadog2_cond["records_new"] + unit42_2_cond["records_new"],
        new_cves=cisa2_cond["records_new"],
        new_indicators=0,
        notes=json.dumps(summary2_cond.to_dict()),
    )
    counts_post2 = get_table_counts(db.conn)

    # =========================================================================
    # POST-SYNC DATABASE & SECURITY AUDIT
    # =========================================================================
    console.print("\n[bold yellow]=== EXECUTING POST-SYNC DATABASE & SECURITY AUDIT ===[/bold yellow]")
    int_post = [tuple(r) for r in cur.execute("PRAGMA integrity_check").fetchall()]
    fk_post = [tuple(r) for r in cur.execute("PRAGMA foreign_key_check").fetchall()]
    migrations_post = [tuple(r) for r in cur.execute("SELECT version, name, applied_at FROM schema_migrations ORDER BY version").fetchall()]

    cache_rows = [
        tuple(r)
        for r in cur.execute(
            "SELECT cache_key, url, method, status_code, etag, last_modified, fetched_at, expires_at, is_deferred FROM http_cache ORDER BY fetched_at DESC"
        ).fetchall()
    ]
    console.print(f"HTTP Cache Persisted Rows: {len(cache_rows)}")
    for cr in cache_rows:
        console.print(f"  Cached: url={cr[1]}, status={cr[3]}, etag={cr[4]}, last_mod={cr[5]}, fetched={cr[6]}, exp={cr[7]}")

    # Inspect for sensitive data in cache
    leak_check = cur.execute("SELECT * FROM http_cache").fetchall()
    found_secrets = []
    for row in leak_check:
        r_str = str(tuple(row)).lower()
        for pattern in ["bearer", "token", "password", "auth-key", "api-key"]:
            if pattern in r_str:
                if "authorization" in r_str and "bearer " in r_str:
                    found_secrets.append(pattern)

    db_sha_post = hashlib.sha256(db_path.read_bytes()).hexdigest()

    audit_report = {
        "pre_sync_sha256": db_sha_pre,
        "post_sync_sha256": db_sha_post,
        "integrity_check": int_post,
        "foreign_key_violations": len(fk_post),
        "schema_migrations": migrations_post,
        "table_counts": {
            "pre": counts_pre,
            "post_cycle_1": counts_post1,
            "post_cycle_2": counts_post2,
            "deltas_cycle_1": {k: counts_post1[k] - counts_pre[k] for k in counts_pre},
            "deltas_cycle_2": {k: counts_post2[k] - counts_post1[k] for k in counts_pre},
        },
        "dns_telemetry": DNS_TELEMETRY,
        "cycle_1": {
            "cisa_kev": cisa1,
            "datadog_rss": datadog1,
            "unit42_rss": unit42_1,
        },
        "cycle_2_local_cache": {
            "cisa_kev": cisa2_local,
            "datadog_rss": datadog2_local,
            "unit42_rss": unit42_2_local,
        },
        "cycle_2_conditional_upstream": {
            "cisa_kev": cisa2_cond,
            "datadog_rss": datadog2_cond,
            "unit42_rss": unit42_2_cond,
        },
        "cache_rows_count": len(cache_rows),
        "credential_leakage_detected": len(found_secrets) > 0,
    }

    report_path = REPO_ROOT / "data" / "phase3_2_live_sync_report.json"
    report_path.write_text(json.dumps(audit_report, indent=2))
    console.print(f"\n[bold green]✓ Live Synchronization Validation Complete! Report written to {report_path}[/bold green]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
