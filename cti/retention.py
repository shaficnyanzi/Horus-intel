"""
Database Retention Pruning, Online Checksummed Backup & Scheduled Daemon
========================================================================
Provides zero-dependency enterprise lifecycle & operational hygiene:
  - Strictly append-only `observation_history` ledger (triggers are never dropped or bypassed;
    the legacy `history_days` kwarg is retained only as a deprecated no-op for API compatibility)
  - Expired `http_cache`, old `sync_runs`, `published_news_editions`, `alert_deliveries`, and
    `http_audit_log` pruning
  - Safe WAL checkpoint + `VACUUM` compaction
  - Online SQLite `Connection.backup()` snapshots with `PRAGMA quick_check`, SHA-256 verification,
    and retention rotation (`max_backups`)
  - Deterministic headless daemon loop for Kubernetes CronJobs, Docker, or systemd services
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import signal
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_BULK_EXPIRATION_SOURCES: Tuple[str, ...] = (
    "tor-exit-list",
    "firehol-level1",
    "openphish",
    "phishstats",
    "cert-pl",
    "threatbook-artex",
    "threatbook-csai",
    "threatbook-cyberstrike",
)


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _utc_iso(ts: Optional[dt.datetime] = None) -> str:
    return (ts or _utc_now()).strftime("%Y-%m-%dT%H:%M:%SZ")


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name = ?",
        (name,),
    ).fetchone()
    return row is not None


def _parse_utc_dt(raw: Any) -> Optional[dt.datetime]:
    s = str(raw or "").strip()
    if not s:
        return None
    if len(s) == 10 and s[4] == "-" and s[7] == "-":
        s = s + "T00:00:00Z"
    try:
        parsed = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except (ValueError, TypeError):
        return None


def prune_database(
    conn: sqlite3.Connection,
    *,
    history_days: int = 90,
    cache_expired_only: bool = True,
    cache_days: int = 30,
    news_days: int = 365,
    sync_runs_days: int = 180,
    alert_days: int = 90,
    audit_days: int = 180,
    bulk_ioc_ttl_days: int = 30,
    dry_run: bool = False,
    vacuum: bool = False,
) -> Dict[str, Any]:
    """
    Prune mutable operational tables (`http_cache`, `sync_runs`, `published_news_editions`,
    `alert_deliveries`, `http_audit_log`) and FK-safely expire stale unlinked bulk ephemeral IOCs,
    while keeping the append-only `observation_history` ledger strictly immutable.
    """
    now = _utc_now()
    now_iso = _utc_iso(now)
    cache_cutoff = _utc_iso(now - dt.timedelta(days=max(1, int(cache_days))))
    news_cutoff = _utc_iso(now - dt.timedelta(days=max(1, int(news_days))))
    runs_cutoff = _utc_iso(now - dt.timedelta(days=max(1, int(sync_runs_days))))
    alert_cutoff = _utc_iso(now - dt.timedelta(days=max(1, int(alert_days))))
    audit_cutoff = _utc_iso(now - dt.timedelta(days=max(1, int(audit_days))))
    bulk_default_days = max(1, int(bulk_ioc_ttl_days))
    bulk_cutoff_iso = _utc_iso(now - dt.timedelta(days=bulk_default_days))
    _ = history_days  # Deprecated backward-compatibility no-op (observation_history is append-only)

    counts: Dict[str, int] = {
        "http_cache": 0,
        "sync_runs": 0,
        "published_news_editions": 0,
        "alert_deliveries": 0,
        "http_audit_log": 0,
    }

    if _table_exists(conn, "http_cache"):
        if cache_expired_only:
            cache_where = "WHERE COALESCE(expires_at, '') != '' AND expires_at < ?"
            cache_params: tuple[str, ...] = (now_iso,)
        else:
            cache_where = "WHERE (COALESCE(expires_at, '') != '' AND expires_at < ?) OR COALESCE(fetched_at, '') < ?"
            cache_params = (now_iso, cache_cutoff)
        counts["http_cache"] = int(
            conn.execute(f"SELECT COUNT(*) FROM http_cache {cache_where}", cache_params).fetchone()[0]
        )
        if not dry_run and counts["http_cache"] > 0:
            with conn:
                conn.execute(f"DELETE FROM http_cache {cache_where}", cache_params)

    if _table_exists(conn, "sync_runs"):
        counts["sync_runs"] = int(
            conn.execute(
                "SELECT COUNT(*) FROM sync_runs WHERE COALESCE(run_timestamp, '') != '' AND run_timestamp < ?",
                (runs_cutoff,),
            ).fetchone()[0]
        )
        if not dry_run and counts["sync_runs"] > 0:
            with conn:
                conn.execute(
                    "DELETE FROM sync_runs WHERE COALESCE(run_timestamp, '') != '' AND run_timestamp < ?",
                    (runs_cutoff,),
                )

    if _table_exists(conn, "published_news_editions"):
        counts["published_news_editions"] = int(
            conn.execute(
                "SELECT COUNT(*) FROM published_news_editions WHERE COALESCE(created_at, '') != '' AND created_at < ?",
                (news_cutoff,),
            ).fetchone()[0]
        )
        if not dry_run and counts["published_news_editions"] > 0:
            with conn:
                conn.execute(
                    "DELETE FROM published_news_editions WHERE COALESCE(created_at, '') != '' AND created_at < ?",
                    (news_cutoff,),
                )

    if _table_exists(conn, "alert_deliveries"):
        counts["alert_deliveries"] = int(
            conn.execute(
                "SELECT COUNT(*) FROM alert_deliveries WHERE COALESCE(delivered_at, '') != '' AND delivered_at < ?",
                (alert_cutoff,),
            ).fetchone()[0]
        )
        if not dry_run and counts["alert_deliveries"] > 0:
            with conn:
                conn.execute(
                    "DELETE FROM alert_deliveries WHERE COALESCE(delivered_at, '') != '' AND delivered_at < ?",
                    (alert_cutoff,),
                )

    if _table_exists(conn, "http_audit_log"):
        counts["http_audit_log"] = int(
            conn.execute(
                "SELECT COUNT(*) FROM http_audit_log WHERE COALESCE(timestamp, '') != '' AND timestamp < ?",
                (audit_cutoff,),
            ).fetchone()[0]
        )
        if not dry_run and counts["http_audit_log"] > 0:
            with conn:
                conn.execute(
                    "DELETE FROM http_audit_log WHERE COALESCE(timestamp, '') != '' AND timestamp < ?",
                    (audit_cutoff,),
                )

    expired_bulk_iocs = 0
    if _table_exists(conn, "entities"):
        src_ph = ",".join("?" for _ in _BULK_EXPIRATION_SOURCES)
        obs_clause = (
            f"OR id IN (SELECT entity_id FROM entity_observations WHERE source_id IN ({src_ph}))"
            if _table_exists(conn, "entity_observations")
            else ""
        )
        obs_params: Tuple[str, ...] = _BULK_EXPIRATION_SOURCES if obs_clause else ()
        cand_rows = conn.execute(
            f"""
            SELECT id, attributes_json, last_observed_at, last_seen_at,
                   last_collected_at, first_observed_at, first_seen_at
            FROM entities
            WHERE entity_type = 'indicator'
              AND COALESCE(json_extract(attributes_json, '$.lifecycle_state'), 'active') != 'expired'
              AND (
                  json_extract(attributes_json, '$.ioc_tier') = 'bulk_ephemeral'
                  {obs_clause}
              )
            """,
            obs_params,
        ).fetchall()

        protected_ids: set[str] = set()
        if cand_rows and _table_exists(conn, "relationships"):
            for r in conn.execute(
                """
                SELECT r.source_id, r.target_id, es.entity_type AS s_type, et.entity_type AS t_type
                FROM relationships r
                JOIN entities es ON es.id = r.source_id
                JOIN entities et ON et.id = r.target_id
                WHERE (es.entity_type = 'indicator' AND et.entity_type IN ('threat-actor', 'campaign', 'vulnerability', 'malware'))
                   OR (et.entity_type = 'indicator' AND es.entity_type IN ('threat-actor', 'campaign', 'vulnerability', 'malware'))
                """
            ).fetchall():
                if r[2] == "indicator":
                    protected_ids.add(str(r[0]))
                if r[3] == "indicator":
                    protected_ids.add(str(r[1]))

        if cand_rows and _table_exists(conn, "case_items"):
            for cr in conn.execute(
                "SELECT entity_id FROM case_items WHERE COALESCE(entity_id, '') != ''"
            ).fetchall():
                protected_ids.add(str(cr[0]))

        updates_to_apply: List[Tuple[str, str]] = []
        for crow in cand_rows:
            eid = str(crow[0])
            if eid in protected_ids:
                continue
            try:
                attrs_raw = json.loads(crow[1] or "{}")
                attrs: Dict[str, Any] = attrs_raw if isinstance(attrs_raw, dict) else {}
            except (json.JSONDecodeError, TypeError, ValueError):
                attrs = {}
            per_ttl = attrs.get("ttl_days")
            eff_days = (
                min(bulk_default_days, int(per_ttl))
                if isinstance(per_ttl, int) and per_ttl > 0
                else bulk_default_days
            )
            cutoff_dt = now - dt.timedelta(days=eff_days)
            ts_dt: Optional[dt.datetime] = None
            for col_idx in (2, 3, 4, 5, 6):
                ts_dt = _parse_utc_dt(crow[col_idx])
                if ts_dt is not None:
                    break
            if ts_dt is None or ts_dt >= cutoff_dt:
                continue
            expired_bulk_iocs += 1
            if not dry_run:
                attrs.setdefault("ioc_tier", "bulk_ephemeral")
                attrs["lifecycle_state"] = "expired"
                attrs["expired_at"] = now_iso
                updates_to_apply.append((json.dumps(attrs), eid))

        if not dry_run and updates_to_apply:
            with conn:
                conn.executemany(
                    "UPDATE entities SET attributes_json = ? WHERE id = ?",
                    updates_to_apply,
                )
            from cti.search_index import has_fts5_index, rebuild_fts5_index

            if has_fts5_index(conn):
                rebuild_fts5_index(conn)

    vacuumed = False
    if vacuum and not dry_run:
        if conn.in_transaction:
            conn.commit()
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        except sqlite3.Error:
            pass
        conn.execute("VACUUM;")
        vacuumed = True

    return {
        "dry_run": bool(dry_run),
        "vacuumed": vacuumed,
        "observation_history_append_only": True,
        "expired_bulk_iocs": expired_bulk_iocs,
        "total_pruned": sum(counts.values()),
        "pruned_counts": counts,
        "cutoffs": {
            "http_cache_before": now_iso if cache_expired_only else cache_cutoff,
            "sync_runs_before": runs_cutoff,
            "published_news_before": news_cutoff,
            "alert_deliveries_before": alert_cutoff,
            "http_audit_log_before": audit_cutoff,
            "bulk_ioc_before": bulk_cutoff_iso,
        },
    }


def backup_database(
    db_path: Path | str,
    dest_dir: Path | str,
    *,
    max_backups: int = 7,
) -> Dict[str, Any]:
    """
    Create a hot online SQLite backup using `Connection.backup()`, verify integrity via
    `PRAGMA quick_check`, compute SHA-256, and rotate backups beyond `max_backups`.
    """
    src_p = Path(db_path)
    if not src_p.exists():
        raise FileNotFoundError(f"Source database not found: {src_p}")

    out_dir = Path(dest_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(out_dir, 0o700)
    except OSError:
        pass
    stamp = _utc_now().strftime("%Y%m%dT%H%M%SZ")
    dest_file = out_dir / f"horus_backup_{stamp}.db"
    suffix = 1
    while dest_file.exists():
        dest_file = out_dir / f"horus_backup_{stamp}_{suffix}.db"
        suffix += 1

    src_conn: Optional[sqlite3.Connection] = None
    dst_conn: Optional[sqlite3.Connection] = None
    try:
        src_conn = sqlite3.connect(str(src_p), timeout=30.0)
        dst_conn = sqlite3.connect(str(dest_file), timeout=30.0)
        src_conn.backup(dst_conn)
        qc = dst_conn.execute("PRAGMA quick_check;").fetchone()
        qc_msg = str(qc[0]) if qc else "unknown"
    finally:
        if dst_conn is not None:
            dst_conn.close()
        if src_conn is not None:
            src_conn.close()

    try:
        os.chmod(dest_file, 0o600)
    except OSError:
        pass

    h = hashlib.sha256()
    with dest_file.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    sha256_hex = h.hexdigest()

    keep = max(1, int(max_backups))
    existing = sorted(
        out_dir.glob("horus_backup_*.db"),
        key=lambda p: (p.stat().st_mtime, p.name),
        reverse=True,
    )
    rotated: List[str] = []
    for old_f in existing[keep:]:
        try:
            old_f.unlink()
            rotated.append(old_f.name)
        except OSError:
            pass

    return {
        "source_db": str(src_p),
        "backup_path": str(dest_file),
        "size_bytes": dest_file.stat().st_size,
        "sha256": sha256_hex,
        "quick_check": qc_msg,
        "integrity_ok": qc_msg.lower() == "ok",
        "rotated_removed": rotated,
    }


def run_daemon_cycle(
    db_path: Path | str,
    *,
    sync_domains: Optional[Sequence[str]] = None,
    offline: bool = False,
    prune_history_days: Optional[int] = None,
    bulk_ioc_ttl_days: int = 30,
    backup_dir: Optional[Path | str] = None,
    max_backups: int = 7,
    alert_url: str = "",
    alert_format: str = "webhook",
    alert_token: str = "",
    alert_secret: str = "",
    allow_private_alerts: bool = False,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """
    Run a single enterprise automation cycle: optional domain feed sync, alert evaluation/push,
    retention pruning, and online backup.
    """
    import cloud_sentinel as cs
    from cti.alerting import dispatch_alerts, evaluate_alert_triggers
    from cti.database import CTIGraphDB
    from cti.domains import sync_domain_feeds
    from cti.http_client import CachedHttpClient

    db_p = Path(db_path)
    started_at = _utc_iso()
    cycle: Dict[str, Any] = {
        "started_at": started_at,
        "db_path": str(db_p),
        "offline": bool(offline),
        "dry_run": bool(dry_run),
        "sync": None,
        "alerts": None,
        "prune": None,
        "backup": None,
    }

    base_db = cs.ThreatIntelDB(db_path=db_p)
    try:
        graph_db = CTIGraphDB(base_db.conn)
        if sync_domains and not offline:
            from cti.domains import TRUSTED_FEED_HOSTS

            client = CachedHttpClient(graph_db.conn, trusted_hosts=TRUSTED_FEED_HOSTS)
            try:
                cycle["sync"] = sync_domain_feeds(
                    base_db,
                    graph_db,
                    client,
                    domains=list(sync_domains),
                )
            finally:
                client.close()

        if alert_url or dry_run:
            triggered = evaluate_alert_triggers(graph_db, hours=24, min_severity="HIGH")
            if alert_url:
                cycle["alerts"] = dispatch_alerts(
                    graph_db.conn,
                    triggered,
                    url=alert_url,
                    channel_format=alert_format,
                    auth_token=alert_token,
                    signing_secret=alert_secret,
                    allow_private=allow_private_alerts,
                    dry_run=dry_run,
                )
            else:
                cycle["alerts"] = {
                    "evaluated": len(triggered),
                    "dry_run": True,
                    "previews": [
                        {"entity": a["canonical_name"], "severity": a["severity"], "tlp": a["tlp"]}
                        for a in triggered[:10]
                    ],
                }

        if prune_history_days is not None:
            cycle["prune"] = prune_database(
                graph_db.conn,
                history_days=int(prune_history_days),
                bulk_ioc_ttl_days=int(bulk_ioc_ttl_days),
                dry_run=dry_run,
            )
    finally:
        base_db.close()

    if backup_dir and not dry_run:
        cycle["backup"] = backup_database(db_p, backup_dir, max_backups=max_backups)

    cycle["completed_at"] = _utc_iso()
    return cycle


def run_daemon_loop(
    db_path: Path | str,
    *,
    interval_minutes: float = 60.0,
    max_cycles: int = 0,
    sync_domains: Optional[Sequence[str]] = None,
    offline: bool = False,
    prune_history_days: Optional[int] = None,
    backup_dir: Optional[Path | str] = None,
    max_backups: int = 7,
    alert_url: str = "",
    alert_format: str = "webhook",
    alert_token: str = "",
    alert_secret: str = "",
    allow_private_alerts: bool = False,
    dry_run: bool = False,
) -> List[Dict[str, Any]]:
    """
    Execute scheduled maintenance cycles until `max_cycles` is reached (`0` = run until SIGTERM/SIGINT).
    """
    stop_event = threading.Event()
    prev_handlers: Dict[int, Any] = {}
    if threading.current_thread() is threading.main_thread():
        for sig_num in (int(signal.SIGINT), int(signal.SIGTERM)):
            try:
                prev_handlers[sig_num] = signal.getsignal(sig_num)
                signal.signal(sig_num, lambda _s, _f: stop_event.set())
            except (ValueError, OSError):
                pass

    results: List[Dict[str, Any]] = []
    cycles_done = 0
    try:
        while not stop_event.is_set():
            res = run_daemon_cycle(
                db_path,
                sync_domains=sync_domains,
                offline=offline,
                prune_history_days=prune_history_days,
                backup_dir=backup_dir,
                max_backups=max_backups,
                alert_url=alert_url,
                alert_format=alert_format,
                alert_token=alert_token,
                alert_secret=alert_secret,
                allow_private_alerts=allow_private_alerts,
                dry_run=dry_run,
            )
            results.append(res)
            cycles_done += 1
            if max_cycles > 0 and cycles_done >= max_cycles:
                break
            wait_sec = max(0.05, float(interval_minutes) * 60.0)
            stop_event.wait(timeout=wait_sec)
    finally:
        for sig_key, handler in prev_handlers.items():
            try:
                signal.signal(sig_key, handler)
            except (ValueError, OSError):
                pass

    return results
