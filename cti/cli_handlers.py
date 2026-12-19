"""
Horus-Intel CLI Action Handlers
===============================
Modularized dispatch handlers for `cloud_sentinel.py` / `horus_intel.py`.
All handlers accept `cs` (the `cloud_sentinel` module object) so existing test
mocks on `cloud_sentinel` (e.g., `patch.object(cloud_sentinel, "CachedHttpClient", ...)`)
remain 100% effective.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import requests
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table


def _handle_investigate(
    cs: Any, args: argparse.Namespace, console: Console, db: Any, target_query: str
) -> int:
    if not target_query:
        console.print(
            "[bold red]Error:[/bold red] Please specify an entity to investigate, e.g.:\n"
            '  [cyan]python3 horus_intel.py investigate "APT29"[/cyan]\n'
            '  [cyan]python3 horus_intel.py investigate "Cobalt Strike"[/cyan]\n'
            '  [cyan]python3 horus_intel.py investigate "CVE-2024-3400" --enrich[/cyan]'
        )
        return 1

    from cti.database import CTIGraphDB
    from cti.detections import SUPPORTED_DETECTION_FORMATS, compile_detections
    from cti.investigator import CTIInvestigator

    opened_readonly = not args.enrich
    if opened_readonly:
        graph_db = CTIGraphDB.open_readonly(args.db)
        investigator = CTIInvestigator(db=graph_db)
    else:
        graph_db, ms_collector, correlator, _ = cs._bootstrap_and_correlate_graph(
            db, console, run_online_collectors=False
        )
        investigator = CTIInvestigator(
            db=graph_db, collector=ms_collector, correlator=correlator
        )

    try:
        assessment = investigator.investigate(
            target_query,
            max_depth=args.max_depth,
            live_enrich=args.enrich,
            use_llm=bool(args.llm or args.llm_model),
            llm_model=args.llm_model,
            llm_provider=args.llm_provider,
            as_of=args.as_of,
        )
        if not assessment:
            console.print(
                f"[bold yellow]No entity matching '{target_query}' found in local CTI graph.[/bold yellow] "
                "Try running `sync`, `kb-sync`, or `--seed` first."
            )
            return 1

        compiled_det: Optional[Dict[str, Any]] = None
        if args.detections or args.markdown or args.html:
            raw_fmts = [f.strip().lower() for f in args.detections.split(",") if f.strip()] if args.detections else []
            fmt_list = list(SUPPORTED_DETECTION_FORMATS) if (not raw_fmts or "all" in raw_fmts) else raw_fmts
            compiled_det = compile_detections(assessment, formats=fmt_list)

        investigator.render_investigation_rich(
            assessment,
            console,
            detections=compiled_det if args.detections else None,
        )
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            payload_out = dict(assessment)
            if compiled_det and args.detections:
                payload_out["compiled_detections"] = compiled_det
            args.output.write_text(json.dumps(payload_out, indent=2), encoding="utf-8")
            console.print(
                f"\n[bold green]✓ Saved 15-section investigation JSON to {args.output}[/bold green]"
            )
        if args.markdown:
            from cti.ecosystem import export_investigation_markdown

            args.markdown.parent.mkdir(parents=True, exist_ok=True)
            md_text = export_investigation_markdown(assessment, detections=compiled_det)
            args.markdown.write_text(md_text, encoding="utf-8")
            console.print(
                f"[bold green]✓ Exported Markdown CTI Dossier to {args.markdown}[/bold green]"
            )
        if args.html:
            from cti.web_ui import build_graph_payload, render_interactive_html

            args.html.parent.mkdir(parents=True, exist_ok=True)
            g_payload = build_graph_payload(
                graph_db,
                center_id=assessment["2_entity_profile"]["id"],
                as_of=args.as_of,
            )
            html_str = render_interactive_html(
                g_payload,
                assessment=assessment,
                detections=compiled_det,
                live_server=False,
                writable=False,
            )
            args.html.write_text(html_str, encoding="utf-8")
            console.print(
                f"[bold green]✓ Exported Interactive HTML Workspace to {args.html}[/bold green]"
            )
    finally:
        if opened_readonly:
            graph_db.conn.close()
    return 0


def _handle_ingest(
    cs: Any, args: argparse.Namespace, console: Console, db: Any, target_query: str
) -> int:
    if not target_query:
        console.print(
            "[bold red]Error:[/bold red] Provide a JSON or NDJSON file/directory path to ingest, e.g.:\n"
            "  [cyan]python3 horus_intel.py ingest ./exports/stix_or_cloud_logs/[/cyan]"
        )
        return 1
    from cti.database import CTIGraphDB
    from cti.ecosystem import ingest_path

    graph_db = CTIGraphDB(db.conn)
    in_path = Path(target_query)
    if args.stream or (in_path.is_file() and in_path.suffix.lower() in (".ndjson", ".jsonl")):
        from cti.hygiene import CloudSentinelIngestionWorker, NDJSONArchiveSink

        sink = NDJSONArchiveSink(args.archive_ndjson) if args.archive_ndjson else None
        worker = CloudSentinelIngestionWorker(graph_db, batch_size=args.batch_size, archive_sink=sink)

        def _iter_records(p: Path):
            files = [p] if p.is_file() else sorted(list(p.rglob("*.ndjson")) + list(p.rglob("*.jsonl")) + list(p.rglob("*.json")))
            for fp in files:
                raw_txt = fp.read_text(encoding="utf-8").strip()
                if not raw_txt:
                    continue
                try:
                    obj = json.loads(raw_txt)
                    if isinstance(obj, list):
                        for item in obj:
                            if isinstance(item, dict):
                                yield item
                    elif isinstance(obj, dict):
                        items = obj.get("Records") or obj.get("value") or obj.get("entries") or obj.get("items") or [obj]
                        for item in items:
                            if isinstance(item, dict):
                                yield item
                except json.JSONDecodeError:
                    for line in raw_txt.splitlines():
                        line = line.strip()
                        if line:
                            yield json.loads(line)

        res = worker.process_stream(_iter_records(in_path), cluster_name=args.scope or "default-cluster", source_id=args.source)
    else:
        res = ingest_path(
            graph_db,
            in_path,
            source_id=args.source,
            default_scope=args.scope,
            tenant_id=args.tenant,
        )
    console.print_json(data=res)
    return 0


def _handle_cloud_scan(
    cs: Any, args: argparse.Namespace, console: Console, db: Any, target_query: str
) -> int:
    if not args.provider:
        console.print(
            "[bold red]Error:[/bold red] Specify `--provider <aws|azure|gcp|k8s|eks|gke|aks>` for `cloud-scan`."
        )
        return 1
    from cti.database import CTIGraphDB
    from cti.ecosystem import collect_live_cloud_snapshot, ingest_path

    graph_db = CTIGraphDB(db.conn)
    if args.live:
        res = collect_live_cloud_snapshot(
            graph_db,
            args.provider,
            scope_id=args.scope,
            tenant_id=args.tenant,
        )
        console.print_json(data=res)
    elif target_query:
        res = ingest_path(
            graph_db,
            Path(target_query),
            source_id=args.source,
            default_scope=args.scope,
            tenant_id=args.tenant,
        )
        console.print_json(data=res)
    else:
        console.print(
            "[bold red]Error:[/bold red] Pass `--live` (to invoke local read-only CLI) or a snapshot file/dir path."
        )
        return 1
    return 0


def _ensure_ui_db_ready(cs: Any, db: Any, console: Console) -> None:
    """Initialize CTI graph schema on an empty DB and optionally seed baseline telemetry."""
    from cti.database import CTIGraphDB

    has_entities_tbl = (
        db.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='entities'"
        ).fetchone()
        is not None
    )
    if not has_entities_tbl:
        CTIGraphDB(db.conn)
    if (
        os.environ.get("HORUS_SEED_ON_EMPTY", "").strip().lower() in ("1", "true", "yes")
        and int(db.conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0]) == 0
    ):
        sa, sc, si = cs.seed_baseline_cloud_telemetry(db)
        cs._bootstrap_and_correlate_graph(db, console, run_online_collectors=False)
        console.print(
            f"[green]✓[/green] Auto-seeded empty database for UI readiness: "
            f"+{sa} Advisories, +{sc} CVEs, +{si} Cloud Probe Indicators."
        )


def _handle_ui(
    cs: Any, args: argparse.Namespace, console: Console, db: Any, target_query: str
) -> int:
    from cti.database import CTIGraphDB
    from cti.detections import compile_detections
    from cti.domains import parse_domain_list
    from cti.investigator import CTIInvestigator
    from cti.web_ui import build_graph_payload, launch_web_ui, render_interactive_html

    ui_domains: Optional[List[str]] = None
    if args.domain and args.domain.strip().lower() != "all":
        try:
            ui_domains = parse_domain_list(args.domain)
        except ValueError as exc:
            console.print(f"[bold red]Error:[/bold red] {exc}")
            return 1

    _ensure_ui_db_ready(cs, db, console)

    if args.html:
        ro_db = CTIGraphDB.open_readonly(args.db)
        try:
            g_payload = build_graph_payload(
                ro_db,
                query=target_query or None,
                as_of=args.as_of,
                domains=ui_domains,
            )
            assessment = None
            det = None
            if target_query:
                assessment = CTIInvestigator(db=ro_db).investigate(
                    target_query, as_of=args.as_of
                )
                if assessment:
                    det = compile_detections(assessment)
            args.html.parent.mkdir(parents=True, exist_ok=True)
            args.html.write_text(
                render_interactive_html(
                    g_payload, assessment=assessment, detections=det, live_server=False
                ),
                encoding="utf-8",
            )
            console.print(
                f"[bold green]✓ Exported Standalone Visual Graph HTML to {args.html}[/bold green]"
            )
        finally:
            ro_db.conn.close()
    else:
        db.close()
        raw_tp = str(getattr(args, "trusted_proxies", "") or "").strip()
        tp_list = [p.strip() for p in raw_tp.split(",") if p.strip()] if raw_tp else None
        raw_ah = str(getattr(args, "allowed_hosts", "") or "").strip()
        ah_list = [h.strip() for h in raw_ah.split(",") if h.strip()] if raw_ah else None
        try:
            launch_web_ui(
                args.db,
                host=str(getattr(args, "host", "127.0.0.1") or "127.0.0.1"),
                port=args.port,
                initial_target=target_query or None,
                initial_as_of=args.as_of,
                initial_domains=ui_domains,
                allow_writable=args.allow_enrich,
                open_browser=(not args.no_browser),
                trusted_proxy_auth=True if getattr(args, "trust_proxy_auth", False) else None,
                trusted_proxies=tp_list,
                rate_limit_rpm=getattr(args, "rate_limit_rpm", None),
                allowed_hosts=ah_list,
            )
        except ValueError as exc:
            console.print(f"[bold red]Security Error:[/bold red] {exc}")
            return 2
    return 0


def _handle_export(
    cs: Any, args: argparse.Namespace, console: Console, db: Any, target_query: str
) -> int:
    from cti.database import CTIGraphDB
    from cti.models import export_stix21_bundle

    export_domains: Optional[List[str]] = None
    if args.domain and args.domain.strip().lower() != "all":
        from cti.domains import parse_domain_list

        try:
            export_domains = parse_domain_list(args.domain)
        except ValueError as exc:
            console.print(f"[bold red]Error:[/bold red] {exc}")
            return 1

    graph_db = CTIGraphDB.open_readonly(args.db)
    try:
        entities = [
            dict(r)
            for r in graph_db.conn.execute("SELECT * FROM entities").fetchall()
        ]
        if export_domains:
            dom_set = set(export_domains)
            entities = [e for e in entities if cs._entity_matches_domains(e, dom_set)]
            allowed_ids = {e["id"] for e in entities}
            if allowed_ids:
                ph = ",".join("?" for _ in allowed_ids)
                id_list = list(allowed_ids)
                relationships = [
                    dict(r)
                    for r in graph_db.conn.execute(
                        f"SELECT * FROM relationships WHERE source_id IN ({ph}) AND target_id IN ({ph})",
                        id_list + id_list,
                    ).fetchall()
                ]
            else:
                relationships = []
        else:
            relationships = [
                dict(r)
                for r in graph_db.conn.execute("SELECT * FROM relationships").fetchall()
            ]
        for rel in relationships:
            rel["validity_intervals"] = graph_db.get_relationship_validity_intervals(rel["id"])
            ev_rows = graph_db.conn.execute("SELECT * FROM relationship_evidence WHERE relationship_id = ?", (rel["id"],)).fetchall()
            rel["evidence"] = [dict(ev) for ev in ev_rows]
    finally:
        graph_db.conn.close()
    bundle = export_stix21_bundle(
        entities, relationships, include_unverified=args.include_unverified
    )
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
        dom_info = f" [domain={','.join(export_domains)}]" if export_domains else ""
        console.print(
            f"[bold green]✓ Exported STIX 2.1 Bundle ({len(bundle['objects'])} objects{dom_info}) to {args.output}[/bold green]"
        )
    else:
        console.print_json(data=bundle)
    return 0


def _handle_search(
    cs: Any, args: argparse.Namespace, console: Console, db: Any, target_query: str
) -> int:
    from cti.database import CTIGraphDB
    from cti.search_index import fts5_search_entities, has_fts5_index, rebuild_fts5_index

    rebuild_requested = bool(getattr(args, "rebuild_index", False))
    if rebuild_requested:
        graph_db_w = CTIGraphDB(db.conn)
        indexed_cnt = rebuild_fts5_index(graph_db_w.conn)
        if not target_query:
            console.print_json(data={"status": "REBUILT", "indexed_entities": indexed_cnt})
            return 0

    if not target_query:
        console.print("[red]Please provide a search term via `--query <term>` or positional argument[/red]")
        return 1

    if args.domain and args.domain.strip().lower() != "all":
        from cti.domains import parse_domain_list

        try:
            search_domains = parse_domain_list(args.domain)
        except ValueError as exc:
            console.print(f"[bold red]Error:[/bold red] {exc}")
            return 1
        dom_set = set(search_domains)
        graph_db = CTIGraphDB.open_readonly(args.db)
        try:
            cand_rows, search_mode = fts5_search_entities(
                graph_db.conn,
                target_query,
                limit=max(int(args.limit) * 10, 200),
            )
        finally:
            graph_db.conn.close()

        matches: List[Dict[str, Any]] = []
        for ent in cand_rows:
            if not cs._entity_matches_domains(ent, dom_set):
                continue
            try:
                attrs = json.loads(ent.get("attributes_json") or "{}")
            except (json.JSONDecodeError, TypeError, ValueError):
                attrs = {}
            matches.append(
                {
                    "id": ent["id"],
                    "canonical_name": ent["canonical_name"],
                    "display_name": ent.get("display_name") or ent["canonical_name"],
                    "entity_type": ent["entity_type"],
                    "primary_domain": attrs.get("primary_domain"),
                    "intel_domains": attrs.get("intel_domains") or [],
                    "confidence_score": ent.get("confidence_score"),
                    "last_seen_at": ent.get("last_seen_at"),
                    "description": ent.get("description") or "",
                }
            )
            if len(matches) >= max(1, int(args.limit)):
                break

        console.print_json(
            data={
                "query": target_query,
                "search_mode": search_mode,
                "domains": search_domains,
                "count": len(matches),
                "entities": matches,
            }
        )
        return 0

    results = db.search(target_query, limit=args.limit)
    try:
        has_entities = db.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='entities'"
        ).fetchone()
        if has_entities:
            if not has_fts5_index(db.conn) or not db.conn.execute(
                "SELECT EXISTS(SELECT 1 FROM entities_fts)"
            ).fetchone()[0]:
                if db.conn.execute("SELECT EXISTS(SELECT 1 FROM entities)").fetchone()[0]:
                    CTIGraphDB(db.conn)
            g_hits, g_mode = fts5_search_entities(db.conn, target_query, limit=args.limit)
            results["search_mode"] = g_mode
            results["graph_entities"] = [
                {
                    "id": e["id"],
                    "canonical_name": e["canonical_name"],
                    "entity_type": e["entity_type"],
                    "confidence_score": e.get("confidence_score"),
                    "description": (e.get("description") or "")[:200],
                }
                for e in g_hits
            ]
    except (ValueError, TypeError, RuntimeError, OSError):
        pass
    console.print_json(data=results)
    return 0


def _handle_ai_agents(
    cs: Any, args: argparse.Namespace, console: Console, db: Any, target_query: str
) -> int:
    from cti.collectors import summarize_agentic_tool_monitoring

    graph_db, _, _, _ = cs._bootstrap_and_correlate_graph(
        db, console, run_online_collectors=False
    )
    mon = summarize_agentic_tool_monitoring(graph_db)

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(mon, indent=2), encoding="utf-8")
        console.print(f"[bold green]✓ Saved AI Agentic Tool Monitor JSON to {args.output}[/bold green]")

    tbl = Table(
        title="Real-Time AI Agentic Offensive Tool Monitoring (ThreatBook Live Feeds)",
        box=box.ROUNDED,
        header_style="bold bright_red",
        expand=True,
    )
    tbl.add_column("Offensive AI Tool", style="bold white", min_width=16)
    tbl.add_column("Feed Source ID", style="cyan", min_width=16)
    tbl.add_column("Active IPs", justify="right", style="bold yellow", no_wrap=True)
    tbl.add_column("Endpoints", justify="right", style="yellow", no_wrap=True)
    tbl.add_column("Feed Updated (UTC)", style="dim", min_width=20)
    tbl.add_column("Top Observed Ports", style="green", ratio=2)
    tbl.add_column("Sample Live Endpoints", style="magenta", ratio=2)

    for t in mon.get("tracked_tools") or []:
        ports_str = ", ".join(f"{p['port']}({p['count']})" for p in (t.get("top_ports") or [])[:5]) or "—"
        eps_str = ", ".join((t.get("sample_endpoints") or [])[:3]) or "—"
        tbl.add_row(
            str(t["canonical_name"]),
            str(t.get("feed_source") or "doctrinal-kb"),
            str(t.get("active_ip_count") or 0),
            str(t.get("endpoint_count") or 0),
            str(t.get("last_feed_updated") or "N/A"),
            ports_str,
            eps_str,
        )
    console.print(tbl)

    overlaps = mon.get("cloud_and_network_overlaps") or []
    if overlaps:
        ov_tbl = Table(
            title="ALERT: AI Agentic IOCs Matching Local Cloud / Network Telemetry",
            box=box.ROUNDED,
            header_style="bold white on red",
            expand=True,
        )
        ov_tbl.add_column("Tool", style="bold red")
        ov_tbl.add_column("IP Address", style="bold yellow")
        ov_tbl.add_column("Relationship", style="cyan")
        ov_tbl.add_column("Matched Entity", style="white")
        ov_tbl.add_column("Telemetry Source", style="green")
        for ov in overlaps[:25]:
            ov_tbl.add_row(
                str(ov["tool"]),
                str(ov["ip_address"]),
                str(ov["relationship_type"]),
                f"{ov['related_entity']} ({ov['related_type']})",
                str(ov["evidence_source"]),
            )
        console.print(ov_tbl)
    else:
        console.print(
            "[dim]No overlaps detected yet between active ThreatBook ARTEX/Cyberstrike IPs and other ingested cloud/network logs.[/dim]\n"
            '[dim]Tip: run `investigate "ARTEX" --detections all` or `investigate "Cyberstrike AI" --detections all` to export SIEM/Cloud hunts.[/dim]'
        )
    return 0


def _handle_daily_news(
    cs: Any, args: argparse.Namespace, console: Console, db: Any, target_query: str
) -> int:
    from cti.daily_news import DailyNewsPublisher, list_published_history

    if args.history:
        history = list_published_history(db.conn, limit=args.limit)
        if not history:
            console.print("[dim]No daily news editions published yet.[/dim]")
            return 0
        htbl = Table(
            title="Published Daily Threat News Ledger (Anti-Repetition History)",
            box=box.ROUNDED,
            header_style="bold cyan",
            expand=True,
        )
        htbl.add_column("ID", justify="right", style="cyan", no_wrap=True)
        htbl.add_column("Date", style="green", no_wrap=True)
        htbl.add_column("Category", style="yellow", no_wrap=True)
        htbl.add_column("Model", style="magenta")
        htbl.add_column("Items", justify="right", no_wrap=True)
        htbl.add_column("Headline", style="bold white", ratio=3)
        for row in history:
            htbl.add_row(
                str(row["id"]),
                str(row["edition_date"]),
                str(row["category"]),
                f"{row['llm_provider']}:{row['llm_model']}",
                str(row["tracked_items"]),
                str(row["headline"]),
            )
        console.print(htbl)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(history, indent=2), encoding="utf-8")
        return 0

    news_domains: Optional[List[str]] = None
    if args.domain and args.domain.strip().lower() != "all":
        from cti.domains import parse_domain_list

        try:
            news_domains = parse_domain_list(args.domain)
        except ValueError as exc:
            console.print(f"[bold red]Error:[/bold red] {exc}")
            return 1

    news_http_client = None
    if not args.offline:
        if news_domains:
            from cti.collectors import MultiSourceCollector
            from cti.database import CTIGraphDB
            from cti.domains import TRUSTED_FEED_HOSTS, sync_domain_feeds

            graph_db = CTIGraphDB(db.conn)
            news_http_client = cs.CachedHttpClient(
                db.conn, trusted_hosts=TRUSTED_FEED_HOSTS
            )
            sync_domain_feeds(
                db,
                graph_db,
                news_http_client,
                domains=news_domains,
                force_refresh=args.refresh_feeds,
                ttl_seconds=args.feed_ttl,
            )
            if "cve" in news_domains:
                from cti.cve_intel import sync_live_cve_watch

                sync_live_cve_watch(
                    graph_db,
                    news_http_client,
                    zero_wire_url=args.url or None,
                    force_refresh=args.refresh_feeds,
                )
            ms_collector = MultiSourceCollector(graph_db, news_http_client)
        else:
            graph_db, ms_collector, _, _, _, _, _ = cs._run_delta_sync_cycle(
                db, console, args
            )
            if args.news_scope == "cve":
                from cti.cve_intel import sync_live_cve_watch

                news_http_client = cs.CachedHttpClient(db.conn)
                sync_live_cve_watch(
                    graph_db,
                    news_http_client,
                    zero_wire_url=args.url or None,
                    force_refresh=args.refresh_feeds,
                )
    else:
        graph_db, ms_collector, _, _ = cs._bootstrap_and_correlate_graph(
            db, console, run_online_collectors=False
        )

    try:
        publisher = DailyNewsPublisher(graph_db, collector=ms_collector)
        res = publisher.run_daily_pipeline(
            days=args.days,
            dedup_days=args.dedup_days,
            max_candidates=args.max_candidates,
            max_enrich=args.max_enrich,
            use_llm=(not args.no_llm),
            llm_model=args.llm_model,
            llm_provider=args.llm_provider,
            dry_run=args.dry_run,
            enrich_candidates=(not args.offline and not args.no_enrich),
            scope=args.news_scope,
            domain=(",".join(news_domains) if news_domains else None),
        )
    finally:
        if news_http_client is not None:
            news_http_client.close()

    status = str(res.get("status") or "")
    suppressed_cnt = len(res.get("suppressed_duplicates") or [])
    if status == "NO_NEW_STORIES":
        console.print(
            Panel(
                f"[yellow]{res.get('message')}[/yellow]",
                title="[bold yellow]Daily Threat News — No New Stories Today[/bold yellow]",
                border_style="yellow",
            )
        )
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")
        return 0

    if status == "LLM_ERROR":
        console.print(
            Panel(
                f"[red]{res.get('message')}[/red]\n\n"
                "[dim]Ledger was NOT updated, so today's candidate stories remain queued once Ollama is running.[/dim]",
                title="[bold red]Daily Threat News — Local LLM Unavailable[/bold red]",
                border_style="red",
            )
        )
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")
        return 1

    meta = res.get("llm_metadata") or {}
    sel = res.get("selection") or {}
    prov_label = str(meta.get("provider") or "llm").upper()
    model_label = str(meta.get("model") or "none")
    privacy_badge = "Local Private Ollama" if meta.get("local_private") else "External Cloud LLM"
    edition_tag = (
        "DRY-RUN PREVIEW (Not Saved to Ledger)"
        if res.get("dry_run")
        else f"Published Edition #{res.get('edition_id')}"
    )

    console.print(
        Panel(
            f"[bold]Edition:[/bold] {edition_tag} ({res.get('edition_date')})\n"
            f"[bold]Candidates Evaluated:[/bold] {res.get('candidates_evaluated', 0)}  |  "
            f"[bold]Suppressed Repeats:[/bold] {suppressed_cnt}\n"
            f"[bold]Selection Mode:[/bold] {sel.get('selection_mode', 'unknown')}  |  "
            f"[bold]Model:[/bold] {prov_label}: {model_label} ({privacy_badge})\n"
            f"[bold]Editorial Rationale:[/bold] {sel.get('selection_rationale') or 'N/A'}\n"
            f"[bold]Daily Enrichments:[/bold] {len(res.get('enrichment_notes') or [])} note(s)",
            title="[bold green]Horus-Intel Daily Threat Newsroom[/bold green]",
            border_style="green",
        )
    )
    console.print(
        Panel(
            str(res.get("markdown") or ""),
            title=f"[bold bright_blue]{res.get('headline')}[/bold bright_blue]",
            border_style="bright_blue",
        )
    )

    if args.markdown:
        args.markdown.parent.mkdir(parents=True, exist_ok=True)
        args.markdown.write_text(str(res.get("markdown") or "") + "\n", encoding="utf-8")
        console.print(f"[bold green]✓ Exported Daily News Article to {args.markdown}[/bold green]")
    else:
        console.print(
            f"[dim]Tip: pass `--markdown reports/daily_{res.get('edition_date')}.md` to save a publishable Markdown file.[/dim]"
        )

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")
        console.print(f"[bold green]✓ Saved Daily News Edition JSON to {args.output}[/bold green]")
    return 0


def _handle_cve_watch(
    cs: Any, args: argparse.Namespace, console: Console, db: Any, target_query: str
) -> int:
    from cti.cve_intel import list_local_cves, sync_live_cve_watch
    from cti.database import CTIGraphDB

    graph_db = CTIGraphDB(db.conn)
    if not args.offline:
        client = cs.CachedHttpClient(db.conn)
        try:
            snap = sync_live_cve_watch(
                graph_db,
                client,
                zero_wire_url=args.url or None,
                force_refresh=args.refresh_feeds,
            )
        finally:
            client.close()
        items = snap.get("items") or []
        if args.severity:
            items = [i for i in items if i.get("severity") == args.severity]
        if args.kev_only:
            items = [i for i in items if i.get("kev")]
        active_sources = snap.get("activeSources") or []
        warnings = snap.get("warnings") or []
    else:
        items = list_local_cves(
            graph_db,
            severity=args.severity or None,
            kev_only=args.kev_only,
            limit=max(10, args.limit),
        )
        active_sources = ["Local SQLite DB"]
        warnings = []

    tbl = Table(
        title=f"Horus-Intel CVE Watch ({', '.join(active_sources) or 'Offline'})",
        box=box.ROUNDED,
        header_style="bold red",
        expand=True,
    )
    tbl.add_column("CVE ID", style="bold cyan", no_wrap=True)
    tbl.add_column("Severity", style="bold yellow", no_wrap=True)
    tbl.add_column("CVSS", justify="right", no_wrap=True)
    tbl.add_column("EPSS 30d", justify="right", no_wrap=True)
    tbl.add_column("KEV / Ransom", no_wrap=True)
    tbl.add_column("Vendor / Product", style="white", ratio=2)
    tbl.add_column("Sources", style="dim", ratio=2)

    for item in items[: max(10, args.limit)]:
        cvss = item.get("cvssScore")
        cvss_s = f"{float(cvss):.1f}" if isinstance(cvss, (int, float)) else "—"
        epss = item.get("epssScore")
        epss_s = f"{float(epss) * 100:.1f}%" if isinstance(epss, (int, float)) else "—"
        kev_tag = "KEV+Ransom" if item.get("ransomware") else ("KEV" if item.get("kev") else "—")
        vp = " / ".join(x for x in (item.get("vendor"), item.get("product")) if x) or str(item.get("title") or "—")[:40]
        tbl.add_row(
            str(item.get("id")),
            str(item.get("severity") or "unknown").upper(),
            cvss_s,
            epss_s,
            kev_tag,
            vp,
            ", ".join(item.get("sources") or []),
        )
    console.print(tbl)
    for w in warnings:
        console.print(f"  [dim yellow]⚠ {w}[/dim yellow]")
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(items, indent=2, default=str), encoding="utf-8")
        console.print(f"[bold green]✓ Saved CVE Watch JSON ({len(items)} items) to {args.output}[/bold green]")
    return 0


def _handle_cve_brief(
    cs: Any, args: argparse.Namespace, console: Console, db: Any, target_query: str
) -> int:
    cve_target = target_query.strip().upper()
    if not cve_target or not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_target):
        console.print(
            "[bold red]Error:[/bold red] Specify a valid CVE ID, e.g.:\n"
            "  [cyan].venv/bin/python3 horus_intel.py cve-brief CVE-2026-123890 --llm[/cyan]"
        )
        return 1

    from cti.cve_intel import (
        build_cve_briefing,
        fetch_cve_detail_record,
        load_local_cve_detail,
        parse_cvss_vector,
    )
    from cti.database import CTIGraphDB

    graph_db = CTIGraphDB(db.conn)
    if not args.offline:
        client = cs.CachedHttpClient(db.conn)
        try:
            detail = fetch_cve_detail_record(
                graph_db,
                client,
                cve_target,
                force_refresh=args.refresh_feeds,
            )
        finally:
            client.close()
    else:
        detail = load_local_cve_detail(graph_db, cve_target)

    if not detail:
        console.print(f"[bold yellow]No record found for '{cve_target}' in local DB or upstream feeds.[/bold yellow]")
        return 1

    briefing = detail.get("briefing") or build_cve_briefing(detail)
    traits = detail.get("cvssTraits") or parse_cvss_vector(detail.get("cvssVector"))
    cvss_val = detail.get("cvssScore")
    cvss_s = f"{float(cvss_val):.1f} (v{detail.get('cvssVersion') or '?'})" if isinstance(cvss_val, (int, float)) else "Pending"
    epss_val = detail.get("epssScore")
    epss_s = f"{float(epss_val) * 100:.1f}%" if isinstance(epss_val, (int, float)) else "N/A"
    vcolor = "red" if briefing.get("verdictLevel") == "critical" else ("yellow" if briefing.get("verdictLevel") == "high" else "cyan")

    console.print(
        Panel(
            f"[bold]{briefing.get('verdictLabel')}[/bold]\n"
            f"{briefing.get('verdictSummary')}\n\n"
            f"[bold]Severity:[/bold] {str(detail.get('severity') or 'unknown').upper()}  |  "
            f"[bold]CVSS:[/bold] {cvss_s}  |  [bold]EPSS 30d:[/bold] {epss_s}  |  "
            f"[bold]KEV:[/bold] {'Yes' if detail.get('kev') else 'No'}\n"
            f"[bold]NVD:[/bold] {detail.get('nvdUrl')}  |  [bold]Zero Wire:[/bold] {detail.get('zeroWireUrl')}",
            title=f"[bold {vcolor}]{cve_target} — {briefing.get('headline')}[/bold {vcolor}]",
            border_style=vcolor,
        )
    )
    console.print(
        Panel(
            f"[bold]What’s Happening:[/bold]\n{detail.get('fullDescription') or detail.get('description') or 'Pending disclosure.'}\n\n"
            f"[bold]Why It Matters:[/bold]\n" + "\n".join(f"  • {w}" for w in briefing.get("whyItMatters") or []) + "\n\n"
            "[bold]Recommended Actions:[/bold]\n" + "\n".join(f"  • {a}" for a in briefing.get("actionSteps") or []),
            title="[bold]Deterministic CVE Executive Briefing[/bold]",
            border_style="cyan",
        )
    )

    if traits:
        ttbl = Table(title="Attack Surface Profile (CVSS Vector)", box=box.ROUNDED, header_style="bold magenta")
        ttbl.add_column("Dimension", style="bold white")
        ttbl.add_column("Assessment", style="cyan")
        ttbl.add_column("Metric", style="dim")
        for tr in traits:
            ttbl.add_row(str(tr["label"]), str(tr["value"]), str(tr["code"]))
        console.print(ttbl)

    llm_draft: Optional[Dict[str, Any]] = None
    if args.llm or args.llm_model:
        from cti.llm_analyst import draft_cve_analysis_with_llm

        ed_date = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
        llm_draft = draft_cve_analysis_with_llm(
            detail,
            briefing,
            edition_date=ed_date,
            model=args.llm_model,
            provider=args.llm_provider,
        )
        if llm_draft.get("status") == "OK" and llm_draft.get("markdown"):
            badge = "Local Private Ollama" if llm_draft.get("local_private") else "External Cloud LLM"
            console.print(
                Panel(
                    str(llm_draft["markdown"]),
                    title=f"[bold bright_blue]AI CVE Analysis ({str(llm_draft.get('provider') or 'llm').upper()}: {llm_draft.get('model')} | {badge})[/bold bright_blue]",
                    border_style="bright_blue",
                )
            )
        elif llm_draft.get("error"):
            console.print(
                Panel(
                    f"[yellow]{llm_draft['error']}[/yellow]",
                    title="[bold yellow]AI CVE Analysis Unavailable[/bold yellow]",
                    border_style="yellow",
                )
            )

    if args.markdown:
        from cti.daily_news import _render_deterministic_cve_article

        ed_date = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
        md_body = (
            str(llm_draft["markdown"])
            if llm_draft and llm_draft.get("status") == "OK" and llm_draft.get("markdown")
            else _render_deterministic_cve_article(detail, briefing, edition_date=ed_date)
        )
        args.markdown.parent.mkdir(parents=True, exist_ok=True)
        args.markdown.write_text(md_body + "\n", encoding="utf-8")
        console.print(f"[bold green]✓ Exported CVE Briefing Markdown to {args.markdown}[/bold green]")

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        out_payload = {"detail": detail, "briefing": briefing, "traits": traits}
        if llm_draft:
            out_payload["llm_analysis"] = llm_draft
        args.output.write_text(json.dumps(out_payload, indent=2, default=str), encoding="utf-8")
        console.print(f"[bold green]✓ Saved CVE Briefing JSON to {args.output}[/bold green]")
    return 0


def _handle_analyze(
    cs: Any, args: argparse.Namespace, console: Console, db: Any, target_query: str
) -> int:
    from cti.database import CTIGraphDB
    from cti.domains import (
        analyze_domain,
        parse_domain_list,
        render_all_domains_matrix_rich,
        render_domain_analysis_rich,
        summarize_all_domains,
    )

    raw_dom = (args.domain or target_query or "all").strip()
    eff_days = 30 if args.days == 1 else args.days
    try:
        graph_db = CTIGraphDB.open_readonly(args.db)
    except (RuntimeError, ValueError, OSError) as exc:
        console.print(
            f"[bold red]Error opening graph database:[/bold red] {exc}\n"
            "[dim]Tip: run `sync` or `--seed` first to initialize the CTI graph schema.[/dim]"
        )
        return 1
    try:
        if raw_dom.lower() == "all":
            matrix = summarize_all_domains(graph_db, days=eff_days)
            render_all_domains_matrix_rich(matrix, console)
            console.print(
                "[dim]Tip: run `analyze --domain <cve|cloud|email|phishing|network|ai|supply-chain>` for an isolated deep-dive.[/dim]"
            )
            if args.output:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(json.dumps(matrix, indent=2, default=str), encoding="utf-8")
            return 0

        try:
            dom_list = parse_domain_list(raw_dom, allow_all=True)
        except ValueError as exc:
            console.print(f"[bold red]Error:[/bold red] {exc}")
            return 1

        reports = []
        for dom in dom_list:
            rep = analyze_domain(
                graph_db,
                dom,
                days=eff_days,
                limit=max(1, int(args.limit)),
                use_llm=bool(args.llm or args.llm_model),
                llm_model=args.llm_model,
                llm_provider=args.llm_provider,
            )
            reports.append(rep)
            render_domain_analysis_rich(rep, console)

        if args.markdown:
            args.markdown.parent.mkdir(parents=True, exist_ok=True)
            combined_md = "\n\n---\n\n".join(
                str(r.get("briefing_markdown") or "") for r in reports
            )
            args.markdown.write_text(combined_md.rstrip() + "\n", encoding="utf-8")
            console.print(
                f"[bold green]✓ Exported Domain Analysis Markdown to {args.markdown}[/bold green]"
            )

        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            out_obj: Any = (
                reports[0]
                if len(reports) == 1
                else {"domains": dom_list, "reports": reports}
            )
            args.output.write_text(json.dumps(out_obj, indent=2, default=str), encoding="utf-8")
            console.print(
                f"[bold green]✓ Saved Domain Analysis JSON to {args.output}[/bold green]"
            )
    finally:
        graph_db.conn.close()
    return 0


def _handle_triage(
    cs: Any, args: argparse.Namespace, console: Console, db: Any, target_query: str
) -> int:
    from cti.database import CTIGraphDB
    from cti.triage import (
        extract_triage_observables,
        render_triage_report_rich,
        triage_observables,
    )

    if target_query:
        in_path = Path(target_query)
        raw_text = (
            in_path.read_text(encoding="utf-8", errors="ignore")
            if in_path.exists() and in_path.is_file()
            else target_query
        )
    elif not sys.stdin.isatty():
        raw_text = sys.stdin.read()
    else:
        console.print(
            "[bold red]Error:[/bold red] Provide an IOC file path, inline observable text, or piped stdin for `triage`.\n"
            '  [cyan]horus-intel triage ./iocs.txt --yara[/cyan]\n'
            '  [cyan]horus-intel triage "45.134.26.42 CVE-2026-141511" --json[/cyan]'
        )
        return 1

    if not raw_text.strip():
        console.print("[bold yellow]No observable text provided to triage.[/bold yellow]")
        return 1

    enrich_notes: List[str] = []
    if args.enrich and not args.offline:
        from cti.collectors import MultiSourceCollector

        graph_db = CTIGraphDB(db.conn)
        http_client = cs.CachedHttpClient(db.conn)
        try:
            collector = MultiSourceCollector(graph_db, http_client)
            extracted = extract_triage_observables(
                raw_text, include_private=args.include_private
            )
            enrich_targets: List[tuple[str, str, str]] = []
            for cid in (extracted.get("cve") or [])[:5]:
                enrich_targets.append(("vulnerability", cid, "cve"))
            for ip_v in (extracted.get("ipv4") or [])[:5]:
                enrich_targets.append(("indicator", ip_v, "ipv4-addr"))
            for dom_v in (extracted.get("domain") or [])[:3]:
                enrich_targets.append(("indicator", dom_v, "domain-name"))
            for url_v in (extracted.get("url") or [])[:3]:
                enrich_targets.append(("indicator", url_v, "url"))

            for etype, cname, stype in enrich_targets[:10]:
                ent = graph_db.find_entity(cname)
                if ent is None:
                    eid, _ = graph_db.upsert_entity(
                        entity_type=etype,
                        canonical_name=cname,
                        sub_type=stype,
                        source_id="analyst",
                    )
                    ent = graph_db.find_entity(eid)
                if ent is not None:
                    try:
                        enrich_notes.extend(collector.enrich_entity_on_demand(ent))
                    except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                        enrich_notes.append(f"{cname}: {exc}")

            report = triage_observables(
                graph_db,
                raw_text,
                include_private=args.include_private,
                include_yara=args.yara,
            )
            report["enrichment_notes"] = enrich_notes
        finally:
            http_client.close()
    else:
        ro_db = CTIGraphDB.open_readonly(args.db)
        try:
            report = triage_observables(
                ro_db,
                raw_text,
                include_private=args.include_private,
                include_yara=args.yara,
            )
        finally:
            ro_db.conn.close()

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        if not args.json:
            console.print(f"[bold green]✓ Saved Triage Report JSON to {args.output}[/bold green]")

    if args.json:
        console.print_json(data=report)
    else:
        render_triage_report_rich(report, console)
    return 0


def _handle_case(
    cs: Any, args: argparse.Namespace, console: Console, db: Any, target_query: str
) -> int:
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
    from cti.database import CTIGraphDB

    subcmd = (args.target or "list").strip().lower()
    extras = [str(x).strip() for x in (getattr(args, "extra_args", None) or []) if str(x).strip()]
    if subcmd not in ("create", "list", "show", "pin", "note", "status", "export"):
        console.print(
            "[bold red]Error:[/bold red] Unknown case subcommand. Use: create, list, show, pin, note, status, export."
        )
        return 1

    graph_db = CTIGraphDB(db.conn)
    if subcmd == "list":
        rows = list_cases(graph_db.conn, status=(args.status or None), limit=args.limit)
        console.print_json(data={"cases": rows, "count": len(rows)})
        return 0

    if subcmd == "create":
        title = " ".join(extras) if extras else (args.query or "").strip()
        if not title:
            console.print('[bold red]Error:[/bold red] Provide a case title: `horus-intel case create "<title>"`.')
            return 1
        res = create_case(
            graph_db.conn,
            title,
            severity=(args.severity or "MEDIUM").upper(),
            tlp=args.tlp,
            summary=args.note,
        )
        console.print_json(data=res)
        return 0

    if subcmd == "show":
        cid = extras[0] if extras else (args.query or "").strip()
        if not cid:
            console.print("[bold red]Error:[/bold red] Provide a `<case_id>` for `case show`.")
            return 1
        res = get_case(graph_db, cid)
        if not res:
            console.print(f"[bold red]Error:[/bold red] Case '{cid}' not found.")
            return 1
        console.print_json(data=res)
        return 0

    if subcmd == "pin":
        if len(extras) < 2:
            console.print("[bold red]Error:[/bold red] Usage: `horus-intel case pin <case_id> <entity_or_ioc> [--note ...]`")
            return 1
        res = pin_entity_to_case(graph_db, extras[0], extras[1], note=args.note)
        console.print_json(data=res)
        return 0

    if subcmd == "note":
        if len(extras) < 2 and not args.note:
            console.print('[bold red]Error:[/bold red] Usage: `horus-intel case note <case_id> "<note text>"`')
            return 1
        cid = extras[0]
        content = " ".join(extras[1:]) if len(extras) >= 2 else args.note
        res = add_case_note(graph_db.conn, cid, content)
        console.print_json(data=res)
        return 0

    if subcmd == "status":
        if len(extras) < 2 and not args.status:
            console.print("[bold red]Error:[/bold red] Usage: `horus-intel case status <case_id> <OPEN|IN_PROGRESS|CONTAINED|CLOSED>`")
            return 1
        cid = extras[0]
        new_st = extras[1] if len(extras) >= 2 else args.status
        res = update_case_status(graph_db.conn, cid, new_st)
        console.print_json(data=res)
        return 0

    # export
    cid = extras[0] if extras else (args.query or "").strip()
    if not cid:
        console.print("[bold red]Error:[/bold red] Usage: `horus-intel case export <case_id> [--markdown out.md] [--output out.stix.json]`")
        return 1
    case_obj = get_case(graph_db, cid)
    if not case_obj:
        console.print(f"[bold red]Error:[/bold red] Case '{cid}' not found.")
        return 1
    md_text = export_case_markdown(graph_db, cid)
    stix_bundle = export_case_stix(graph_db, cid)
    if args.markdown:
        args.markdown.parent.mkdir(parents=True, exist_ok=True)
        args.markdown.write_text(md_text, encoding="utf-8")
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(stix_bundle, indent=2), encoding="utf-8")
    console.print_json(data={"case": case_obj, "stix_objects": len(stix_bundle.get("objects") or [])})
    return 0


def _handle_profile(
    cs: Any, args: argparse.Namespace, console: Console, db: Any, target_query: str
) -> int:
    from cti.pir import clear_org_profile, load_org_profile, save_org_profile

    subcmd = (args.target or "show").strip().lower()
    extras = [str(x).strip() for x in (getattr(args, "extra_args", None) or []) if str(x).strip()]
    if subcmd == "show":
        prof = load_org_profile(db.conn)
        console.print_json(data={"configured": prof is not None, "profile": prof})
        return 0
    if subcmd == "clear":
        removed = clear_org_profile(db.conn)
        console.print_json(data={"cleared": removed})
        return 0
    if subcmd == "import":
        if not extras:
            console.print("[bold red]Error:[/bold red] Usage: `horus-intel profile import <profile.json>`")
            return 1
        src = Path(extras[0])
        if not src.exists():
            console.print(f"[bold red]Error:[/bold red] Profile JSON not found: {src}")
            return 1
        data = json.loads(src.read_text(encoding="utf-8"))
        saved = save_org_profile(db.conn, data if isinstance(data, dict) else {})
        console.print_json(data={"status": "SAVED", "profile": saved})
        return 0
    if subcmd == "set":
        existing = load_org_profile(db.conn) or {}
        if args.org:
            existing["organization"] = args.org
        if args.sector:
            existing["sector"] = args.sector
        if args.stack:
            existing["tech_stack"] = args.stack
        if args.pir_packages:
            existing["packages"] = args.pir_packages
        if args.pir_domains:
            existing["crown_jewel_domains"] = args.pir_domains
        if args.pir_asns:
            existing["crown_jewel_asns"] = args.pir_asns
        if args.pir_keywords:
            existing["pir_keywords"] = args.pir_keywords
        if args.cloud_providers:
            existing["cloud_providers"] = args.cloud_providers
        saved = save_org_profile(db.conn, existing)
        console.print_json(data={"status": "SAVED", "profile": saved})
        return 0

    console.print("[bold red]Error:[/bold red] Unknown profile subcommand. Use: show, set, import, clear.")
    return 1


def _handle_token(
    cs: Any, args: argparse.Namespace, console: Console, db: Any, target_query: str
) -> int:
    from cti.auth import create_api_token, list_api_tokens, revoke_api_token

    subcmd = (args.target or "list").strip().lower()
    extras = [str(x).strip() for x in (getattr(args, "extra_args", None) or []) if str(x).strip()]
    if subcmd == "list":
        rows = list_api_tokens(db.conn, include_revoked=bool(getattr(args, "include_unverified", False)))
        console.print_json(data={"tokens": rows, "count": len(rows)})
        return 0
    if subcmd == "create":
        username = extras[0] if extras else (args.query or "").strip()
        if not username:
            console.print('[bold red]Error:[/bold red] Usage: `horus-intel token create <username> [--role analyst]`')
            return 1
        exp_days = getattr(args, "expires_days", 90)
        res = create_api_token(
            db.conn,
            username,
            role=str(getattr(args, "role", "analyst") or "analyst"),
            expires_days=None if exp_days == 0 else int(exp_days),
            label=str(getattr(args, "label", "") or ""),
        )
        console.print_json(data=res)
        return 0
    if subcmd == "revoke":
        tok_id = extras[0] if extras else (args.query or "").strip()
        if not tok_id:
            console.print('[bold red]Error:[/bold red] Usage: `horus-intel token revoke <token_id>`')
            return 1
        ok = revoke_api_token(db.conn, tok_id)
        console.print_json(data={"token_id": tok_id, "revoked": ok})
        return 0 if ok else 1

    console.print("[bold red]Error:[/bold red] Unknown token subcommand. Use: create, list, revoke.")
    return 1


def _handle_alert(
    cs: Any, args: argparse.Namespace, console: Console, db: Any, target_query: str
) -> int:
    from cti.alerting import dispatch_alerts, evaluate_alert_triggers, list_alert_deliveries
    from cti.database import CTIGraphDB

    subcmd = (args.target or "").strip().lower()
    graph_db = CTIGraphDB(db.conn)
    if subcmd == "history":
        rows = list_alert_deliveries(graph_db.conn, limit=args.limit)
        console.print_json(data={"deliveries": rows, "count": len(rows)})
        return 0

    hours = max(1, int(args.days) * 24) if int(args.days) > 0 else 24
    min_sev = (args.severity or "HIGH").upper()
    alerts = evaluate_alert_triggers(
        graph_db,
        hours=hours,
        min_severity=min_sev,
        stack_only=bool(getattr(args, "stack_only", False)),
        limit=args.limit,
    )
    alert_url = (
        str(getattr(args, "alert_url", "") or "").strip()
        or str(getattr(args, "url", "") or "").strip()
        or os.environ.get("HORUS_ALERT_URL", "").strip()
    )
    alert_tok = (
        str(getattr(args, "alert_token", "") or "").strip()
        or os.environ.get("HORUS_ALERT_TOKEN", "").strip()
    )
    alert_sec = (
        str(getattr(args, "alert_secret", "") or "").strip()
        or os.environ.get("HORUS_ALERT_SECRET", "").strip()
    )
    dry_flag = bool(getattr(args, "dry_run", False)) or bool(args.offline)
    if not alert_url and not dry_flag:
        console.print("[bold red]Error:[/bold red] Provide --alert-url <url> or --dry-run.")
        return 1

    res = dispatch_alerts(
        graph_db.conn,
        alerts,
        url=alert_url,
        channel_format=str(getattr(args, "alert_format", "webhook") or "webhook"),
        auth_token=alert_tok,
        signing_secret=alert_sec,
        allow_private=bool(getattr(args, "allow_private_alerts", False)),
        allow_restricted_tlp=bool(getattr(args, "allow_restricted_tlp", False)),
        dry_run=dry_flag,
    )
    console.print_json(data=res)
    return 0 if not res.get("errors") or dry_flag else 1


def _handle_db(
    cs: Any, args: argparse.Namespace, console: Console, db: Any, target_query: str
) -> int:
    subcmd = (args.target or "audit").strip().lower()
    if subcmd == "audit":
        from cti.hygiene import audit_database_hygiene

        db.conn.close()
        res = audit_database_hygiene(args.db)
        console.print_json(data=res)
        return 0
    if subcmd == "repair":
        from cti.hygiene import repair_database_hygiene

        db.conn.close()
        res = repair_database_hygiene(
            args.db,
            prune_unrecoverable_orphans=args.prune_orphans,
            compact=getattr(args, "compact", False),
        )
        console.print_json(data=res)
        return 0
    if subcmd == "compact":
        from cti.hygiene import compact_database_hygiene

        db.conn.close()
        res = compact_database_hygiene(args.db)
        console.print_json(data=res)
        return 0
    if subcmd == "prune":
        return _handle_db_prune(cs, args, console, db, target_query)
    if subcmd == "backup":
        extras = [str(x).strip() for x in (getattr(args, "extra_args", None) or []) if str(x).strip()]
        bdir_arg = extras[0] if extras else ""
        return _handle_db_backup(cs, args, console, db, bdir_arg)

    console.print("[bold red]Error:[/bold red] Unknown `db` subcommand. Use: audit, repair, compact, prune, backup.")
    return 1


def _handle_db_prune(
    cs: Any, args: argparse.Namespace, console: Console, db: Any, target_query: str
) -> int:
    from cti.retention import prune_database

    res = prune_database(
        db.conn,
        history_days=int(getattr(args, "history_days", 90) or 90),
        bulk_ioc_ttl_days=int(getattr(args, "bulk_ioc_days", 30) or 30),
        dry_run=bool(getattr(args, "dry_run", False)),
        vacuum=bool(getattr(args, "vacuum", False)),
    )
    console.print_json(data=res)
    return 0


def _handle_db_backup(
    cs: Any, args: argparse.Namespace, console: Console, db: Any, target_query: str
) -> int:
    from cti.retention import backup_database

    dest = (
        getattr(args, "backup_dir", None)
        or (Path(target_query) if target_query else None)
        or (Path(args.db).parent / "backups")
    )
    res = backup_database(
        args.db,
        dest,
        max_backups=int(getattr(args, "max_backups", 7) or 7),
    )
    console.print_json(data=res)
    return 0 if res.get("integrity_ok") else 1


def _handle_daemon(
    cs: Any, args: argparse.Namespace, console: Console, db: Any, target_query: str
) -> int:
    from cti.domains import parse_domain_list
    from cti.retention import run_daemon_loop

    sync_doms: Optional[List[str]] = None
    if args.domain and args.domain.strip().lower() != "none":
        sync_doms = parse_domain_list(args.domain)
    alert_url = (
        str(getattr(args, "alert_url", "") or "").strip()
        or os.environ.get("HORUS_ALERT_URL", "").strip()
    )
    alert_tok = (
        str(getattr(args, "alert_token", "") or "").strip()
        or os.environ.get("HORUS_ALERT_TOKEN", "").strip()
    )
    alert_sec = (
        str(getattr(args, "alert_secret", "") or "").strip()
        or os.environ.get("HORUS_ALERT_SECRET", "").strip()
    )
    db.close()
    cycles = run_daemon_loop(
        args.db,
        interval_minutes=float(getattr(args, "interval_minutes", 60.0) or 60.0),
        max_cycles=int(getattr(args, "max_cycles", 1)),
        sync_domains=sync_doms,
        offline=bool(args.offline),
        prune_history_days=int(getattr(args, "history_days", 90)),
        backup_dir=getattr(args, "backup_dir", None),
        max_backups=int(getattr(args, "max_backups", 7) or 7),
        alert_url=alert_url,
        alert_format=str(getattr(args, "alert_format", "webhook") or "webhook"),
        alert_token=alert_tok,
        alert_secret=alert_sec,
        allow_private_alerts=bool(getattr(args, "allow_private_alerts", False)),
        dry_run=bool(getattr(args, "dry_run", False)),
    )
    console.print_json(data={"cycles_completed": len(cycles), "cycles": cycles})
    return 0


def dispatch_action(
    cs: Any,
    args: argparse.Namespace,
    console: Console,
    db: Any,
) -> int:
    """Route parsed CLI arguments to the matching Horus-Intel action handler."""
    target_query = (args.target or args.query or "").strip()

    if args.seed:
        sa, sc, si = cs.seed_baseline_cloud_telemetry(db)
        console.print(
            f"[green]✓[/green] Seeded baseline telemetry: "
            f"+{sa} Advisories, +{sc} CVEs, +{si} Cloud Probe Indicators."
        )

    if args.action in ("run", "sync"):
        if args.action in ("run", "sync") and args.domain and args.domain.strip().lower() != "all":
            from cti.database import CTIGraphDB
            from cti.domains import TRUSTED_FEED_HOSTS, parse_domain_list, sync_domain_feeds

            try:
                dom_list = parse_domain_list(args.domain)
            except ValueError as exc:
                console.print(f"[bold red]Error:[/bold red] {exc}")
                return 1
            res: Dict[str, Any] = {"offline": True, "domains": dom_list}
            if not args.offline:
                graph_db = CTIGraphDB(db.conn)
                http_client = cs.CachedHttpClient(db.conn, trusted_hosts=TRUSTED_FEED_HOSTS)
                try:
                    res = sync_domain_feeds(
                        db,
                        graph_db,
                        http_client,
                        domains=dom_list,
                        force_refresh=args.refresh_feeds,
                        ttl_seconds=args.feed_ttl,
                    )
                finally:
                    http_client.close()
                if args.action == "sync":
                    console.print_json(data=res)
            if args.output and args.action == "sync":
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")
            if args.action == "sync":
                return 0
        elif args.action == "sync" and args.domain:
            from cti.database import CTIGraphDB
            from cti.domains import TRUSTED_FEED_HOSTS, parse_domain_list, sync_domain_feeds

            dom_list = parse_domain_list(args.domain)
            graph_db = CTIGraphDB(db.conn)
            http_client = cs.CachedHttpClient(db.conn, trusted_hosts=TRUSTED_FEED_HOSTS)
            try:
                res = sync_domain_feeds(
                    db,
                    graph_db,
                    http_client,
                    domains=dom_list,
                    force_refresh=args.refresh_feeds,
                    ttl_seconds=args.feed_ttl,
                )
            finally:
                http_client.close()
            console.print_json(data=res)
            if args.output:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")
            return 0
        else:
            cs._run_delta_sync_cycle(db, console, args)

    elif args.seed:
        cs._bootstrap_and_correlate_graph(db, console, run_online_collectors=False)

    if args.action == "ai-agents" and not args.offline:
        cs._sync_realtime_agentic_feeds_if_due(
            db,
            ttl_seconds=args.feed_ttl,
            force_refresh=args.refresh_feeds,
        )

    if args.action in ("run", "dashboard"):
        if args.action in ("run", "dashboard") and args.domain and args.domain.strip().lower() != "all":
            from cti.database import CTIGraphDB
            from cti.domains import (
                analyze_domain,
                parse_domain_list,
                render_domain_analysis_rich,
            )

            try:
                dom_list = parse_domain_list(args.domain)
            except ValueError as exc:
                console.print(f"[bold red]Error:[/bold red] {exc}")
                return 1
            graph_db = CTIGraphDB(db.conn)
            eff_days = 30 if args.days == 1 else args.days
            reports = []
            for dom in dom_list:
                rep = analyze_domain(
                    graph_db,
                    dom,
                    days=eff_days,
                    limit=max(1, int(args.limit)),
                    use_llm=bool(args.llm or args.llm_model),
                    llm_model=args.llm_model,
                    llm_provider=args.llm_provider,
                )
                reports.append(rep)
                render_domain_analysis_rich(rep, console)
            if args.output:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                out_obj: Any = (
                    reports[0]
                    if len(reports) == 1
                    else {"domains": dom_list, "reports": reports}
                )
                args.output.write_text(json.dumps(out_obj, indent=2, default=str), encoding="utf-8")
            return 0
        cs._bootstrap_and_correlate_graph(db, console, run_online_collectors=False)
        cs.render_dashboard(db=db, console=console, limit=args.limit)
        return 0

    if args.action in ("run", "sync"):
        return 0

    if args.action == "correlate":
        graph_db, _, _, info = cs._bootstrap_and_correlate_graph(
            db, console, run_online_collectors=False
        )
        summary = graph_db.get_graph_summary()
        console.print_json(data={"correlation_run": info["correlation"], "graph_summary": summary})
        return 0

    if args.action == "kb-sync":
        graph_db, _, _, info = cs._bootstrap_and_correlate_graph(
            db, console, run_online_collectors=False, sync_online_kb=True
        )
        console.print_json(data={"knowledge_base_sync": info["kb"], "graph_summary": graph_db.get_graph_summary()})
        return 0

    if args.action == "stats":
        graph_db, _, _, _ = cs._bootstrap_and_correlate_graph(
            db, console, run_online_collectors=False
        )
        totals = db.get_totals()
        totals["cti_graph"] = graph_db.get_graph_summary()
        console.print_json(data=totals)
        return 0

    if args.action == "db-hygiene":
        from cti.hygiene import (
            audit_database_hygiene,
            compact_database_hygiene,
            repair_database_hygiene,
        )

        db.conn.close()
        if args.repair:
            res = repair_database_hygiene(
                args.db,
                prune_unrecoverable_orphans=args.prune_orphans,
                compact=getattr(args, "compact", False),
            )
        elif getattr(args, "compact", False):
            res = compact_database_hygiene(args.db)
        else:
            res = audit_database_hygiene(args.db)
        console.print_json(data=res)
        return 0

    if args.action == "feeds-sync":
        from cti.collectors import MultiSourceCollector
        from cti.database import CTIGraphDB
        from cti.domains import TRUSTED_FEED_HOSTS, parse_domain_list, sync_domain_feeds

        graph_db = CTIGraphDB(db.conn)
        client = cs.CachedHttpClient(db.conn, trusted_hosts=TRUSTED_FEED_HOSTS)
        try:
            if args.domain:
                try:
                    dom_list = parse_domain_list(args.domain)
                except ValueError as exc:
                    console.print(f"[bold red]Error:[/bold red] {exc}")
                    return 1
                res = sync_domain_feeds(
                    db,
                    graph_db,
                    client,
                    domains=dom_list,
                    force_refresh=args.refresh_feeds,
                    ttl_seconds=args.feed_ttl,
                )
            else:
                cats = [c.strip() for c in (args.feeds or "all").split(",") if c.strip()]
                res = MultiSourceCollector(graph_db, client).sync_extended_threat_feeds(
                    categories=cats,
                    force_refresh=args.refresh_feeds,
                )
        finally:
            client.close()
        console.print_json(data=res)
        return 0

    if args.action == "taxii-poll":
        if not args.url:
            console.print("[bold red]Error:[/bold red] Specify `--url <taxii_discovery_or_api_root>` for `taxii-poll`.")
            return 1
        from cti.database import CTIGraphDB
        from cti.taxii_misp import TAXIIClient

        graph_db = CTIGraphDB(db.conn)
        client = cs.CachedHttpClient(db.conn)
        try:
            taxii = TAXIIClient(
                graph_db,
                client,
                api_key=os.environ.get("TAXII_API_KEY", ""),
                username=os.environ.get("TAXII_USERNAME", ""),
                password=os.environ.get("TAXII_PASSWORD", ""),
            )
            res = taxii.poll_collection(
                args.url,
                collection_id=args.collection_id,
                added_after=args.added_after,
                force_refresh=args.refresh_feeds,
            )
        finally:
            client.close()
        console.print_json(data=res)
        return 0

    if args.action == "misp-sync":
        from cti.database import CTIGraphDB
        from cti.taxii_misp import CIRCL_MISP_OSINT_FEED_URL, sync_misp_osint_feed

        graph_db = CTIGraphDB(db.conn)
        client = cs.CachedHttpClient(db.conn)
        try:
            res = sync_misp_osint_feed(
                graph_db,
                client,
                feed_url=args.url or CIRCL_MISP_OSINT_FEED_URL,
                force_refresh=args.refresh_feeds,
            )
        finally:
            client.close()
        console.print_json(data=res)
        return 0

    if args.action == "sbom-scan":
        scan_target = Path(target_query) if target_query else Path(".")
        from cti.database import CTIGraphDB
        from cti.supply_chain import scan_supply_chain_path

        graph_db = CTIGraphDB(db.conn)
        client = None if args.offline else cs.CachedHttpClient(db.conn)
        try:
            res = scan_supply_chain_path(
                graph_db,
                scan_target,
                http=client,
                vex_path=getattr(args, "vex", None),
                offline=bool(args.offline),
                resource_canonical_name=args.scope,
            )
        finally:
            if client is not None:
                client.close()
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")
        console.print_json(data=res)
        return 0

    if args.action == "pkg-scan":
        pkg_name = target_query
        if not pkg_name:
            console.print("[bold red]Error:[/bold red] Specify package name or manifest path for `pkg-scan`.")
            return 1
        cand_path = Path(pkg_name)
        if cand_path.exists():
            from cti.database import CTIGraphDB
            from cti.supply_chain import scan_supply_chain_path

            graph_db = CTIGraphDB(db.conn)
            client = None if args.offline else cs.CachedHttpClient(db.conn)
            try:
                res = scan_supply_chain_path(
                    graph_db,
                    cand_path,
                    http=client,
                    vex_path=getattr(args, "vex", None),
                    offline=bool(args.offline),
                    resource_canonical_name=args.scope,
                )
            finally:
                if client is not None:
                    client.close()
            console.print_json(data=res)
            return 0
        from cti.database import CTIGraphDB
        from cti.threat_feeds import scan_package_dependencies

        graph_db = CTIGraphDB(db.conn)
        client = cs.CachedHttpClient(db.conn)
        try:
            res = scan_package_dependencies(
                graph_db,
                client,
                [{"ecosystem": args.ecosystem, "name": pkg_name, "version": args.pkg_version}],
                resource_canonical_name=args.scope,
            )
        finally:
            client.close()
        console.print_json(data=res)
        return 0

    handler_map = {
        "investigate": _handle_investigate,
        "ingest": _handle_ingest,
        "cloud-scan": _handle_cloud_scan,
        "ui": _handle_ui,
        "export": _handle_export,
        "search": _handle_search,
        "ai-agents": _handle_ai_agents,
        "daily-news": _handle_daily_news,
        "cve-watch": _handle_cve_watch,
        "cve-brief": _handle_cve_brief,
        "analyze": _handle_analyze,
        "triage": _handle_triage,
        "case": _handle_case,
        "profile": _handle_profile,
        "token": _handle_token,
        "alert": _handle_alert,
        "db": _handle_db,
        "db-prune": _handle_db_prune,
        "db-backup": _handle_db_backup,
        "daemon": _handle_daemon,
    }
    handler = handler_map.get(args.action)
    if handler is not None:
        return handler(cs, args, console, db, target_query)
    return 0
