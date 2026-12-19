#!/usr/bin/env python3
"""
Horus-Intel Batch IOC & Advisory Triage Engine
==============================================
Extracts, refangs, deduplicates, and cross-matches mixed indicators and
vulnerabilities (IPv4, CIDR, URLs, domains, CVEs, GHSAs, MD5/SHA1/SHA256)
against the local Horus-Intel SQLite threat graph in a single pass—including
IP-in-CIDR containment checks against Spamhaus DROP / FireHOL netblocks and
optional YARA rule generation for high-risk matches.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union
from urllib.parse import urlparse

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from cti.cidr_index import CIDRRadixIndex, build_benign_cidr_index_from_db, build_cidr_index_from_db
from cti.database import CTIGraphDB
from cti.detections import compile_yara_for_observables
from cti.normalizer import IPV4_RE, check_warninglist, validate_cve_id

_DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "threat_intel.db"

_CIDR_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3}/(?:[0-9]|[12][0-9]|3[0-2]))\b")
_IPV6_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9:])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:/\d{1,3})?)(?![A-Za-z0-9:])")
_IPV4_EXTRACT_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})(?::\d{1,5})?\b")
_URL_EXTRACT_RE = re.compile(r"\bhttps?://[^\s<>\"'`)\]]+", re.IGNORECASE)
_DOMAIN_EXTRACT_RE = re.compile(
    r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z]{2,24})\b",
    re.IGNORECASE,
)
_CVE_EXTRACT_RE = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", re.IGNORECASE)
_GHSA_EXTRACT_RE = re.compile(
    r"\b(GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4})\b",
    re.IGNORECASE,
)
_SHA256_RE = re.compile(r"\b([A-Fa-f0-9]{64})\b")
_SHA1_RE = re.compile(r"\b([A-Fa-f0-9]{40})\b")
_MD5_RE = re.compile(r"\b([A-Fa-f0-9]{32})\b")

_VERDICT_ORDER: Dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "ALLOWLISTED": 4,
    "UNMATCHED": 5,
}

_HIGH_RISK_SOURCES = frozenset({
    "cisa-kev",
    "abusech-feodo",
    "abusech-sslbl",
    "abusech-urlhaus",
    "abusech-threatfox",
    "abusech-bazaar",
    "enisa-euvd",
    "openphish",
    "phishstats",
    "cert-pl",
    "spamhaus-drop",
    "emerging-threats",
    "tor-exit-list",
    "firehol-level1",
    "threatbook-artex",
    "threatbook-csai",
    "github-advisory",
    "ransomware-live",
})


def refang_text(text: str) -> str:
    """Normalize defanged SOC observables (`hxxp://`, `[.]`, `(.)`, `{.}`, `[:]`) into canonical form."""
    out = str(text or "")
    out = re.sub(r"\bhxxps?://", lambda m: m.group(0).lower().replace("xx", "tt"), out, flags=re.IGNORECASE)
    out = out.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".").replace("[:]", ":")
    return out


def _is_valid_ipv4(raw_ip: str, *, include_private: bool = False) -> bool:
    try:
        obj = ipaddress.ip_address(raw_ip)
    except ValueError:
        return False
    if obj.version != 4:
        return False
    if not include_private and (obj.is_private or obj.is_loopback or obj.is_link_local or obj.is_multicast or obj.is_reserved):
        return False
    return True


def extract_triage_observables(
    text_or_items: Union[str, Sequence[str]],
    *,
    include_private: bool = False,
    limit_per_type: int = 250,
) -> Dict[str, List[str]]:
    """Extract and deduplicate mixed cyber observables from freeform text or item lists."""
    raw = "\n".join(str(x) for x in text_or_items) if isinstance(text_or_items, (list, tuple, set)) else str(text_or_items or "")
    cleaned = refang_text(raw)

    cidrs: List[str] = []
    for m in _CIDR_RE.findall(cleaned):
        try:
            net = ipaddress.ip_network(m, strict=False)
            if net.version == 4 and (include_private or net.is_global):
                canon = str(net)
                if canon not in cidrs:
                    cidrs.append(canon)
        except ValueError:
            continue

    cidr_ip_bases = {c.split("/", 1)[0] for c in cidrs}

    ipv6s: List[str] = []
    for raw_v6 in _IPV6_TOKEN_RE.findall(cleaned):
        if "/" in raw_v6:
            try:
                net6 = ipaddress.ip_network(raw_v6, strict=False)
                if net6.version == 6 and (include_private or net6.is_global):
                    c6 = str(net6)
                    if c6 not in cidrs:
                        cidrs.append(c6)
            except ValueError:
                continue
        else:
            try:
                ip6 = ipaddress.ip_address(raw_v6)
                if ip6.version == 6 and (include_private or ip6.is_global):
                    s6 = str(ip6)
                    if s6 not in ipv6s:
                        ipv6s.append(s6)
            except ValueError:
                continue

    urls: List[str] = []
    domains: List[str] = []
    for m in _URL_EXTRACT_RE.findall(cleaned):
        u = m.rstrip(".,;:)\"'\u201c\u201d\u2018\u2019<>[]}")
        if not u or "{" in u or "}" in u or "<" in u or ">" in u or "%s" in u:
            continue
        try:
            parsed_u = urlparse(u)
        except ValueError:
            continue
        if u not in urls:
            urls.append(u)
        host = (parsed_u.hostname or "").lower()
        if host and not IPV4_RE.fullmatch(host) and host not in domains:
            domains.append(host)

    ips: List[str] = []
    for m in _IPV4_EXTRACT_RE.findall(cleaned):
        if m in cidr_ip_bases and f"{m}/" in cleaned:
            continue
        if _is_valid_ipv4(m, include_private=include_private) and m not in ips:
            ips.append(m)

    cves: List[str] = []
    for m in _CVE_EXTRACT_RE.findall(cleaned):
        v = validate_cve_id(m)
        cid = str(v.get("canonical_id") or m.upper()) if v.get("is_valid") else m.upper()
        if cid not in cves:
            cves.append(cid)

    ghsas: List[str] = []
    for m in _GHSA_EXTRACT_RE.findall(cleaned):
        gu = m.upper()
        if gu not in ghsas:
            ghsas.append(gu)

    hashes: List[str] = []
    occupied_spans: List[Tuple[int, int]] = []
    for pat in (_SHA256_RE, _SHA1_RE, _MD5_RE):
        for match in pat.finditer(cleaned):
            s, e = match.span()
            if any(os_ <= s and e <= oe for os_, oe in occupied_spans):
                continue
            occupied_spans.append((s, e))
            hv = match.group(1).lower()
            if hv not in hashes:
                hashes.append(hv)

    for m in _DOMAIN_EXTRACT_RE.findall(cleaned):
        dom = m.lower().rstrip(".")
        if IPV4_RE.fullmatch(dom) or dom.endswith((".py", ".json", ".csv", ".txt", ".xml", ".md", ".yaml", ".yml", ".html")):
            continue
        if dom not in domains:
            domains.append(dom)

    return {
        "ipv4": ips[:limit_per_type],
        "ipv6": ipv6s[:limit_per_type],
        "cidr": cidrs[:limit_per_type],
        "url": urls[:limit_per_type],
        "domain": domains[:limit_per_type],
        "cve": cves[:limit_per_type],
        "ghsa": ghsas[:limit_per_type],
        "hash": hashes[:limit_per_type],
    }


def _safe_json(raw: Any, default: Any) -> Any:
    if raw is None or raw == "":
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        val = json.loads(str(raw))
        return val if val is not None else default
    except (json.JSONDecodeError, TypeError, ValueError):
        return default


def _lookup_entity_candidates(
    db: CTIGraphDB,
    obs_type: str,
    value: str,
    *,
    cidr_index: Optional[CIDRRadixIndex] = None,
) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """Find best matching entity in SQLite graph, checking canonical name, host/port, aliases, and Radix CIDR containment."""
    notes: List[str] = []
    row = db.conn.execute(
        "SELECT * FROM entities WHERE LOWER(canonical_name) = LOWER(?) LIMIT 1",
        (value,),
    ).fetchone()
    if row:
        return dict(row), notes

    if obs_type in ("ipv4", "ipv6", "cidr"):
        if obs_type == "ipv4":
            row_port = db.conn.execute(
                "SELECT * FROM entities WHERE canonical_name LIKE ? ORDER BY confidence_score DESC LIMIT 1",
                (f"{value}:%",),
            ).fetchone()
            if row_port:
                notes.append(f"Matched agentic endpoint {row_port['canonical_name']}")
                return dict(row_port), notes

        eff_index = cidr_index if cidr_index is not None else build_cidr_index_from_db(db)
        best_cidr = eff_index.lookup_best(value)
        if best_cidr is not None:
            notes.append(f"IP falls inside tracked CIDR block {best_cidr['cidr']}")
            return dict(best_cidr["entity"]), notes

    elif obs_type == "ghsa":
        row_ghsa = db.conn.execute(
            "SELECT * FROM entities WHERE canonical_name LIKE ? ORDER BY confidence_score DESC LIMIT 1",
            (f"{value.upper()}:%",),
        ).fetchone()
        if row_ghsa:
            return dict(row_ghsa), notes

    elif obs_type == "domain":
        row_url = db.conn.execute(
            """
            SELECT * FROM entities
            WHERE entity_type = 'indicator'
              AND (
                LOWER(canonical_name) LIKE LOWER(?)
                OR LOWER(canonical_name) LIKE LOWER(?)
                OR LOWER(canonical_name) LIKE LOWER(?)
              )
            ORDER BY confidence_score DESC
            LIMIT 1
            """,
            (f"%://{value}/%", f"%://{value}", f"{value}:%"),
        ).fetchone()
        if row_url:
            notes.append(f"Matched indicator URL {row_url['canonical_name']}")
            return dict(row_url), notes

    return None, notes


def _classify_verdict(
    obs_type: str,
    value: str,
    entity: Optional[Dict[str, Any]],
    sources: Sequence[str],
    attrs: Dict[str, Any],
) -> Tuple[str, str]:
    wl_type = {"ipv4": "ipv4-addr", "domain": "domain-name", "url": "url"}.get(obs_type, "")
    wl_match = check_warninglist(value, wl_type) if wl_type else None
    if wl_match and entity is None:
        return "ALLOWLISTED", wl_match

    if entity is None:
        return "UNMATCHED", "Not present in local Horus-Intel graph"

    conf = float(entity.get("confidence_score") or 50.0)
    in_kev = bool(attrs.get("in_cisa_kev"))
    enisa_exploited = bool(attrs.get("enisa_exploited"))
    cvss = attrs.get("cvss_v3_score")
    try:
        cvss_f = float(cvss) if cvss is not None else None
    except (TypeError, ValueError):
        cvss_f = None

    high_risk_hits = [s for s in sources if s in _HIGH_RISK_SOURCES]
    if (
        in_kev
        or enisa_exploited
        or (cvss_f is not None and cvss_f >= 9.0)
        or attrs.get("is_malware_advisory")
        or (len(high_risk_hits) >= 2 and conf >= 75.0)
    ):
        reasons = []
        if in_kev:
            reasons.append("CISA KEV")
        if enisa_exploited:
            reasons.append("ENISA EUVD Exploited")
        if cvss_f is not None and cvss_f >= 9.0:
            reasons.append(f"CVSS {cvss_f}")
        if high_risk_hits:
            reasons.append(f"corroborated by {', '.join(high_risk_hits[:3])}")
        return "CRITICAL", "; ".join(reasons) or "Critical graph signal"

    if (
        (cvss_f is not None and cvss_f >= 7.0)
        or attrs.get("poc_available")
        or high_risk_hits
        or conf >= 70.0
    ):
        if high_risk_hits:
            return "HIGH", f"Observed in high-signal feed(s): {', '.join(high_risk_hits[:3])}"
        if cvss_f is not None:
            return "HIGH", f"High severity vulnerability (CVSS {cvss_f})"
        return "HIGH", f"Elevated confidence ({conf:.1f}/100)"

    if wl_match:
        return "LOW", f"Warninglist hit ({wl_match}) with low graph confidence"

    return "MEDIUM", f"Matched via {', '.join(sources[:3]) or 'local graph'} (conf={conf:.1f})"


def triage_observables(
    db: CTIGraphDB,
    text_or_items: Union[str, Sequence[str]],
    *,
    include_private: bool = False,
    include_yara: bool = False,
    limit_per_type: int = 250,
) -> Dict[str, Any]:
    """
    Correlate a batch of mixed observables against the Horus-Intel CTI graph
    and return a structured per-IOC verdict matrix, summary counters, and optional YARA rules.
    """
    extracted = extract_triage_observables(
        text_or_items,
        include_private=include_private,
        limit_per_type=limit_per_type,
    )

    findings: List[Dict[str, Any]] = []
    verdict_counts: Dict[str, int] = {k: 0 for k in _VERDICT_ORDER}
    flagged_ips: List[str] = []
    flagged_domains: List[str] = []
    flagged_urls: List[str] = []
    flagged_hashes: List[str] = []

    needs_cidr = bool(extracted["ipv4"] or extracted["ipv6"] or extracted["cidr"])
    cidr_index = build_cidr_index_from_db(db) if needs_cidr else None
    benign_cidr_index = build_benign_cidr_index_from_db(db) if needs_cidr else None

    from cti.pir import evaluate_pir_match, load_org_profile

    org_profile = load_org_profile(db.conn)

    work_items: Iterable[Tuple[str, str]] = (
        (otype, val)
        for otype in ("cve", "ghsa", "ipv4", "ipv6", "cidr", "url", "domain", "hash")
        for val in extracted[otype]
    )

    for obs_type, val in work_items:
        ent, lookup_notes = _lookup_entity_candidates(
            db, obs_type, val, cidr_index=cidr_index
        )
        if ent is not None:
            eid = ent["id"]
            src_rows = db.conn.execute(
                "SELECT DISTINCT source_id FROM entity_observations WHERE entity_id = ?",
                (eid,),
            ).fetchall()
            sources = [str(r["source_id"]) for r in src_rows]
            rel_rows = db.conn.execute(
                """
                SELECT r.relationship_type, r.epistemic_status,
                       CASE WHEN r.source_id = ? THEN et.canonical_name ELSE es.canonical_name END AS neighbor_name,
                       CASE WHEN r.source_id = ? THEN et.entity_type ELSE es.entity_type END AS neighbor_type
                FROM relationships r
                JOIN entities es ON r.source_id = es.id
                JOIN entities et ON r.target_id = et.id
                WHERE r.source_id = ? OR r.target_id = ?
                ORDER BY r.confidence_score DESC
                LIMIT 8
                """,
                (eid, eid, eid, eid),
            ).fetchall()
            neighbors = [
                {
                    "relationship": str(rr["relationship_type"]),
                    "epistemic_status": str(rr["epistemic_status"]),
                    "entity": str(rr["neighbor_name"]),
                    "entity_type": str(rr["neighbor_type"]),
                }
                for rr in rel_rows
            ]
            attrs = _safe_json(ent.get("attributes_json"), {})
            verdict, rationale = _classify_verdict(obs_type, val, ent, sources, attrs)
            if lookup_notes:
                rationale = f"{rationale} ({'; '.join(lookup_notes)})"
            domains = attrs.get("intel_domains") if isinstance(attrs.get("intel_domains"), list) else []
            confidence = round(float(ent.get("confidence_score") or 50.0), 1)
            matched_entity = ent.get("canonical_name")
        else:
            sources = []
            neighbors = []
            domains = []
            confidence = 0.0
            matched_entity = None
            verdict, rationale = _classify_verdict(obs_type, val, None, [], {})

        benign_ctx: Optional[Dict[str, Any]] = None
        if benign_cidr_index is not None and obs_type in ("ipv4", "ipv6", "cidr"):
            b_hit = benign_cidr_index.lookup_best(val)
            if b_hit:
                b_ent = b_hit.get("entity") or {}
                b_attrs = _safe_json(b_ent.get("attributes_json"), {})
                provider = str(b_attrs.get("provider") or "Cloud/CDN").strip()
                service = str(b_attrs.get("service") or "").strip()
                wl_name = str(b_attrs.get("warninglist") or "").strip()
                benign_ctx = {
                    "cidr": b_hit["cidr"],
                    "provider": provider,
                    "service": service,
                    "warninglist": wl_name,
                }
                if ent is None and verdict == "UNMATCHED":
                    verdict = "ALLOWLISTED"
                    rationale = f"Official provider / warninglist CIDR: {provider} ({b_hit['cidr']})"
                elif ent is not None:
                    rationale = f"{rationale} [Shared Provider Range: {provider} ({b_hit['cidr']})]"

        verdict_counts[verdict] = verdict_counts.get(verdict, 0) + 1
        if verdict in ("CRITICAL", "HIGH"):
            if obs_type == "ipv4" and val not in flagged_ips:
                flagged_ips.append(val)
            elif obs_type == "domain" and val not in flagged_domains:
                flagged_domains.append(val)
            elif obs_type == "url" and val not in flagged_urls:
                flagged_urls.append(val)
            elif obs_type == "hash" and val not in flagged_hashes:
                flagged_hashes.append(val)

        finding_obj: Dict[str, Any] = {
            "observable": val,
            "type": obs_type,
            "verdict": verdict,
            "rationale": rationale,
            "matched_entity": matched_entity,
            "confidence": confidence,
            "sources": sources,
            "intel_domains": domains,
            "neighbors": neighbors,
        }
        if benign_ctx is not None:
            finding_obj["benign_provider_context"] = benign_ctx
        if org_profile:
            pm = evaluate_pir_match(
                org_profile,
                text=" ".join(
                    [
                        val,
                        str(matched_entity or ""),
                        str(ent.get("description") or "") if ent else "",
                        " ".join(n.get("entity", "") for n in neighbors),
                    ]
                ),
                domains=[val] if obs_type == "domain" else [],
                asns=[n.get("entity", "") for n in neighbors],
            )
            if pm["matched"]:
                finding_obj["stack_impact"] = pm
                finding_obj["rationale"] = f"{rationale} [IMPACTS YOUR STACK: {', '.join(pm['matched_terms'][:3])}]"
                if verdict == "MEDIUM":
                    verdict_counts["MEDIUM"] = max(0, verdict_counts["MEDIUM"] - 1)
                    verdict = "HIGH"
                    finding_obj["verdict"] = "HIGH"
                    verdict_counts["HIGH"] = verdict_counts.get("HIGH", 0) + 1

        findings.append(finding_obj)

    findings.sort(key=lambda item: (_VERDICT_ORDER.get(item["verdict"], 9), -float(item["confidence"]), item["observable"]))

    result: Dict[str, Any] = {
        "total_extracted": len(findings),
        "extracted_counts": {k: len(v) for k, v in extracted.items()},
        "verdict_counts": verdict_counts,
        "findings": findings,
    }
    if include_yara:
        result["yara_rule"] = compile_yara_for_observables(
            "Batch_Triage_Match",
            ips=flagged_ips,
            domains=flagged_domains,
            urls=flagged_urls,
            hashes=flagged_hashes,
            tags=["horus-intel", "batch-triage"],
        )
    return result


def render_triage_report_rich(report: Dict[str, Any], console: Console) -> None:
    """Render a compact Rich summary table for batch IOC triage results."""
    vc = report.get("verdict_counts") or {}
    console.print(
        Panel.fit(
            f"[bold cyan]Horus-Intel Batch IOC Triage[/bold cyan]\n"
            f"Total Observables: [bold]{report.get('total_extracted', 0)}[/bold]  |  "
            f"[red]CRITICAL: {vc.get('CRITICAL', 0)}[/red]  "
            f"[yellow]HIGH: {vc.get('HIGH', 0)}[/yellow]  "
            f"[cyan]MEDIUM: {vc.get('MEDIUM', 0)}[/cyan]  "
            f"[dim]ALLOWLISTED: {vc.get('ALLOWLISTED', 0)}[/dim]  "
            f"[dim]UNMATCHED: {vc.get('UNMATCHED', 0)}[/dim]",
            border_style="cyan",
        )
    )
    tbl = Table(box=box.ROUNDED, header_style="bold cyan", expand=True)
    tbl.add_column("Verdict", no_wrap=True)
    tbl.add_column("Type", no_wrap=True)
    tbl.add_column("Observable", style="bold white", overflow="fold")
    tbl.add_column("Conf", justify="right", no_wrap=True)
    tbl.add_column("Sources / Rationale", overflow="fold", ratio=2)

    style_map = {
        "CRITICAL": "bold red",
        "HIGH": "bold yellow",
        "MEDIUM": "cyan",
        "LOW": "dim",
        "ALLOWLISTED": "green",
        "UNMATCHED": "dim",
    }
    for item in report.get("findings") or []:
        v = item["verdict"]
        tbl.add_row(
            f"[{style_map.get(v, 'white')}]{v}[/{style_map.get(v, 'white')}]",
            item["type"],
            item["observable"],
            f"{item['confidence']:.1f}" if item["confidence"] else "-",
            item["rationale"],
        )
    console.print(tbl)
    if report.get("yara_rule"):
        console.print(Panel(report["yara_rule"], title="Compiled YARA Rule", border_style="magenta"))


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="horus-intel-triage",
        description="Batch IOC triage against the local Horus-Intel graph",
    )
    parser.add_argument("target", nargs="?", help="Input IOC file path or inline observable string (or pipe stdin)")
    parser.add_argument("--db", type=Path, default=_DEFAULT_DB_PATH, help="Path to Horus-Intel SQLite DB")
    parser.add_argument("--include-private", action="store_true", help="Include RFC1918/private IPv4 ranges")
    parser.add_argument("--yara", action="store_true", help="Compile a YARA rule for CRITICAL/HIGH matches")
    parser.add_argument("--json", action="store_true", help="Print structured JSON output")
    args = parser.parse_args(argv)

    if args.target:
        p = Path(args.target)
        raw_text = p.read_text(encoding="utf-8", errors="ignore") if p.exists() and p.is_file() else args.target
    elif not sys.stdin.isatty():
        raw_text = sys.stdin.read()
    else:
        parser.error("Provide a file path, observable text argument, or stdin stream.")
        return 2

    db = CTIGraphDB.open_readonly(args.db)
    try:
        report = triage_observables(
            db,
            raw_text,
            include_private=args.include_private,
            include_yara=args.yara,
        )
    finally:
        db.conn.close()

    console = Console()
    if args.json:
        console.print_json(data=report)
    else:
        render_triage_report_rich(report, console)
    return 0


if __name__ == "__main__":
    sys.exit(main())
