"""
Interactive Browser Investigation Workspace & Standalone HTML Dossier Exporter
==============================================================================
Zero-dependency, air-gap-safe interactive visualization and analyst workspace:
  - HTML5 Canvas force-directed graph explorer with Zoom / Pan / Drag / Physics
  - Epistemic Tier & Cloud Provider (AWS / Azure / GCP / STIX) filtering
  - Temporal Time-Scrubber (`as_of` playback of active vs. expired/future edges)
  - 4-Tab Analyst Panel:
      1. Node & Edge Evidence Inspector (4D Confidence, Admiralty, Provenance)
      2. 15-Section Investigation Dossier
      3. Multi-Cloud Identity Attack-Path Visualizer
      4. Compiled Detection-as-Code (Sigma, Sentinel KQL, AWS Athena, GCP Logs)
  - Supports both a local `127.0.0.1` HTTP workspace server (`ui` CLI command)
    and self-contained single-file HTML export (`investigate --html <path>`).
"""

from __future__ import annotations

import datetime as dt
import hmac
import html
import ipaddress
import json
import requests
import os
import secrets
import sqlite3
import threading
import webbrowser
from collections import deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Deque, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qs, urlparse

from cti.alerting import has_alert_tables, list_alert_deliveries
from cti.auth import (
    TokenBucketRateLimiter,
    extract_rate_limit_client_ip,
    has_active_db_tokens,
    resolve_proxy_sso_identity,
    verify_api_token,
)
from cti.detections import compile_detections
from cti.governance import extract_entity_governance
from cti.models import export_stix21_bundle
from cti.scoring import compute_relationship_freshness
from cti.search_index import has_fts5_index
from cti.temporal import (
    evaluate_relationship_validity_at_reference_time,
    parse_as_of_timestamp,
)

MAX_REQUEST_BODY_BYTES = 10 * 1024 * 1024  # 10 MiB hard cap against memory DoS
MAX_GRAPH_HOPS = 4
MAX_INVESTIGATION_DEPTH = 6
TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"

_ROLE_HIERARCHY: Dict[str, FrozenSet[str]] = {
    "viewer": frozenset({"read"}),
    "analyst": frozenset({"read", "enrich", "llm"}),
    "ingestor": frozenset({"read", "ingest"}),
    "admin": frozenset({"read", "enrich", "ingest", "llm", "audit"}),
}

_RESTRICTED_ROLES: FrozenSet[str] = frozenset({"viewer", "ingestor"})
_RESTRICTED_TLP_LEVELS: FrozenSet[str] = frozenset({"TLP:RED", "TLP:AMBER+STRICT"})


def _safe_evidence_grade(raw: Any, default: int = 3) -> int:
    """Coerce `evidence_grade` to a bounded integer in [1, 5] to prevent XSS/type injection."""
    try:
        val = int(raw)
    except (TypeError, ValueError):
        return default
    return max(1, min(5, val))


def _is_restricted_governance(obj: Optional[Dict[str, Any]], tags: Sequence[str] = ()) -> bool:
    """Return True if an entity/case/alert carries TLP:RED, TLP:AMBER+STRICT, or PAP:RED."""
    gov = extract_entity_governance(obj, tags=tags)
    return gov["tlp"] in _RESTRICTED_TLP_LEVELS or gov["pap"] == "PAP:RED"


def _collect_entity_obs_tags(conn: sqlite3.Connection, entity_ids: Sequence[str]) -> Dict[str, List[str]]:
    """Fetch observation tags for a batch of entity IDs for TLP/PAP enforcement."""
    out: Dict[str, List[str]] = {}
    clean_ids = [str(eid) for eid in entity_ids if eid]
    if not clean_ids:
        return out
    for i in range(0, len(clean_ids), 400):
        chunk = clean_ids[i : i + 400]
        ph = ",".join("?" for _ in chunk)
        try:
            rows = conn.execute(
                f"SELECT entity_id, tags_json FROM entity_observations WHERE entity_id IN ({ph})",
                chunk,
            ).fetchall()
        except sqlite3.Error:
            continue
        for r in rows:
            raw_tj = r["tags_json"]
            if not raw_tj:
                continue
            try:
                parsed_tj = json.loads(raw_tj)
                if isinstance(parsed_tj, list):
                    out.setdefault(str(r["entity_id"]), []).extend(str(t) for t in parsed_tj if t)
            except (json.JSONDecodeError, TypeError, ValueError):
                continue
    return out


def _filter_graph_payload_for_role(
    db: Any, graph: Dict[str, Any], role: str
) -> Dict[str, Any]:
    """Strip TLP:RED, TLP:AMBER+STRICT, and PAP:RED nodes/edges for low-privilege roles."""
    if role not in _RESTRICTED_ROLES:
        return graph
    nodes = list(graph.get("nodes") or [])
    obs_tags = _collect_entity_obs_tags(db.conn, [str(n.get("id") or "") for n in nodes])
    allowed_nodes: List[Dict[str, Any]] = []
    allowed_ids: Set[str] = set()
    for n in nodes:
        nid = str(n.get("id") or "")
        if _is_restricted_governance(n, tags=obs_tags.get(nid, ())):
            continue
        allowed_nodes.append(n)
        allowed_ids.add(nid)
    allowed_edges = [
        e
        for e in (graph.get("edges") or [])
        if str(e.get("source") or "") in allowed_ids and str(e.get("target") or "") in allowed_ids
    ]
    out = dict(graph)
    out["nodes"] = allowed_nodes
    out["edges"] = allowed_edges
    stats = dict(graph.get("stats") or {})
    stats["node_count"] = len(allowed_nodes)
    stats["edge_count"] = len(allowed_edges)
    out["stats"] = stats
    return out


def _redact_alert_destination(dest: str) -> str:
    """Strip credentials, query tokens, and fragments from webhook destination URLs."""
    raw = str(dest or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw)
    if not parsed.scheme or not parsed.hostname:
        return raw
    host = parsed.hostname
    port_part = f":{parsed.port}" if parsed.port else ""
    path_part = parsed.path or ""
    return f"{parsed.scheme}://{host}{port_part}{path_part}"


def _escape_sqlite_like(raw: str) -> str:
    """Escape SQLite LIKE wildcards (`\\`, `%`, `_`) for literal substring search."""
    return str(raw or "").replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _node_provider_group(ent: Dict[str, Any]) -> str:
    prov = str(ent.get("provider") or "").strip().lower()
    if prov in ("aws", "azure", "gcp", "kubernetes"):
        return prov
    cname = str(ent.get("canonical_name") or "").lower()
    if cname.startswith("arn:aws:"):
        return "aws"
    if ".gserviceaccount.com" in cname or cname.startswith("projects/") or cname.startswith("organizations/"):
        return "gcp"
    if cname.startswith("k8s://"):
        return "kubernetes"
    return "stix"


def _extract_entity_domains(
    ent: Dict[str, Any], attrs: Dict[str, Any]
) -> Tuple[Optional[str], List[str]]:
    """Extract normalized `(primary_domain, intel_domains)` for a graph node."""
    doms: List[str] = []
    raw_list = attrs.get("intel_domains")
    if isinstance(raw_list, (list, tuple)):
        for item in raw_list:
            d = str(item or "").strip().lower()
            if d and d not in doms:
                doms.append(d)
    primary = str(ent.get("primary_domain") or attrs.get("primary_domain") or "").strip().lower() or None
    if primary and primary not in doms:
        doms.insert(0, primary)
    if not doms:
        from cti.domains import classify_intel_domains

        doms = classify_intel_domains(
            text=f"{ent.get('canonical_name') or ''} {ent.get('description') or ''} {attrs.get('url') or ''}",
            source_id=str(ent.get("source_id") or ""),
            entity_type=str(ent.get("entity_type") or ""),
            sub_type=str(ent.get("entity_subtype") or ent.get("sub_type") or ""),
            attributes=attrs,
        )
    if not primary and doms:
        primary = doms[0]
    return primary, doms


def _normalize_domain_filter(domains: Optional[Sequence[str]]) -> Set[str]:
    if not domains:
        return set()
    from cti.domains import parse_domain_list

    out: Set[str] = set()
    for d in domains:
        text = str(d or "").strip()
        if not text or text.lower() == "all":
            continue
        out.update(parse_domain_list(text))
    return out


def build_graph_payload(
    db: Any,
    *,
    query: Optional[str] = None,
    center_id: Optional[str] = None,
    hops: int = 2,
    limit: int = 120,
    as_of: Optional[str] = None,
    providers: Optional[Sequence[str]] = None,
    epistemic_tiers: Optional[Sequence[str]] = None,
    domains: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """
    Build a structured graph payload (nodes, edges, timeline bounds, summary)
    for interactive canvas visualization and temporal playback.
    """
    as_of_dt = parse_as_of_timestamp(as_of) if as_of else None
    ref_dt = as_of_dt or dt.datetime.now(dt.timezone.utc)
    provider_filter = {p.strip().lower() for p in providers} if providers else None
    tier_filter = {t.strip().upper() for t in epistemic_tiers} if epistemic_tiers else None
    domain_filter = _normalize_domain_filter(domains)

    target_ent: Optional[Dict[str, Any]] = None
    if center_id:
        target_ent = db.find_entity(center_id)
    elif query and query.strip():
        target_ent = db.find_entity(query.strip())

    # Select seed node set
    selected_ids: Set[str] = set()
    if target_ent:
        selected_ids.add(target_ent["id"])
        frontier: Set[str] = {target_ent["id"]}
        for _ in range(max(1, min(hops, 3))):
            if not frontier or len(selected_ids) >= limit:
                break
            next_frontier: Set[str] = set()
            placeholders = ",".join("?" for _ in frontier)
            f_list = list(frontier)
            rows = db.conn.execute(
                f"""
                SELECT source_id, target_id FROM relationships
                WHERE source_id IN ({placeholders}) OR target_id IN ({placeholders})
                ORDER BY confidence_score DESC
                LIMIT ?
                """,
                f_list + f_list + [limit * 3],
            ).fetchall()
            for r in rows:
                for nid in (r["source_id"], r["target_id"]):
                    if nid not in selected_ids and len(selected_ids) < limit:
                        selected_ids.add(nid)
                        next_frontier.add(nid)
            frontier = next_frontier
    elif domain_filter:
        d_list = sorted(domain_filter)
        d_ph = ",".join("?" for _ in d_list)
        d_like_clauses = " OR ".join("LOWER(COALESCE(attributes_json,'')) LIKE ?" for _ in d_list)
        d_like_params = [f'%"{d}"%' for d in d_list]
        top_rows = db.conn.execute(
            f"""
            SELECT id FROM entities
            WHERE entity_type != 'report'
              AND (
                LOWER(COALESCE(json_extract(attributes_json, '$.primary_domain'), '')) IN ({d_ph})
                OR ({d_like_clauses})
              )
            ORDER BY
                CASE WHEN entity_type IN ('threat-actor', 'cloud-principal', 'vulnerability') THEN 0 ELSE 1 END,
                confidence_score DESC,
                last_seen_at DESC
            LIMIT ?
            """,
            d_list + d_like_params + [max(min(limit, 120), 80)],
        ).fetchall()
        selected_ids = {r["id"] for r in top_rows}
        if not selected_ids:
            fallback_rows = db.conn.execute(
                """
                SELECT id FROM entities
                WHERE entity_type != 'report'
                ORDER BY confidence_score DESC, last_seen_at DESC
                LIMIT ?
                """,
                (max(limit * 3, 250),),
            ).fetchall()
            selected_ids = {r["id"] for r in fallback_rows}
    else:
        top_rows = db.conn.execute(
            """
            SELECT id FROM entities
            WHERE entity_type != 'report'
            ORDER BY
                CASE WHEN entity_type IN ('threat-actor', 'cloud-principal', 'vulnerability') THEN 0 ELSE 1 END,
                confidence_score DESC,
                last_seen_at DESC
            LIMIT ?
            """,
            (min(limit, 80),),
        ).fetchall()
        selected_ids = {r["id"] for r in top_rows}

    if not selected_ids:
        return {
            "nodes": [],
            "edges": [],
            "center_id": None,
            "domains": sorted(domain_filter),
            "domain_counts": {},
            "as_of": as_of_dt.strftime("%Y-%m-%dT%H:%M:%SZ") if as_of_dt else None,
            "timeline": {"min_ts": None, "max_ts": None},
            "stats": {"node_count": 0, "edge_count": 0},
        }

    placeholders = ",".join("?" for _ in selected_ids)
    id_list = list(selected_ids)
    ent_rows = db.conn.execute(
        f"SELECT * FROM entities WHERE id IN ({placeholders})",
        id_list,
    ).fetchall()

    nodes: List[Dict[str, Any]] = []
    included_node_ids: Set[str] = set()
    timestamps: List[str] = []
    domain_counts: Dict[str, int] = {}

    for r in ent_rows:
        ent = dict(r)
        prov = _node_provider_group(ent)
        if provider_filter and prov not in provider_filter:
            continue
        attrs = {}
        try:
            attrs = json.loads(ent.get("attributes_json") or "{}")
        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError):
            attrs = {}
        is_center = bool(target_ent and ent["id"] == target_ent["id"])
        primary_dom, intel_doms = _extract_entity_domains(ent, attrs)
        if domain_filter and not is_center:
            ent_dom_set = set(intel_doms)
            if primary_dom:
                ent_dom_set.add(primary_dom)
            if not (ent_dom_set & domain_filter):
                continue

        breakdown = {}
        try:
            breakdown = json.loads(ent.get("score_breakdown_json") or "{}")
        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError):
            breakdown = {}

        for ts_key in ("first_seen_at", "last_seen_at", "first_observed_at", "last_observed_at"):
            val = ent.get(ts_key)
            if val and isinstance(val, str) and len(val) >= 10:
                timestamps.append(val)

        for d in intel_doms:
            domain_counts[d] = domain_counts.get(d, 0) + 1

        included_node_ids.add(ent["id"])
        nodes.append(
            {
                "id": ent["id"],
                "label": ent.get("display_name") or ent["canonical_name"],
                "canonical_name": ent["canonical_name"],
                "entity_type": ent["entity_type"],
                "sub_type": ent.get("entity_subtype") or ent.get("sub_type") or "",
                "provider": prov,
                "primary_domain": primary_dom,
                "intel_domains": intel_doms,
                "confidence_score": round(float(ent.get("confidence_score") or 50.0), 1),
                "freshness_score": round(float(ent.get("freshness_score") or 1.0), 2),
                "description": ent.get("description") or "",
                "first_seen_at": ent.get("first_seen_at"),
                "last_seen_at": ent.get("last_seen_at"),
                "source_reliability": ent.get("source_reliability") or "UNKNOWN",
                "attributes": attrs,
                "score_breakdown": breakdown,
                "is_center": bool(target_ent and ent["id"] == target_ent["id"]),
            }
        )

    edges: List[Dict[str, Any]] = []
    if included_node_ids:
        n_ph = ",".join("?" for _ in included_node_ids)
        n_list = list(included_node_ids)
        rel_rows = db.conn.execute(
            f"""
            SELECT * FROM relationships
            WHERE source_id IN ({n_ph}) AND target_id IN ({n_ph})
            ORDER BY confidence_score DESC
            LIMIT ?
            """,
            n_list + n_list + [limit * 4],
        ).fetchall()

        rel_ids = [r["id"] for r in rel_rows]
        ev_by_rel: Dict[str, List[Dict[str, Any]]] = {}
        if rel_ids:
            r_ph = ",".join("?" for _ in rel_ids)
            ev_rows = db.conn.execute(
                f"""
                SELECT re.*, s.name AS source_name, s.admiralty_reliability AS admiralty_rating
                FROM relationship_evidence re
                LEFT JOIN sources s ON s.id = re.source_id
                WHERE re.relationship_id IN ({r_ph})
                ORDER BY re.evidence_grade DESC, re.collected_at DESC
                """,
                rel_ids,
            ).fetchall()
            for ev in ev_rows:
                evd = dict(ev)
                for tk in ("observed_at", "published_at", "collected_at"):
                    if evd.get(tk):
                        timestamps.append(str(evd[tk]))
                ev_by_rel.setdefault(evd["relationship_id"], []).append(
                    {
                        "source_id": evd.get("source_id"),
                        "source_name": evd.get("source_name") or evd.get("source_id"),
                        "admiralty_rating": evd.get("admiralty_rating") or "B",
                        "epistemic_claim": evd.get("epistemic_claim") or "REPORTED",
                        "evidence_grade": _safe_evidence_grade(evd.get("evidence_grade"), default=3),
                        "snippet": evd.get("evidence_snippet") or "",
                        "observed_at": evd.get("observed_at"),
                        "published_at": evd.get("published_at"),
                        "collected_at": evd.get("collected_at"),
                    }
                )

        for r in rel_rows:
            rel = dict(r)
            tier = str(rel.get("epistemic_status") or "REPORTED").upper()
            if tier_filter and tier not in tier_filter:
                continue

            intervals = db.get_relationship_validity_intervals(rel["id"])
            temporal_status = "ACTIVE"
            if as_of_dt:
                val_eval = evaluate_relationship_validity_at_reference_time(
                    intervals, as_of_dt
                )
                vstate = str(val_eval.get("status") or "")
                if vstate in ("EXPIRED", "NOT_YET_VALID", "INVALID_AT_REFERENCE_TIME", "INVALID_AT_AS_OF"):
                    if val_eval.get("future_intervals") and not val_eval.get("expired_intervals"):
                        temporal_status = "FUTURE_AT_AS_OF"
                    else:
                        temporal_status = "INACTIVE_AT_AS_OF"
                elif vstate in ("UNKNOWN", "UNKNOWN_TEMPORAL_VALIDITY"):
                    # Check basic observed_at ordering if no explicit validity interval exists
                    obs = rel.get("first_observed_at") or rel.get("last_observed_at") or rel.get("created_at")
                    obs_dt = parse_as_of_timestamp(obs) if obs else None
                    if obs_dt and obs_dt > as_of_dt:
                        temporal_status = "FUTURE_AT_AS_OF"
                    else:
                        temporal_status = "UNKNOWN_VALIDITY"

            fresh_info = compute_relationship_freshness(rel, reference_time=ref_dt)
            edges.append(
                {
                    "id": rel["id"],
                    "source": rel["source_id"],
                    "target": rel["target_id"],
                    "relationship_type": rel["relationship_type"],
                    "epistemic_status": tier,
                    "confidence": round(float(rel.get("confidence_score") or 50.0), 1),
                    "freshness": fresh_info.get("measured_freshness_score"),
                    "freshness_status": fresh_info.get("status"),
                    "temporal_status": temporal_status,
                    "needs_review": bool(rel.get("needs_review")),
                    "first_observed_at": rel.get("first_observed_at"),
                    "last_observed_at": rel.get("last_observed_at"),
                    "validity_intervals": intervals,
                    "evidence": ev_by_rel.get(rel["id"], [])[:6],
                }
            )

    clean_ts = sorted({t[:19] + "Z" if len(t) >= 19 and not t.endswith("Z") else t for t in timestamps if t})
    return {
        "nodes": nodes,
        "edges": edges,
        "center_id": target_ent["id"] if target_ent else None,
        "domains": sorted(domain_filter),
        "domain_counts": domain_counts,
        "as_of": as_of_dt.strftime("%Y-%m-%dT%H:%M:%SZ") if as_of_dt else None,
        "timeline": {
            "min_ts": clean_ts[0] if clean_ts else None,
            "max_ts": clean_ts[-1] if clean_ts else None,
        },
        "stats": {
            "node_count": len(nodes),
            "edge_count": len(edges),
        },
    }


_WORKSPACE_TEMPLATE_PATH = Path(__file__).resolve().parent / "templates" / "workspace.html"


def render_interactive_html(
    graph_payload: Dict[str, Any],
    *,
    assessment: Optional[Dict[str, Any]] = None,
    detections: Optional[Dict[str, Any]] = None,
    live_server: bool = False,
    writable: bool = False,
    catalog_entities: Optional[List[Dict[str, Any]]] = None,
    csrf_token: Optional[str] = None,
    auth_required: bool = False,
    csp_nonce: Optional[str] = None,
) -> str:
    """
    Generate a zero-dependency, self-contained interactive CloudSentinel web workspace.
    Works completely offline/air-gapped whether served by `CloudSentinelUIServer` or
    saved as a standalone `.html` investigation deliverable.
    """
    bootstrap_json = json.dumps(
        {
            "graph": graph_payload,
            "assessment": assessment,
            "detections": detections,
            "live_server": live_server,
            "writable": writable,
            "catalog": catalog_entities or [],
            "csrf_token": csrf_token or "",
            "auth_required": bool(auth_required),
        },
        default=str,
    ).replace("</", "<\\/")

    title_target = ""
    if assessment and assessment.get("2_entity_profile"):
        title_target = f" — {html.escape(str(assessment['2_entity_profile'].get('canonical_name', '')))}"

    nonce_attr = f' nonce="{html.escape(csp_nonce)}"' if csp_nonce else ""
    template = _WORKSPACE_TEMPLATE_PATH.read_text(encoding="utf-8")
    return (
        template.replace("__TITLE_TARGET__", title_target)
        .replace("__CSP_NONCE__", nonce_attr)
        .replace("__BOOTSTRAP_JSON__", bootstrap_json)
    )


class CloudSentinelUIServer:
    """Hardened, thread-safe local HTTP & TAXII 2.1 server backing the Horus-Intel workspace."""

    @staticmethod
    def _is_loopback_bind_host(host: str) -> bool:
        clean_h = str(host or "").strip().lower().strip("[]")
        if clean_h in ("localhost", "127.0.0.1", "::1"):
            return True
        try:
            return ipaddress.ip_address(clean_h).is_loopback
        except ValueError:
            return False

    def __init__(
        self,
        db_path: Path,
        *,
        host: str = "127.0.0.1",
        port: int = 8765,
        initial_target: Optional[str] = None,
        initial_as_of: Optional[str] = None,
        initial_domains: Optional[Sequence[str]] = None,
        allow_writable: bool = False,
        api_token: Optional[str] = None,
        role_tokens: Optional[Dict[str, str]] = None,
        allowed_hosts: Optional[Sequence[str]] = None,
        max_body_bytes: int = MAX_REQUEST_BODY_BYTES,
        trusted_proxy_auth: Optional[bool] = None,
        trusted_proxies: Optional[Sequence[str]] = None,
        rate_limit_rpm: Optional[int] = None,
        audit_log_path: Optional[Path] = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.host = host
        self.port = port
        self.initial_target = initial_target
        self.initial_as_of = initial_as_of
        self.initial_domains = list(initial_domains) if initial_domains else None
        self.allow_writable = allow_writable
        self.max_body_bytes = max(1024, int(max_body_bytes))
        self.csrf_token = secrets.token_urlsafe(24)

        env_proxy_flag = os.environ.get("HORUS_TRUST_PROXY_AUTH", "").strip().lower() in (
            "1",
            "true",
            "yes",
        )
        self.trusted_proxy_auth = (
            bool(trusted_proxy_auth) if trusted_proxy_auth is not None else env_proxy_flag
        )
        if trusted_proxies is not None:
            self.trusted_proxies: Tuple[str, ...] = tuple(
                str(p).strip() for p in trusted_proxies if str(p or "").strip()
            )
        else:
            raw_tp = os.environ.get("HORUS_TRUSTED_PROXIES", "127.0.0.1,::1").strip()
            self.trusted_proxies = tuple(
                p.strip() for p in raw_tp.split(",") if p.strip()
            ) or ("127.0.0.1", "::1")

        is_loopback_bind = self._is_loopback_bind_host(self.host)

        env_tok = os.environ.get("HORUS_API_TOKEN", "").strip()
        eff_admin_tok = (api_token if api_token is not None else env_tok).strip()
        self.role_tokens: Dict[str, str] = {}
        if eff_admin_tok:
            self.role_tokens[eff_admin_tok] = "admin"
        for tok, role in (role_tokens or {}).items():
            clean_t = str(tok or "").strip()
            clean_r = str(role or "viewer").strip().lower()
            if clean_t and clean_r in _ROLE_HIERARCHY:
                self.role_tokens[clean_t] = clean_r

        db_has_tok = False
        if self.db_path.exists():
            tok_conn = None
            try:
                tok_conn = sqlite3.connect(str(self.db_path), timeout=2.0)
                db_has_tok = has_active_db_tokens(tok_conn)
            except sqlite3.Error:
                db_has_tok = False
            finally:
                if tok_conn is not None:
                    tok_conn.close()

        if not is_loopback_bind and not (self.role_tokens or db_has_tok or self.trusted_proxy_auth):
            raise ValueError(
                f"Refusing insecure non-loopback bind on '{self.host}' without authentication. "
                "Configure HORUS_API_TOKEN, DB API tokens (`horus-intel auth create`), or --trust-proxy-auth."
            )

        raw_rpm_env = os.environ.get("HORUS_RATE_LIMIT_RPM", "").strip()
        if rate_limit_rpm is not None:
            eff_rpm = max(0, int(rate_limit_rpm))
        elif raw_rpm_env:
            try:
                eff_rpm = max(0, int(raw_rpm_env))
            except ValueError:
                eff_rpm = 0 if is_loopback_bind else 120
        else:
            eff_rpm = 0 if is_loopback_bind else 120
        self.rate_limit_rpm = eff_rpm
        self.rate_limiter = TokenBucketRateLimiter(eff_rpm)

        base_hosts = {"127.0.0.1", "localhost", "::1", host.strip().lower().strip("[]")}
        raw_env_hosts = os.environ.get("HORUS_ALLOWED_HOSTS", "").strip()
        env_hosts = [h.strip() for h in raw_env_hosts.split(",") if h.strip()] if raw_env_hosts else []
        for h_item in (*(allowed_hosts or ()), *env_hosts):
            clean_h = str(h_item or "").strip().lower().split(":", 1)[0].strip("[]")
            if clean_h:
                base_hosts.add(clean_h)
        self.allowed_hosts: FrozenSet[str] = frozenset(h for h in base_hosts if h)

        raw_audit_p = os.environ.get("HORUS_AUDIT_LOG_PATH", "").strip()
        self.audit_log_path: Optional[Path] = (
            Path(audit_log_path) if audit_log_path is not None else (Path(raw_audit_p) if raw_audit_p else None)
        )

        self._write_lock = threading.RLock()
        self._audit_lock = threading.Lock()
        self._metrics_lock = threading.Lock()
        self.metrics: Dict[str, int] = {
            "requests_total": 0,
            "status_401": 0,
            "status_403": 0,
            "status_429": 0,
        }
        self.audit_events: Deque[Dict[str, Any]] = deque(maxlen=500)
        self._httpd: Optional[ThreadingHTTPServer] = None

    def _record_audit(
        self,
        *,
        method: str,
        path: str,
        status: int,
        role: str,
        actor: str = "",
        client_ip: str = "127.0.0.1",
        detail: str = "",
    ) -> None:
        eff_actor = actor or role
        entry = {
            "timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "method": method,
            "path": path,
            "status": int(status),
            "role": role,
            "actor": eff_actor,
            "client_ip": client_ip,
            "detail": detail[:200],
        }
        with self._audit_lock:
            self.audit_events.append(entry)
            if self.audit_log_path is not None:
                try:
                    self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
                    with self.audit_log_path.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps(entry, default=str) + "\n")
                    try:
                        os.chmod(self.audit_log_path, 0o600)
                    except OSError:
                        pass
                except OSError:
                    pass
            if self.db_path.exists() and path not in ("/healthz", "/readyz"):
                aconn = None
                try:
                    with self._write_lock:
                        aconn = sqlite3.connect(str(self.db_path), timeout=15.0)
                        aconn.execute("PRAGMA busy_timeout = 15000;")
                        with aconn:
                            aconn.execute(
                                """
                                CREATE TABLE IF NOT EXISTS http_audit_log (
                                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                                    timestamp TEXT NOT NULL,
                                    method TEXT NOT NULL,
                                    path TEXT NOT NULL,
                                    status INTEGER NOT NULL,
                                    role TEXT NOT NULL,
                                    actor TEXT NOT NULL,
                                    client_ip TEXT NOT NULL,
                                    detail TEXT DEFAULT ''
                                )
                                """
                            )
                            aconn.execute(
                                """
                                INSERT INTO http_audit_log (
                                    timestamp, method, path, status, role, actor, client_ip, detail
                                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                                """,
                                (
                                    entry["timestamp"],
                                    entry["method"],
                                    entry["path"],
                                    entry["status"],
                                    entry["role"],
                                    entry["actor"],
                                    entry["client_ip"],
                                    entry["detail"],
                                ),
                            )
                except sqlite3.Error:
                    pass
                finally:
                    if aconn is not None:
                        aconn.close()
        with self._metrics_lock:
            self.metrics["requests_total"] += 1
            if int(status) == 401:
                self.metrics["status_401"] += 1
            elif int(status) == 403:
                self.metrics["status_403"] += 1
            elif int(status) == 429:
                self.metrics["status_429"] += 1

    def _open_db(self, *, writable: bool = False):
        from cti.database import CTIGraphDB

        if writable and self.allow_writable:
            conn = sqlite3.connect(str(self.db_path), timeout=30.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA busy_timeout = 15000;")
            conn.execute("PRAGMA foreign_keys = ON;")
            return CTIGraphDB(conn, read_only=False)
        return CTIGraphDB.open_readonly(self.db_path)

    def create_handler(self):
        ui_ctx = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return  # Access telemetry is captured in structured `ui_ctx.audit_events`

            def _client_ip(self) -> str:
                addr = getattr(self, "client_address", None)
                if isinstance(addr, tuple) and addr:
                    return str(addr[0])
                return "127.0.0.1"

            def _rate_limit_ip(self) -> str:
                hdrs = getattr(self, "headers", None) or {}
                return extract_rate_limit_client_ip(
                    hdrs,
                    self._client_ip(),
                    trusted_proxies=ui_ctx.trusted_proxies,
                )

            def _emit_security_headers(self, *, csp_nonce: Optional[str] = None) -> None:
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                script_src = f"'self' 'nonce-{csp_nonce}'" if csp_nonce else "'none'"
                self.send_header(
                    "Content-Security-Policy",
                    f"default-src 'self'; script-src {script_src}; "
                    "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                    "connect-src 'self'; frame-ancestors 'none'",
                )

            def _send_text(
                self,
                text_str: str,
                status: int = 200,
                *,
                content_type: str = "text/plain; charset=utf-8",
                role: str = "anonymous",
                actor: str = "",
                detail: str = "",
            ) -> None:
                body = text_str.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self._emit_security_headers()
                self.end_headers()
                self.wfile.write(body)
                eff_actor = actor or getattr(self, "_current_actor", "") or role
                ui_ctx._record_audit(
                    method=getattr(self, "command", "HTTP"),
                    path=getattr(self, "path", "/"),
                    status=status,
                    role=role,
                    actor=eff_actor,
                    client_ip=self._client_ip(),
                    detail=detail,
                )

            def _send_json(
                self,
                payload: Any,
                status: int = 200,
                *,
                content_type: str = "application/json; charset=utf-8",
                role: str = "anonymous",
                actor: str = "",
                detail: str = "",
                extra_headers: Optional[Dict[str, str]] = None,
            ) -> None:
                body = json.dumps(payload, default=str).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                for hk, hv in (extra_headers or {}).items():
                    self.send_header(str(hk), str(hv))
                self._emit_security_headers()
                self.end_headers()
                self.wfile.write(body)
                eff_actor = actor or getattr(self, "_current_actor", "") or role
                ui_ctx._record_audit(
                    method=getattr(self, "command", "HTTP"),
                    path=getattr(self, "path", "/"),
                    status=status,
                    role=role,
                    actor=eff_actor,
                    client_ip=self._client_ip(),
                    detail=detail,
                )

            def _send_html(
                self,
                html_str: str,
                *,
                role: str = "anonymous",
                actor: str = "",
                csp_nonce: Optional[str] = None,
            ) -> None:
                body = html_str.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self._emit_security_headers(csp_nonce=csp_nonce)
                self.end_headers()
                self.wfile.write(body)
                eff_actor = actor or getattr(self, "_current_actor", "") or role
                ui_ctx._record_audit(
                    method="GET",
                    path=getattr(self, "path", "/"),
                    status=200,
                    role=role,
                    actor=eff_actor,
                    client_ip=self._client_ip(),
                )

            def _extract_host_only(self, raw_host: str) -> str:
                h = str(raw_host or "").strip().lower()
                if not h:
                    return ""
                if h.startswith("["):
                    end = h.find("]")
                    return h[1:end] if end != -1 else h.strip("[]")
                return h.split(":", 1)[0]

            def _validate_host_header(self) -> Optional[str]:
                hdrs = getattr(self, "headers", None) or {}
                raw_host = hdrs.get("Host") or hdrs.get("host")
                if not raw_host:
                    return None
                host_only = self._extract_host_only(raw_host)
                if host_only not in ui_ctx.allowed_hosts:
                    return f"Forbidden Host header '{raw_host}' (DNS rebinding guard)"
                return None

            def _authenticate(self, required_permission: str) -> Tuple[bool, str, int, str]:
                """
                Verify static RBAC tokens, per-user SQLite API tokens (`api_tokens`),
                or trusted reverse-proxy OIDC/SSO headers, recording actor identity.
                Returns `(allowed, role_name, error_status, error_message)`.
                """
                hdrs = getattr(self, "headers", None) or {}
                raw_auth = str(hdrs.get("Authorization") or hdrs.get("authorization") or "").strip()
                tok = ""
                if raw_auth.lower().startswith("bearer "):
                    tok = raw_auth[7:].strip()
                if not tok:
                    tok = str(hdrs.get("X-Horus-Token") or hdrs.get("x-horus-token") or "").strip()

                matched_role: Optional[str] = None
                actor_name: str = ""

                if tok:
                    for candidate_tok, r_name in ui_ctx.role_tokens.items():
                        if hmac.compare_digest(tok, candidate_tok):
                            matched_role = r_name
                            actor_name = f"token:{r_name}"
                            break

                db_has_tok = False
                matched_db_tok_id: Optional[str] = None
                if ui_ctx.db_path.exists():
                    auth_conn = None
                    try:
                        auth_conn = sqlite3.connect(
                            f"file:{ui_ctx.db_path.resolve()}?mode=ro",
                            uri=True,
                            timeout=15.0,
                        )
                        auth_conn.row_factory = sqlite3.Row
                        db_has_tok = has_active_db_tokens(auth_conn)
                        if tok and not matched_role and db_has_tok:
                            db_hit = verify_api_token(auth_conn, tok, update_last_used=False)
                            if db_hit:
                                matched_role = db_hit["role"]
                                actor_name = db_hit["username"]
                                matched_db_tok_id = db_hit["token_id"]
                    except sqlite3.Error:
                        # Fail closed on transient SQLite lock/IO errors instead of downgrading to anonymous access
                        if not matched_role:
                            self._current_actor = "auth_error"
                            return False, "auth_error", 503, "Authentication store temporarily unavailable"
                    finally:
                        if auth_conn is not None:
                            auth_conn.close()

                if matched_db_tok_id and ui_ctx.allow_writable and ui_ctx.db_path.exists():
                    uconn = None
                    try:
                        with ui_ctx._write_lock:
                            uconn = sqlite3.connect(str(ui_ctx.db_path), timeout=15.0)
                            uconn.execute("PRAGMA busy_timeout = 15000;")
                            now_lu = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                            with uconn:
                                uconn.execute(
                                    "UPDATE api_tokens SET last_used_at = ? WHERE token_id = ?",
                                    (now_lu, matched_db_tok_id),
                                )
                    except sqlite3.Error:
                        pass
                    finally:
                        if uconn is not None:
                            uconn.close()

                # Do not silently fall back to proxy SSO when an explicit invalid API token was supplied
                if not matched_role and not tok and ui_ctx.trusted_proxy_auth:
                    sso_hit = resolve_proxy_sso_identity(
                        hdrs,
                        self._client_ip(),
                        trusted_proxies=ui_ctx.trusted_proxies,
                    )
                    if sso_hit:
                        matched_role = sso_hit["role"]
                        actor_name = sso_hit["username"]

                auth_required = bool(
                    ui_ctx.role_tokens or db_has_tok or ui_ctx.trusted_proxy_auth
                )
                if not auth_required:
                    self._current_actor = "local"
                    return True, "local", 200, ""

                if not matched_role:
                    self._current_actor = "invalid" if tok else "unauthenticated"
                    if not tok:
                        return False, "unauthenticated", 401, "Missing Bearer or X-Horus-Token authentication"
                    return False, "invalid", 401, "Invalid or expired API token"

                self._current_actor = actor_name or matched_role
                perms = _ROLE_HIERARCHY.get(matched_role, frozenset())
                if required_permission not in perms:
                    return (
                        False,
                        matched_role,
                        403,
                        f"Role '{matched_role}' lacks '{required_permission}' permission",
                    )
                return True, matched_role, 200, ""

            def _validate_csrf_for_post(self) -> Optional[str]:
                hdrs = getattr(self, "headers", None) or {}
                sec_site = str(hdrs.get("Sec-Fetch-Site") or hdrs.get("sec-fetch-site") or "").strip().lower()
                if sec_site and sec_site not in ("same-origin", "none"):
                    return f"Cross-site request blocked (Sec-Fetch-Site={sec_site})"

                origin = str(hdrs.get("Origin") or hdrs.get("origin") or "").strip()
                if origin:
                    if origin.lower() == "null":
                        return "Cross-origin POST blocked (Origin=null)"
                    parsed_orig = urlparse(origin)
                    orig_host = self._extract_host_only(parsed_orig.netloc or parsed_orig.hostname or "")
                    if orig_host not in ui_ctx.allowed_hosts:
                        return f"Cross-origin POST blocked (Origin={origin})"

                csrf_hdr = str(hdrs.get("X-Horus-CSRF") or hdrs.get("x-horus-csrf") or "").strip()
                if csrf_hdr:
                    if not hmac.compare_digest(csrf_hdr, ui_ctx.csrf_token):
                        return "Invalid X-Horus-CSRF token"
                    return None

                has_bearer = bool(
                    hdrs.get("Authorization")
                    or hdrs.get("authorization")
                    or hdrs.get("X-Horus-Token")
                    or hdrs.get("x-horus-token")
                )
                ua = str(hdrs.get("User-Agent") or hdrs.get("user-agent") or "")
                if not has_bearer and (origin or sec_site or "Mozilla/" in ua):
                    return "Missing X-Horus-CSRF token on browser POST request"
                return None

            def _serve_taxii21(self, db: Any, parsed_path: str, qs: Dict[str, List[str]], role: str) -> bool:
                p = parsed_path.rstrip("/")
                if p == "/taxii2":
                    self._send_json(
                        {
                            "title": "Horus-Intel Local TAXII 2.1 Server",
                            "description": "Curated STIX 2.1 Threat & Cloud Intelligence Feed",
                            "default": "/taxii2/api1/",
                            "api_roots": ["/taxii2/api1/"],
                        },
                        content_type=TAXII_MEDIA_TYPE,
                        role=role,
                    )
                    return True
                if p == "/taxii2/api1":
                    self._send_json(
                        {
                            "title": "Horus-Intel Primary API Root",
                            "versions": [TAXII_MEDIA_TYPE],
                            "max_content_length": ui_ctx.max_body_bytes,
                        },
                        content_type=TAXII_MEDIA_TYPE,
                        role=role,
                    )
                    return True
                if p == "/taxii2/api1/collections":
                    self._send_json(
                        {
                            "collections": [
                                {
                                    "id": "default",
                                    "title": "Horus-Intel Verified CTI Graph",
                                    "description": "TLP-governed STIX 2.1 indicators, actors, vulnerabilities, and relationships",
                                    "can_read": True,
                                    "can_write": False,
                                    "media_types": ["application/stix+json;version=2.1"],
                                }
                            ]
                        },
                        content_type=TAXII_MEDIA_TYPE,
                        role=role,
                    )
                    return True
                if p == "/taxii2/api1/collections/default/objects":
                    added_after = (qs.get("added_after") or [""])[0].strip() or None
                    try:
                        lim = max(1, min(int((qs.get("limit") or ["200"])[0]), 1000))
                    except ValueError:
                        self._send_json({"error": "Invalid integer 'limit'"}, status=400, role=role)
                        return True
                    params: List[Any] = []
                    where_sql = "WHERE entity_type != 'report'"
                    if added_after:
                        where_sql += " AND COALESCE(last_seen_at, first_seen_at, '') >= ?"
                        params.append(added_after)
                    params.append(lim)
                    ent_rows = db.conn.execute(
                        f"SELECT * FROM entities {where_sql} ORDER BY confidence_score DESC LIMIT ?",
                        params,
                    ).fetchall()
                    filtered_ents: List[Dict[str, Any]] = []
                    ent_ids: List[str] = []
                    for erow in ent_rows:
                        ed = dict(erow)
                        gov = extract_entity_governance(ed)
                        if gov["tlp"] in ("TLP:RED", "TLP:AMBER+STRICT") or gov["pap"] == "PAP:RED":
                            continue
                        filtered_ents.append(ed)
                        ent_ids.append(ed["id"])
                    rels: List[Dict[str, Any]] = []
                    if ent_ids:
                        ph = ",".join("?" for _ in ent_ids)
                        rel_rows = db.conn.execute(
                            f"SELECT * FROM relationships WHERE source_id IN ({ph}) AND target_id IN ({ph}) LIMIT ?",
                            ent_ids + ent_ids + [lim * 2],
                        ).fetchall()
                        rels = [dict(r) for r in rel_rows]
                    bundle = export_stix21_bundle(filtered_ents, rels)
                    self._send_json(
                        {
                            "more": False,
                            "objects": bundle.get("objects") or [],
                        },
                        content_type=TAXII_MEDIA_TYPE,
                        role=role,
                    )
                    return True
                return False

            def do_GET(self) -> None:
                self.command = "GET"
                host_err = self._validate_host_header()
                if host_err:
                    self._send_json({"error": host_err}, status=403, role="blocked", detail=host_err)
                    return

                parsed = urlparse(self.path)
                qs = parse_qs(parsed.query)

                if parsed.path == "/healthz":
                    hz_db_tok = False
                    if ui_ctx.db_path.exists():
                        hconn = None
                        try:
                            hconn = sqlite3.connect(
                                f"file:{ui_ctx.db_path.resolve()}?mode=ro",
                                uri=True,
                                timeout=5.0,
                            )
                            hz_db_tok = has_active_db_tokens(hconn)
                        except sqlite3.Error:
                            hz_db_tok = False
                        finally:
                            if hconn is not None:
                                hconn.close()
                    self._send_json(
                        {
                            "status": "ok",
                            "service": "horus-intel",
                            "writable": ui_ctx.allow_writable,
                            "auth_enabled": bool(ui_ctx.role_tokens or hz_db_tok or ui_ctx.trusted_proxy_auth),
                        },
                        role="healthcheck",
                    )
                    return

                if parsed.path == "/readyz":
                    if not ui_ctx.db_path.exists():
                        self._send_json(
                            {"status": "not_ready", "error": "Database file missing"},
                            status=503,
                            role="healthcheck",
                        )
                        return
                    ro_db = None
                    try:
                        ro_db = ui_ctx._open_db(writable=False)
                        ent_cnt = ro_db.conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0]
                        fts_ready = has_fts5_index(ro_db.conn)
                        self._send_json(
                            {
                                "status": "ready",
                                "service": "horus-intel",
                                "entities": int(ent_cnt),
                                "fts5": bool(fts_ready),
                            },
                            role="healthcheck",
                        )
                    except (sqlite3.Error, ValueError, TypeError) as exc:
                        self._send_json(
                            {"status": "not_ready", "error": str(exc)},
                            status=503,
                            role="healthcheck",
                        )
                    finally:
                        if ro_db is not None:
                            ro_db.conn.close()
                    return

                ok_rate, retry_after = ui_ctx.rate_limiter.allow(self._rate_limit_ip())
                if not ok_rate:
                    self._send_json(
                        {"error": "Rate limit exceeded"},
                        status=429,
                        role="ratelimited",
                        extra_headers={"Retry-After": str(retry_after)},
                    )
                    return

                req_perm = "audit" if parsed.path == "/api/audit" else "read"
                ok_auth, role, err_code, err_msg = self._authenticate(req_perm)
                if not ok_auth:
                    if parsed.path == "/" and err_code == 401:
                        csp_nonce = secrets.token_urlsafe(16)
                        empty_graph = {
                            "nodes": [],
                            "edges": [],
                            "domains": list(ui_ctx.initial_domains or []),
                            "timeline": {},
                            "stats": {"node_count": 0, "edge_count": 0},
                        }
                        shell_page = render_interactive_html(
                            empty_graph,
                            live_server=True,
                            writable=ui_ctx.allow_writable,
                            csrf_token="",
                            auth_required=True,
                            csp_nonce=csp_nonce,
                        )
                        self._send_html(
                            shell_page,
                            role="auth-shell",
                            actor="unauthenticated",
                            csp_nonce=csp_nonce,
                        )
                        return
                    self._send_json({"error": err_msg}, status=err_code, role=role, detail=err_msg)
                    return

                if parsed.path == "/api/audit":
                    events: List[Dict[str, Any]] = []
                    if ui_ctx.allow_writable and ui_ctx.db_path.exists():
                        arconn = None
                        try:
                            arconn = sqlite3.connect(
                                f"file:{ui_ctx.db_path.resolve()}?mode=ro", uri=True
                            )
                            arconn.row_factory = sqlite3.Row
                            has_tbl = arconn.execute(
                                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='http_audit_log'"
                            ).fetchone()
                            if has_tbl:
                                arows = arconn.execute(
                                    """
                                    SELECT timestamp, method, path, status, role, actor, client_ip, detail
                                    FROM http_audit_log
                                    ORDER BY id DESC
                                    LIMIT 500
                                    """
                                ).fetchall()
                                events = [dict(r) for r in reversed(arows)]
                        except sqlite3.Error:
                            events = []
                        finally:
                            if arconn is not None:
                                arconn.close()
                    if not events:
                        with ui_ctx._audit_lock:
                            events = list(ui_ctx.audit_events)
                    self._send_json({"events": events, "count": len(events)}, role=role)
                    return

                raw_dom = (qs.get("domain") or qs.get("domains") or [""])[0].strip()
                req_domains = (
                    [d.strip() for d in raw_dom.split(",") if d.strip()]
                    if raw_dom
                    else None
                )
                db = ui_ctx._open_db(writable=False)
                try:
                    if parsed.path.startswith("/taxii2"):
                        if self._serve_taxii21(db, parsed.path, qs, role):
                            return

                    if parsed.path == "/":
                        q = (qs.get("q") or [ui_ctx.initial_target or ""])[0].strip()
                        as_of = (qs.get("as_of") or [ui_ctx.initial_as_of or ""])[0].strip() or None
                        try:
                            graph = build_graph_payload(
                                db,
                                query=q or None,
                                as_of=as_of,
                                domains=(req_domains or ui_ctx.initial_domains),
                            )
                        except ValueError as exc:
                            self._send_json({"error": str(exc)}, status=400, role=role)
                            return
                        graph = _filter_graph_payload_for_role(db, graph, role)
                        assessment = None
                        detections = None
                        if q:
                            ent_q = db.find_entity(q)
                            ent_q_tags = (
                                _collect_entity_obs_tags(db.conn, [str(ent_q["id"])]).get(str(ent_q["id"]), [])
                                if ent_q
                                else []
                            )
                            if not (
                                role in _RESTRICTED_ROLES
                                and ent_q
                                and _is_restricted_governance(ent_q, tags=ent_q_tags)
                            ):
                                from cti.investigator import CTIInvestigator

                                inv = CTIInvestigator(db=db)
                                assessment = inv.investigate(q, as_of=as_of)
                                if assessment:
                                    detections = compile_detections(assessment)
                        csp_nonce = secrets.token_urlsafe(16)
                        page = render_interactive_html(
                            graph,
                            assessment=assessment,
                            detections=detections,
                            live_server=True,
                            writable=ui_ctx.allow_writable,
                            csrf_token=ui_ctx.csrf_token,
                            auth_required=False,
                            csp_nonce=csp_nonce,
                        )
                        self._send_html(page, role=role, csp_nonce=csp_nonce)
                        return

                    if parsed.path == "/api/cases":
                        from cti.cases import list_cases

                        status_f = (qs.get("status") or [""])[0].strip() or None
                        case_rows = list_cases(db.conn, status=status_f)
                        if role in _RESTRICTED_ROLES:
                            case_rows = [
                                c for c in case_rows if not _is_restricted_governance(c)
                            ]
                        self._send_json(
                            {"cases": case_rows},
                            role=role,
                        )
                        return

                    if parsed.path.startswith("/api/cases/"):
                        from cti.cases import get_case

                        cid_req = parsed.path[len("/api/cases/") :].strip("/")
                        case_obj = get_case(db, cid_req)
                        if not case_obj:
                            self._send_json({"error": f"Case '{cid_req}' not found"}, status=404, role=role)
                            return
                        if role in _RESTRICTED_ROLES and _is_restricted_governance(case_obj):
                            self._send_json(
                                {"error": f"Role '{role}' cannot access restricted TLP/PAP cases"},
                                status=403,
                                role=role,
                                detail=cid_req,
                            )
                            return
                        self._send_json(case_obj, role=role, detail=cid_req)
                        return

                    if parsed.path == "/api/alerts":
                        alert_rows = list_alert_deliveries(db.conn, limit=50)
                        sanitized_alerts = []
                        for al in alert_rows:
                            if role in _RESTRICTED_ROLES and _is_restricted_governance(al):
                                continue
                            al_copy = dict(al)
                            al_copy["destination"] = _redact_alert_destination(str(al_copy.get("destination") or ""))
                            sanitized_alerts.append(al_copy)
                        self._send_json(
                            {"alerts": sanitized_alerts},
                            role=role,
                        )
                        return

                    if parsed.path == "/metrics":
                        ent_cnt = db.conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0]
                        rel_cnt = db.conn.execute("SELECT COUNT(*) FROM relationships").fetchone()[0]
                        db_bytes = ui_ctx.db_path.stat().st_size if ui_ctx.db_path.exists() else 0
                        fts_val = 1 if has_fts5_index(db.conn) else 0
                        alerts_sent = (
                            db.conn.execute(
                                "SELECT COUNT(*) FROM alert_deliveries WHERE status = 'SENT'"
                            ).fetchone()[0]
                            if has_alert_tables(db.conn)
                            else 0
                        )
                        with ui_ctx._metrics_lock:
                            m_snap = dict(ui_ctx.metrics)
                        prom_lines = [
                            "# HELP horus_entities_total Total entities in CTI graph",
                            "# TYPE horus_entities_total gauge",
                            f"horus_entities_total {int(ent_cnt)}",
                            "# HELP horus_relationships_total Total relationships in CTI graph",
                            "# TYPE horus_relationships_total gauge",
                            f"horus_relationships_total {int(rel_cnt)}",
                            "# HELP horus_db_size_bytes SQLite database file size in bytes",
                            "# TYPE horus_db_size_bytes gauge",
                            f"horus_db_size_bytes {int(db_bytes)}",
                            "# HELP horus_fts5_enabled Whether FTS5 index is present (1 or 0)",
                            "# TYPE horus_fts5_enabled gauge",
                            f"horus_fts5_enabled {fts_val}",
                            "# HELP horus_alerts_delivered_total Total outbound alerts sent",
                            "# TYPE horus_alerts_delivered_total counter",
                            f"horus_alerts_delivered_total {int(alerts_sent)}",
                            "# HELP horus_http_requests_total Total HTTP responses emitted",
                            "# TYPE horus_http_requests_total counter",
                            f"horus_http_requests_total {m_snap['requests_total']}",
                            "# HELP horus_http_401_total Total HTTP 401 Unauthorized responses",
                            "# TYPE horus_http_401_total counter",
                            f"horus_http_401_total {m_snap['status_401']}",
                            "# HELP horus_http_403_total Total HTTP 403 Forbidden responses",
                            "# TYPE horus_http_403_total counter",
                            f"horus_http_403_total {m_snap['status_403']}",
                            "# HELP horus_http_429_total Total HTTP 429 Too Many Requests responses",
                            "# TYPE horus_http_429_total counter",
                            f"horus_http_429_total {m_snap['status_429']}",
                        ]
                        self._send_text(
                            "\n".join(prom_lines) + "\n",
                            content_type="text/plain; version=0.0.4; charset=utf-8",
                            role=role,
                        )
                        return

                    if parsed.path == "/api/summary":
                        self._send_json(db.get_graph_summary(), role=role)
                        return

                    if parsed.path == "/api/search":
                        from cti.search_index import fts5_search_entities

                        q = (qs.get("q") or [""])[0].strip()
                        raw_rows, s_mode = fts5_search_entities(db.conn, q, limit=25)
                        if role in _RESTRICTED_ROLES and raw_rows:
                            r_ids = [str(r["id"]) for r in raw_rows if r.get("id")]
                            obs_tags = _collect_entity_obs_tags(db.conn, r_ids)
                            attr_map: Dict[str, Any] = {}
                            if r_ids:
                                ph = ",".join("?" for _ in r_ids)
                                for er in db.conn.execute(
                                    f"SELECT id, attributes_json FROM entities WHERE id IN ({ph})",
                                    r_ids,
                                ).fetchall():
                                    attr_map[str(er["id"])] = er["attributes_json"]
                            raw_rows = [
                                r
                                for r in raw_rows
                                if not _is_restricted_governance(
                                    {"attributes_json": attr_map.get(str(r["id"]))},
                                    tags=obs_tags.get(str(r["id"]), ()),
                                )
                            ]
                        results = [
                            {
                                "id": r["id"],
                                "canonical_name": r["canonical_name"],
                                "display_name": r.get("display_name") or r["canonical_name"],
                                "entity_type": r["entity_type"],
                                "confidence_score": r.get("confidence_score"),
                                "provider": r.get("provider"),
                                "description": r.get("description") or "",
                            }
                            for r in raw_rows
                        ]
                        self._send_json(
                            {"results": results, "search_mode": s_mode, "query": q},
                            role=role,
                            detail=q,
                        )
                        return

                    if parsed.path == "/api/graph":
                        q = (qs.get("q") or [""])[0].strip() or None
                        cid = (qs.get("center_id") or [""])[0].strip() or None
                        as_of = (qs.get("as_of") or [""])[0].strip() or None
                        try:
                            raw_hops = int((qs.get("hops") or ["2"])[0])
                        except ValueError:
                            self._send_json({"error": "Invalid integer parameter 'hops'"}, status=400, role=role)
                            return
                        if raw_hops < 1 or raw_hops > MAX_GRAPH_HOPS:
                            self._send_json(
                                {"error": f"Parameter 'hops' must be between 1 and {MAX_GRAPH_HOPS}"},
                                status=400,
                                role=role,
                            )
                            return
                        try:
                            payload = build_graph_payload(
                                db,
                                query=q,
                                center_id=cid,
                                hops=raw_hops,
                                as_of=as_of,
                                domains=req_domains,
                            )
                        except ValueError as exc:
                            self._send_json({"error": str(exc)}, status=400, role=role)
                            return
                        payload = _filter_graph_payload_for_role(db, payload, role)
                        self._send_json(payload, role=role, detail=q or cid or "")
                        return

                    if parsed.path == "/api/investigate":
                        q = (qs.get("q") or [""])[0].strip()
                        as_of = (qs.get("as_of") or [""])[0].strip() or None
                        try:
                            max_depth = int((qs.get("max_depth") or ["4"])[0])
                        except ValueError:
                            self._send_json({"error": "Invalid integer parameter 'max_depth'"}, status=400, role=role)
                            return
                        if max_depth < 1 or max_depth > MAX_INVESTIGATION_DEPTH:
                            self._send_json(
                                {"error": f"Parameter 'max_depth' must be between 1 and {MAX_INVESTIGATION_DEPTH}"},
                                status=400,
                                role=role,
                            )
                            return
                        llm_flag = (qs.get("llm") or [""])[0].strip().lower() in ("1", "true", "yes")
                        llm_model = (qs.get("llm_model") or [""])[0].strip() or None
                        llm_provider = (qs.get("llm_provider") or ["auto"])[0].strip() or "auto"
                        if not q:
                            self._send_json({"error": "Missing query parameter 'q'"}, status=400, role=role)
                            return

                        use_llm = llm_flag or bool(llm_model)
                        if use_llm:
                            ok_llm, _, l_code, l_err = self._authenticate("llm")
                            if not ok_llm:
                                self._send_json({"error": l_err}, status=l_code, role=role)
                                return
                        if use_llm and llm_provider.lower() in ("gemini", "openai", "auto"):
                            hdrs = getattr(self, "headers", None) or {}
                            sec_site = str(hdrs.get("Sec-Fetch-Site") or "").strip().lower()
                            if sec_site and sec_site not in ("same-origin", "none"):
                                self._send_json(
                                    {"error": "Cross-site external LLM trigger blocked"},
                                    status=403,
                                    role=role,
                                )
                                return

                        if role in _RESTRICTED_ROLES:
                            ent_chk = db.find_entity(q)
                            if ent_chk:
                                ent_tags = _collect_entity_obs_tags(db.conn, [str(ent_chk["id"])]).get(
                                    str(ent_chk["id"]), []
                                )
                                if _is_restricted_governance(ent_chk, tags=ent_tags):
                                    self._send_json(
                                        {"error": f"Role '{role}' cannot access restricted TLP/PAP intelligence"},
                                        status=403,
                                        role=role,
                                        detail=q,
                                    )
                                    return

                        from cti.investigator import CTIInvestigator

                        inv = CTIInvestigator(db=db)
                        try:
                            assessment = inv.investigate(
                                q,
                                max_depth=max_depth,
                                as_of=as_of,
                                use_llm=use_llm,
                                llm_model=llm_model,
                                llm_provider=llm_provider,
                            )
                        except ValueError as exc:
                            self._send_json({"error": str(exc)}, status=400, role=role, detail=q)
                            return
                        if not assessment:
                            self._send_json({"error": f"Entity '{q}' not found"}, status=404, role=role, detail=q)
                            return
                        if role in _RESTRICTED_ROLES:
                            ep = assessment.get("entity_profile") or {}
                            ep_id = str(ep.get("id") or "")
                            ep_tags = _collect_entity_obs_tags(db.conn, [ep_id]).get(ep_id, []) if ep_id else []
                            if _is_restricted_governance(ep, tags=ep_tags):
                                self._send_json(
                                    {"error": f"Role '{role}' cannot access restricted TLP/PAP intelligence"},
                                    status=403,
                                    role=role,
                                    detail=q,
                                )
                                return
                        detections = compile_detections(assessment)
                        graph = build_graph_payload(
                            db, query=q, as_of=as_of, domains=req_domains
                        )
                        self._send_json(
                            {"assessment": assessment, "detections": detections, "graph": graph},
                            role=role,
                            detail=q,
                        )
                        return

                    self._send_json({"error": "Not found"}, status=404, role=role)
                finally:
                    db.conn.close()

            def do_POST(self) -> None:
                self.command = "POST"
                host_err = self._validate_host_header()
                if host_err:
                    self._send_json({"error": host_err}, status=403, role="blocked", detail=host_err)
                    return

                parsed = urlparse(self.path)
                ok_rate, retry_after = ui_ctx.rate_limiter.allow(self._rate_limit_ip())
                if not ok_rate:
                    self._send_json(
                        {"error": "Rate limit exceeded"},
                        status=429,
                        role="ratelimited",
                        extra_headers={"Retry-After": str(retry_after)},
                    )
                    return

                if not ui_ctx.allow_writable:
                    self._send_json(
                        {"error": "UI server is running in strict read-only mode"},
                        status=403,
                        role="readonly",
                    )
                    return

                req_perm = "enrich" if parsed.path in ("/api/enrich", "/api/cases") else "ingest"
                ok_auth, role, err_code, err_msg = self._authenticate(req_perm)
                if not ok_auth:
                    self._send_json({"error": err_msg}, status=err_code, role=role, detail=err_msg)
                    return

                csrf_err = self._validate_csrf_for_post()
                if csrf_err:
                    self._send_json({"error": csrf_err}, status=403, role=role, detail=csrf_err)
                    return

                try:
                    length = int((getattr(self, "headers", None) or {}).get("Content-Length") or "0")
                except ValueError:
                    self._send_json({"error": "Invalid Content-Length header"}, status=400, role=role)
                    return
                if length < 0:
                    self._send_json({"error": "Negative Content-Length header"}, status=400, role=role)
                    return
                if length > ui_ctx.max_body_bytes:
                    self._send_json(
                        {
                            "error": f"Request body ({length} bytes) exceeds maximum limit ({ui_ctx.max_body_bytes} bytes)"
                        },
                        status=413,
                        role=role,
                    )
                    return

                try:
                    raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
                    body = json.loads(raw)
                    if not isinstance(body, dict):
                        raise ValueError("Top-level JSON body must be an object")
                except (json.JSONDecodeError, TypeError, ValueError) as exc:
                    self._send_json({"error": f"Invalid JSON body: {exc}"}, status=400, role=role)
                    return

                with ui_ctx._write_lock:
                    db = ui_ctx._open_db(writable=True)
                    try:
                        if parsed.path == "/api/enrich":
                            target = str(body.get("target") or "").strip()
                            ent = db.find_entity(target) if target else None
                            if not ent:
                                self._send_json({"error": f"Target '{target}' not found"}, status=404, role=role)
                                return
                            from cti.collectors import MultiSourceCollector
                            from cti.http_client import CachedHttpClient

                            http = CachedHttpClient(db.conn)
                            try:
                                col = MultiSourceCollector(db, http)
                                notes = col.enrich_entity_on_demand(ent)
                            finally:
                                http.close()
                            self._send_json({"status": "OK", "notes": notes}, role=role, detail=target)
                            return

                        if parsed.path == "/api/ingest":
                            from cti.ecosystem import ingest_payload

                            res = ingest_payload(
                                db,
                                body.get("payload"),
                                default_scope=body.get("scope"),
                                tenant_id=body.get("tenant_id"),
                            )
                            self._send_json(res, role=role, detail=str(res.get("detected_format") or ""))
                            return

                        if parsed.path == "/api/cases":
                            from cti.cases import (
                                add_case_note,
                                create_case,
                                pin_entity_to_case,
                                update_case_status,
                            )

                            act = str(body.get("action") or "create").strip().lower()
                            if act == "create":
                                res_c = create_case(
                                    db.conn,
                                    str(body.get("title") or ""),
                                    severity=str(body.get("severity") or "MEDIUM"),
                                    tlp=str(body.get("tlp") or "TLP:AMBER"),
                                    summary=str(body.get("summary") or ""),
                                )
                            elif act == "pin":
                                res_c = pin_entity_to_case(
                                    db,
                                    str(body.get("case_id") or ""),
                                    str(body.get("entity") or body.get("target") or ""),
                                    note=str(body.get("note") or ""),
                                )
                            elif act == "note":
                                res_c = add_case_note(
                                    db.conn,
                                    str(body.get("case_id") or ""),
                                    str(body.get("content") or body.get("note") or ""),
                                    author=str(body.get("author") or getattr(self, "_current_actor", role) or role),
                                )
                            elif act == "status":
                                res_c = update_case_status(
                                    db.conn,
                                    str(body.get("case_id") or ""),
                                    str(body.get("status") or ""),
                                )
                            else:
                                self._send_json({"error": f"Unknown case action '{act}'"}, status=400, role=role)
                                return
                            self._send_json(res_c, role=role, detail=act)
                            return

                        self._send_json({"error": "Not found"}, status=404, role=role)
                    except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                        self._send_json({"error": str(exc)}, status=400, role=role)
                    finally:
                        db.conn.close()

        return Handler

    def start(self) -> int:
        """Start the local HTTP server (non-blocking if serve_forever not called)."""
        self._httpd = ThreadingHTTPServer((self.host, self.port), self.create_handler())
        actual_port = int(self._httpd.server_address[1])
        return actual_port

    def serve_forever(self) -> None:
        if not self._httpd:
            self.start()
        assert self._httpd is not None
        self._httpd.serve_forever()

    def shutdown(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None


def launch_web_ui(
    db_path: Path,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    initial_target: Optional[str] = None,
    initial_as_of: Optional[str] = None,
    initial_domains: Optional[Sequence[str]] = None,
    allow_writable: bool = False,
    open_browser: bool = True,
    trusted_proxy_auth: Optional[bool] = None,
    trusted_proxies: Optional[Sequence[str]] = None,
    rate_limit_rpm: Optional[int] = None,
    allowed_hosts: Optional[Sequence[str]] = None,
) -> None:
    """Launch the interactive Horus-Intel local web UI until interrupted."""
    server = CloudSentinelUIServer(
        db_path,
        host=host,
        port=port,
        initial_target=initial_target,
        initial_as_of=initial_as_of,
        initial_domains=initial_domains,
        allow_writable=allow_writable,
        trusted_proxy_auth=trusted_proxy_auth,
        trusted_proxies=trusted_proxies,
        rate_limit_rpm=rate_limit_rpm,
        allowed_hosts=allowed_hosts,
    )
    actual_port = server.start()
    disp_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    url = f"http://{disp_host}:{actual_port}/"
    qs_parts: List[str] = []
    if initial_target:
        qs_parts.append(f"q={initial_target}")
    if initial_domains:
        qs_parts.append("domain=" + ",".join(initial_domains))
    if qs_parts:
        url += "?" + "&".join(qs_parts)
    print(f"Horus-Intel Interactive Workspace running at {url} (Ctrl+C to stop)")
    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


HorusIntelUIServer = CloudSentinelUIServer
