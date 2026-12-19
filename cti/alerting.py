"""
Outbound Alerting & SIEM / SOAR Push Connectors
===============================================
Evaluates high-severity threat triggers (`CISA KEV`, high-CVSS CVEs, malicious packages,
and organization tech-stack/PIR hits) and delivers deduplicated, HMAC-signed, TLP-enforced
alerts to:
  - Generic signed JSON Webhook (`webhook`)
  - Slack Incoming Webhook (`slack`)
  - Microsoft Teams Adaptive MessageCard (`teams`)
  - Splunk HTTP Event Collector (`splunk-hec`)
  - Microsoft Sentinel / Azure Monitor Log Ingestion (`sentinel`)
  - TheHive Case/Alert API (`thehive`)
  - Jira Cloud/Data Center Issue REST API (`jira`)
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import socket
import sqlite3
import uuid
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

import requests

from cti.governance import TLP_RANK, extract_entity_governance, normalize_pap, normalize_tlp
from cti.http_client import PROHIBITED_METADATA_HOSTNAMES, SafeHTTPAdapter, is_prohibited_ip
from cti.pir import evaluate_pir_match, load_org_profile

_ORIG_REQUESTS_POST = requests.post

VALID_ALERT_FORMATS = (
    "webhook",
    "slack",
    "teams",
    "splunk-hec",
    "sentinel",
    "thehive",
    "jira",
)

_SEVERITY_RANK: Dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _utc_iso(ts: Optional[dt.datetime] = None) -> str:
    return (ts or _utc_now()).strftime("%Y-%m-%dT%H:%M:%SZ")


def has_alert_tables(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='alert_deliveries'"
    ).fetchone()
    return row is not None


def ensure_alert_tables(conn: sqlite3.Connection) -> None:
    """Create `alert_deliveries` audit & deduplication table lazily if absent."""
    with conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alert_deliveries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                dedup_key TEXT NOT NULL,
                channel_format TEXT NOT NULL,
                destination TEXT NOT NULL,
                entity_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                tlp TEXT NOT NULL,
                status TEXT NOT NULL,
                http_status INTEGER,
                error TEXT DEFAULT '',
                delivered_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_alert_deliveries_dedup ON alert_deliveries(dedup_key, destination, delivered_at)"
        )


def list_alert_deliveries(
    conn: sqlite3.Connection,
    *,
    limit: int = 50,
) -> List[Dict[str, Any]]:
    if not has_alert_tables(conn):
        return []
    rows = conn.execute(
        """
        SELECT id, dedup_key, channel_format, destination, entity_name, severity, tlp,
               status, http_status, error, delivered_at
        FROM alert_deliveries
        ORDER BY id DESC
        LIMIT ?
        """,
        (max(1, min(int(limit), 500)),),
    ).fetchall()
    return [
        {
            "id": r[0],
            "dedup_key": r[1],
            "channel_format": r[2],
            "destination": r[3],
            "entity_name": r[4],
            "severity": r[5],
            "tlp": r[6],
            "status": r[7],
            "http_status": r[8],
            "error": r[9] or "",
            "delivered_at": r[10],
        }
        for r in rows
    ]


def _is_non_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    prohibited, _ = is_prohibited_ip(ip_obj)
    return bool(prohibited)


def validate_alert_url(
    url: str,
    *,
    allow_private: bool = False,
    resolve_dns: bool = True,
) -> Tuple[bool, Optional[str]]:
    """
    Validate an outbound webhook/SIEM endpoint against SSRF (literal + DNS-resolved IPs,
    CGNAT, IPv4-mapped IPv6, cloud metadata hostnames) and plaintext scheme risks.
    Fails closed when DNS resolution fails (`socket.gaierror`) unless `resolve_dns=False`.
    """
    raw = str(url or "").strip()
    if not raw:
        return False, "Alert destination URL is required."
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower().strip("[]")
    if not host:
        return False, f"Invalid alert URL host: '{raw}'"

    allowed_schemes = ("https", "http") if allow_private else ("https",)
    if scheme not in allowed_schemes:
        return False, f"Insecure alert URL scheme '{scheme}' (HTTPS required unless --allow-private-alerts)."

    if not allow_private:
        if (
            host in ("localhost", "localhost.localdomain")
            or host in PROHIBITED_METADATA_HOSTNAMES
            or host.endswith((".local", ".internal", ".localhost", ".arpa"))
        ):
            return False, f"Blocked localhost/internal alert destination host '{host}'."
        literal_ip = False
        try:
            ip_obj = ipaddress.ip_address(host)
            literal_ip = True
            if _is_non_public_ip(ip_obj):
                return False, f"Blocked non-public IP alert destination '{host}' (SSRF guard)."
        except ValueError:
            pass
        if resolve_dns and not literal_ip:
            try:
                infos = socket.getaddrinfo(host, None)
                if not infos:
                    return False, f"DNS resolution returned no addresses for alert host '{host}' (SSRF guard)."
                for info in infos:
                    ip_str = str(info[4][0]).split("%", 1)[0].strip()
                    try:
                        res_ip = ipaddress.ip_address(ip_str)
                        if _is_non_public_ip(res_ip):
                            return (
                                False,
                                f"Blocked DNS-resolved non-public IP '{ip_str}' for '{host}' (SSRF guard).",
                            )
                    except ValueError:
                        continue
            except socket.gaierror as exc:
                return False, f"DNS resolution failed for alert destination '{host}' (SSRF guard): {exc}"
    return True, None


def sign_payload_hmac(body_bytes: bytes, secret: str) -> str:
    """Compute SHA-256 HMAC signature header (`sha256=<hex>`) for outbound webhooks."""
    digest = hmac.new(str(secret).encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def format_alert_payload(alert: Dict[str, Any], channel_format: str) -> Tuple[Any, Dict[str, str]]:
    """Format a normalized Horus-Intel alert into the target SIEM/SOAR/messaging JSON schema."""
    fmt = str(channel_format or "webhook").strip().lower()
    if fmt not in VALID_ALERT_FORMATS:
        raise ValueError(f"Unsupported alert format '{channel_format}'. Expected one of {VALID_ALERT_FORMATS}.")

    sev = str(alert.get("severity") or "HIGH").upper()
    tlp = str(alert.get("tlp") or "TLP:CLEAR").upper()
    title = str(alert.get("title") or alert.get("canonical_name") or "Horus-Intel Alert")
    summary = str(alert.get("summary") or "")[:600]
    cname = str(alert.get("canonical_name") or "")
    stack_hit = bool(alert.get("impacts_org_stack"))
    stack_terms = alert.get("stack_matched_terms") or []
    stack_tag = f" [IMPACTS YOUR STACK: {', '.join(stack_terms[:4])}]" if stack_hit else ""
    extra_headers: Dict[str, str] = {"Content-Type": "application/json"}

    if fmt == "webhook":
        return (
            {
                "source": "horus-intel",
                "event_type": "threat_alert",
                "alert_id": alert.get("alert_id"),
                "dedup_key": alert.get("dedup_key"),
                "title": f"{title}{stack_tag}",
                "severity": sev,
                "tlp": tlp,
                "entity": cname,
                "entity_type": alert.get("entity_type"),
                "kev": bool(alert.get("kev")),
                "cvss_score": alert.get("cvss_score"),
                "impacts_org_stack": stack_hit,
                "stack_matched_terms": list(stack_terms),
                "summary": summary,
                "observed_at": alert.get("observed_at"),
                "source_url": alert.get("source_url"),
            },
            extra_headers,
        )

    if fmt == "slack":
        return (
            {
                "text": f"*[{sev}]* {title}{stack_tag} (`{tlp}`)",
                "blocks": [
                    {
                        "type": "section",
                        "text": {
                            "type": "mrkdwn",
                            "text": (
                                f"*{sev}* | *{title}*{stack_tag}\n"
                                f"*Entity:* `{cname}` | *TLP:* `{tlp}` | *KEV:* `{bool(alert.get('kev'))}`\n"
                                f"{summary}"
                            ),
                        },
                    }
                ],
            },
            extra_headers,
        )

    if fmt == "teams":
        color_hex = "DC2626" if sev == "CRITICAL" else "EA580C"
        return (
            {
                "@type": "MessageCard",
                "@context": "https://schema.org/extensions",
                "themeColor": color_hex,
                "summary": f"[{sev}] {title}",
                "title": f"Horus-Intel [{sev}] {title}{stack_tag}",
                "sections": [
                    {
                        "facts": [
                            {"name": "Entity", "value": cname},
                            {"name": "Severity", "value": sev},
                            {"name": "TLP", "value": tlp},
                            {"name": "Stack Impact", "value": "YES" if stack_hit else "No"},
                        ],
                        "text": summary,
                    }
                ],
            },
            extra_headers,
        )

    if fmt == "splunk-hec":
        return (
            {
                "sourcetype": "horus:intel:alert",
                "source": "horus-intel",
                "event": {
                    **alert,
                    "title": f"{title}{stack_tag}",
                },
            },
            extra_headers,
        )

    if fmt == "sentinel":
        return (
            [
                {
                    "TimeGenerated": alert.get("observed_at") or _utc_iso(),
                    "Provider": "Horus-Intel",
                    "Severity": sev,
                    "TLP": tlp,
                    "Title": f"{title}{stack_tag}",
                    "Indicator": cname,
                    "EntityType": alert.get("entity_type") or "",
                    "ImpactsOrgStack": stack_hit,
                    "Summary": summary,
                    "DedupKey": alert.get("dedup_key") or "",
                }
            ],
            extra_headers,
        )

    if fmt == "thehive":
        tlp_num = {"TLP:CLEAR": 0, "TLP:GREEN": 1, "TLP:AMBER": 2, "TLP:AMBER+STRICT": 2, "TLP:RED": 3}.get(tlp, 2)
        sev_num = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(sev, 2)
        return (
            {
                "type": "horus-intel",
                "source": "horus-intel",
                "sourceRef": str(alert.get("dedup_key") or alert.get("alert_id") or cname),
                "title": f"{title}{stack_tag}",
                "description": summary or title,
                "severity": sev_num,
                "tlp": tlp_num,
                "tags": ["horus-intel", f"severity:{sev.lower()}", *( ["impacts-stack"] if stack_hit else [] )],
            },
            extra_headers,
        )

    # jira
    return (
        {
            "fields": {
                "summary": f"[Horus-Intel][{sev}] {title}{stack_tag}"[:240],
                "description": (
                    f"Entity: {cname}\nSeverity: {sev}\nTLP: {tlp}\n"
                    f"Stack Impact: {stack_hit} ({', '.join(stack_terms)})\n\n{summary}"
                ),
                "issuetype": {"name": "Task"},
                "priority": {"name": "Highest" if sev == "CRITICAL" else "High"},
                "labels": ["horus-intel", f"tlp-{tlp.replace(':', '-').lower()}"],
            }
        },
        extra_headers,
    )


def evaluate_alert_triggers(
    db: Any,
    *,
    hours: int = 24,
    min_severity: str = "HIGH",
    stack_only: bool = False,
    limit: int = 25,
) -> List[Dict[str, Any]]:
    """
    Scan local graph entities for recent high-impact KEVs, high-CVSS CVEs, malicious packages,
    and organization tech-stack/PIR matches eligible for outbound alerting.
    """
    cutoff = _utc_iso(_utc_now() - dt.timedelta(hours=max(1, int(hours))))
    min_rank = _SEVERITY_RANK.get(str(min_severity or "HIGH").upper(), 3)
    org_profile = load_org_profile(db.conn)

    rows = db.conn.execute(
        """
        SELECT id, entity_type, canonical_name, sub_type, description, attributes_json,
               confidence_score, first_seen_at, last_seen_at
        FROM entities
        WHERE entity_type IN ('vulnerability', 'malware')
          AND COALESCE(is_revoked, 0) = 0
          AND (COALESCE(last_seen_at, first_seen_at, '') >= ?)
        ORDER BY confidence_score DESC, COALESCE(last_seen_at, first_seen_at) DESC
        LIMIT 500
        """,
        (cutoff,),
    ).fetchall()

    alerts: List[Dict[str, Any]] = []
    for r in rows:
        try:
            attrs = json.loads(r["attributes_json"] or "{}")
            if not isinstance(attrs, dict):
                attrs = {}
        except (json.JSONDecodeError, TypeError, ValueError):
            attrs = {}

        cname = str(r["canonical_name"] or "")
        etype = str(r["entity_type"] or "")
        desc = str(r["description"] or "")
        kev = bool(attrs.get("in_cisa_kev") or attrs.get("kev"))
        cvss_raw = attrs.get("cvss_v3_score") if attrs.get("cvss_v3_score") is not None else attrs.get("cvssScore")
        try:
            cvss = float(cvss_raw) if cvss_raw is not None else None
        except (TypeError, ValueError):
            cvss = None

        raw_sev = str(attrs.get("severity") or "").strip().upper()
        if raw_sev in _SEVERITY_RANK:
            sev = raw_sev
        elif kev or (cvss is not None and cvss >= 9.0) or etype == "malware":
            sev = "CRITICAL"
        elif cvss is not None and cvss >= 7.0:
            sev = "HIGH"
        elif float(r["confidence_score"] or 0.0) >= 75.0:
            sev = "HIGH"
        else:
            sev = "MEDIUM"

        pm = evaluate_pir_match(
            org_profile,
            text=f"{cname} {desc}",
            vendor=str(attrs.get("vendor") or ""),
            product=str(attrs.get("product") or ""),
            packages=attrs.get("osv_affected_packages") or attrs.get("packages") or [],
            cloud_providers=attrs.get("cloud_providers") or [],
        )
        impacts_stack = bool(pm["matched"])
        if stack_only and not impacts_stack:
            continue
        if impacts_stack and sev == "MEDIUM":
            sev = "HIGH"
        if _SEVERITY_RANK.get(sev, 0) < min_rank:
            continue

        obs_tags: List[str] = []
        try:
            for obs_row in db.conn.execute(
                "SELECT tags_json FROM entity_observations WHERE entity_id = ?",
                (str(r["id"]),),
            ).fetchall():
                raw_tj = obs_row[0]
                if raw_tj:
                    parsed_tj = json.loads(raw_tj)
                    if isinstance(parsed_tj, list):
                        obs_tags.extend(str(t) for t in parsed_tj if t)
        except (sqlite3.Error, json.JSONDecodeError, TypeError, ValueError):
            pass
        gov = extract_entity_governance({"attributes": attrs}, tags=obs_tags)
        tlp = gov["tlp"]
        pap = gov["pap"]
        dedup_key = hashlib.sha256(f"{cname.upper()}|{sev}".encode("utf-8")).hexdigest()[:20]
        src_url = attrs.get("url") or (
            f"https://nvd.nist.gov/vuln/detail/{cname.upper()}" if cname.upper().startswith("CVE-") else ""
        )
        alerts.append(
            {
                "alert_id": f"alt_{uuid.uuid4().hex[:8]}",
                "dedup_key": dedup_key,
                "entity_id": str(r["id"]),
                "canonical_name": cname,
                "entity_type": etype,
                "title": f"{cname}: {desc[:90] or attrs.get('product') or etype}",
                "severity": sev,
                "tlp": tlp,
                "pap": pap,
                "kev": kev,
                "cvss_score": cvss,
                "confidence": round(float(r["confidence_score"] or 50.0), 1),
                "impacts_org_stack": impacts_stack,
                "stack_matched_terms": list(pm["matched_terms"]),
                "summary": desc[:400] or f"High-priority {etype} {cname}",
                "observed_at": str(r["last_seen_at"] or r["first_seen_at"] or _utc_iso()),
                "source_url": src_url,
            }
        )

    alerts.sort(
        key=lambda a: (
            1 if a["impacts_org_stack"] else 0,
            _SEVERITY_RANK.get(a["severity"], 0),
            1 if a["kev"] else 0,
            float(a["confidence"]),
        ),
        reverse=True,
    )
    return alerts[: max(1, int(limit))]


def dispatch_alerts(
    conn: sqlite3.Connection,
    alerts: Sequence[Dict[str, Any]],
    *,
    url: str,
    channel_format: str = "webhook",
    auth_token: str = "",
    signing_secret: str = "",
    allow_private: bool = False,
    allow_restricted_tlp: bool = False,
    dry_run: bool = False,
    dedup_hours: int = 24,
    timeout: int = 10,
) -> Dict[str, Any]:
    """
    Dispatch alerts with SSRF validation, TLP governance airlocking, deduplication window,
    HMAC payload signing, and SQLite delivery audit logging.
    """
    fmt = str(channel_format or "webhook").strip().lower()
    if fmt not in VALID_ALERT_FORMATS:
        raise ValueError(f"Unsupported alert format '{channel_format}'. Expected one of {VALID_ALERT_FORMATS}.")

    ensure_alert_tables(conn)
    alert_list = list(alerts or [])
    dest_label = str(url or "").strip() or "(dry-run-preview)"
    summary: Dict[str, Any] = {
        "channel_format": fmt,
        "destination": dest_label,
        "dry_run": bool(dry_run),
        "evaluated": len(alert_list),
        "sent": 0,
        "dry_run_count": 0,
        "dedup_skipped": 0,
        "blocked_tlp": 0,
        "blocked_ssrf": 0,
        "errors": [],
        "previews": [],
    }
    if not alert_list:
        return summary

    if not dry_run or str(url or "").strip():
        ok_url, url_err = validate_alert_url(url, allow_private=allow_private)
        if not ok_url:
            now_iso = _utc_iso()
            for a in alert_list:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO alert_deliveries (
                            dedup_key, channel_format, destination, entity_name, severity, tlp,
                            status, http_status, error, delivered_at
                        ) VALUES (?, ?, ?, ?, ?, ?, 'BLOCKED_SSRF', NULL, ?, ?)
                        """,
                        (
                            str(a.get("dedup_key") or ""),
                            fmt,
                            dest_label,
                            str(a.get("canonical_name") or ""),
                            str(a.get("severity") or "HIGH"),
                            str(a.get("tlp") or "TLP:CLEAR"),
                            str(url_err),
                            now_iso,
                        ),
                    )
                summary["blocked_ssrf"] += 1
            summary["errors"].append(str(url_err))
            return summary

    dedup_cutoff = _utc_iso(_utc_now() - dt.timedelta(hours=max(1, int(dedup_hours))))
    for a in alert_list:
        now_iso = _utc_iso()
        gov = extract_entity_governance(a)
        tlp = normalize_tlp(gov["tlp"])
        pap = normalize_pap(gov["pap"])
        dkey = str(a.get("dedup_key") or a.get("canonical_name") or "")
        cname = str(a.get("canonical_name") or "")
        sev = str(a.get("severity") or "HIGH").upper()

        if not allow_restricted_tlp and (
            TLP_RANK[tlp] >= TLP_RANK["TLP:AMBER+STRICT"] or pap == "PAP:RED"
        ):
            with conn:
                conn.execute(
                    """
                    INSERT INTO alert_deliveries (
                        dedup_key, channel_format, destination, entity_name, severity, tlp,
                        status, http_status, error, delivered_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'BLOCKED_TLP', NULL, ?, ?)
                    """,
                    (
                        dkey,
                        fmt,
                        dest_label,
                        cname,
                        sev,
                        tlp,
                        f"Blocked outbound alert due to {tlp} restriction",
                        now_iso,
                    ),
                )
            summary["blocked_tlp"] += 1
            continue

        prev = conn.execute(
            """
            SELECT 1 FROM alert_deliveries
            WHERE dedup_key = ? AND destination = ? AND status = 'SENT' AND delivered_at >= ?
            LIMIT 1
            """,
            (dkey, dest_label, dedup_cutoff),
        ).fetchone()
        if prev is not None:
            summary["dedup_skipped"] += 1
            continue

        payload, hdrs = format_alert_payload(a, fmt)
        raw_bytes = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if auth_token:
            hdrs["Authorization"] = (
                f"Splunk {auth_token}" if fmt == "splunk-hec" else f"Bearer {auth_token}"
            )
        if signing_secret:
            hdrs["X-Horus-Signature-256"] = sign_payload_hmac(raw_bytes, signing_secret)

        if dry_run:
            summary["dry_run_count"] += 1
            summary["previews"].append(
                {
                    "entity": cname,
                    "severity": sev,
                    "tlp": tlp,
                    "signature": hdrs.get("X-Horus-Signature-256", ""),
                    "payload": payload,
                }
            )
            continue

        try:
            if requests.post is _ORIG_REQUESTS_POST:
                sess = requests.Session()
                adapter = SafeHTTPAdapter(allow_local=allow_private)
                sess.mount("https://", adapter)
                sess.mount("http://", adapter)
                try:
                    resp = sess.post(
                        dest_label,
                        data=raw_bytes,
                        headers=hdrs,
                        timeout=max(1, int(timeout)),
                        allow_redirects=False,
                    )
                finally:
                    sess.close()
            else:
                resp = requests.post(
                    dest_label,
                    data=raw_bytes,
                    headers=hdrs,
                    timeout=max(1, int(timeout)),
                    allow_redirects=False,
                )
            ok_http = 200 <= int(resp.status_code) < 300
            status_lbl = "SENT" if ok_http else "ERROR"
            err_msg = "" if ok_http else f"HTTP {resp.status_code}: {resp.text[:200]}"
            with conn:
                conn.execute(
                    """
                    INSERT INTO alert_deliveries (
                        dedup_key, channel_format, destination, entity_name, severity, tlp,
                        status, http_status, error, delivered_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        dkey,
                        fmt,
                        dest_label,
                        cname,
                        sev,
                        tlp,
                        status_lbl,
                        int(resp.status_code),
                        err_msg,
                        now_iso,
                    ),
                )
            if ok_http:
                summary["sent"] += 1
            else:
                summary["errors"].append(f"{cname}: {err_msg}")
        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
            with conn:
                conn.execute(
                    """
                    INSERT INTO alert_deliveries (
                        dedup_key, channel_format, destination, entity_name, severity, tlp,
                        status, http_status, error, delivered_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'ERROR', NULL, ?, ?)
                    """,
                    (dkey, fmt, dest_label, cname, sev, tlp, str(exc)[:240], now_iso),
                )
            summary["errors"].append(f"{cname}: {exc}")

    return summary
