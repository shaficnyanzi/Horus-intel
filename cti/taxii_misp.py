"""
TAXII 2.1 Poll Client & MISP OSINT Feed Poller (Zero Extra Dependencies)
=======================================================================
Enterprise CTI interoperability implemented over `CachedHttpClient`:
  - TAXII 2.1 Discovery, Collection Listing & Paginated Object Polling ->
    delegates STIX 2.1 bundles directly into `cti.ecosystem._ingest_stix_bundle`
  - MISP OSINT JSON Feed (`manifest.json` + `<uuid>.json` events) ->
    maps MISP attributes and Galaxy tags into canonical entities & relationships
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import requests
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote_plus, urljoin

from cti.database import CTIGraphDB
from cti.ecosystem import _ingest_stix_bundle
from cti.http_client import CachedHttpClient, get_url_origin
from cti.normalizer import check_warninglist, validate_cve_id


def _normalize_cve(raw_cve: str) -> str:
    res = validate_cve_id(raw_cve)
    return str(res.get("canonical_id") or "") if res.get("is_valid") else ""

CIRCL_MISP_OSINT_FEED_URL = "https://www.circl.lu/doc/misp/feed-osint/"

ENTERPRISE_FEED_SOURCES: Dict[str, Tuple[str, str, str, str, str]] = {
    "taxii21-feed": (
        "TAXII 2.1 STIX Collection Feed",
        "A",
        "threat_report",
        "https://oasis-open.github.io/cti-documentation/",
        "Automated TAXII 2.1 server polling delivering native STIX 2.1 intelligence bundles.",
    ),
    "misp-osint-feed": (
        "MISP OSINT Threat Sharing Feed",
        "B",
        "threat_report",
        CIRCL_MISP_OSINT_FEED_URL,
        "Structured MISP event manifests and community IOC/Galaxy sharing feeds.",
    ),
}

_MISP_ATTR_TYPE_MAP: Dict[str, str] = {
    "ip-dst": "ipv4-addr",
    "ip-src": "ipv4-addr",
    "domain": "domain-name",
    "hostname": "domain-name",
    "url": "url",
    "uri": "url",
    "md5": "file:md5",
    "sha1": "file:sha1",
    "sha256": "file:sha256",
}

_GALAXY_ACTOR_RE = re.compile(r'misp-galaxy:(?:threat-actor|intrusion-set)="([^"]+)"', re.IGNORECASE)
_GALAXY_MALWARE_RE = re.compile(r'misp-galaxy:(?:ransomware|malpedia|malware|tool)="([^"]+)"', re.IGNORECASE)
_GALAXY_ATTACK_RE = re.compile(r'misp-galaxy:mitre-attack-pattern="([^"]+)"', re.IGNORECASE)
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def _ensure_enterprise_source(db: CTIGraphDB, source_id: str) -> str:
    meta = ENTERPRISE_FEED_SOURCES.get(source_id)
    if not meta:
        return source_id
    name, rating, stype, url, rationale = meta
    return db.register_source(
        source_id=source_id,
        name=name,
        admiralty_reliability=rating,
        source_type=stype,
        url=url,
        reliability_rationale=rationale,
    )


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(ts: Any, fallback: Optional[str] = None) -> Optional[str]:
    if ts is None or ts == "":
        return fallback
    if isinstance(ts, (int, float)) or (isinstance(ts, str) and ts.strip().isdigit()):
        try:
            sec = float(ts)
            if sec > 1e12:
                sec /= 1000.0
            return dt.datetime.fromtimestamp(sec, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, TypeError, OverflowError):
            return fallback
    raw = str(ts).strip()
    try:
        clean = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        parsed = dt.datetime.fromisoformat(clean)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, TypeError, OverflowError):
        pass
    for fmt in ("%Y-%m-%d", "%Y-%m-%d %H:%M:%S"):
        try:
            return dt.datetime.strptime(raw[:19], fmt).replace(tzinfo=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, TypeError, OverflowError):
            pass
    return fallback


# ---------------------------------------------------------------------------
# TAXII 2.1 Client
# ---------------------------------------------------------------------------


class TAXIIClient:
    """Lightweight pure-Python TAXII 2.1 client using `CachedHttpClient`."""

    TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"

    def __init__(
        self,
        db: CTIGraphDB,
        http: CachedHttpClient,
        *,
        api_key: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
    ) -> None:
        self.db = db
        self.http = http
        self.api_key = (api_key or "").strip()
        self.username = (username or "").strip()
        self.password = (password or "").strip()
        self._ensure_state_table()

    def _ensure_state_table(self) -> None:
        self.db.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS taxii_collection_state (
                server_url TEXT NOT NULL,
                collection_id TEXT NOT NULL,
                last_added_after TEXT,
                next_cursor TEXT,
                last_polled_at TEXT NOT NULL,
                objects_ingested INTEGER DEFAULT 0,
                PRIMARY KEY (server_url, collection_id)
            )
            """
        )

    def get_collection_watermark(self, server_url: str, collection_id: str) -> Optional[Dict[str, Any]]:
        row = self.db.conn.execute(
            """
            SELECT server_url, collection_id, last_added_after, next_cursor, last_polled_at, objects_ingested
            FROM taxii_collection_state
            WHERE server_url = ? AND collection_id = ?
            """,
            (server_url.rstrip("/"), collection_id),
        ).fetchone()
        return dict(row) if row else None

    def _save_collection_watermark(
        self,
        server_url: str,
        collection_id: str,
        *,
        added_after: Optional[str],
        next_cursor: Optional[str],
        polled_at: str,
        objects_count: int,
    ) -> None:
        with self.db.conn:
            self.db.conn.execute(
                """
                INSERT INTO taxii_collection_state (
                    server_url, collection_id, last_added_after, next_cursor, last_polled_at, objects_ingested
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(server_url, collection_id) DO UPDATE SET
                    last_added_after = COALESCE(excluded.last_added_after, taxii_collection_state.last_added_after),
                    next_cursor = excluded.next_cursor,
                    last_polled_at = excluded.last_polled_at,
                    objects_ingested = taxii_collection_state.objects_ingested + excluded.objects_ingested
                """,
                (
                    server_url.rstrip("/"),
                    collection_id,
                    added_after,
                    next_cursor,
                    polled_at,
                    int(objects_count),
                ),
            )

    def _build_headers(
        self,
        *,
        target_url: Optional[str] = None,
        allowed_origin: Optional[Tuple[str, str, int]] = None,
    ) -> Dict[str, str]:
        headers = {"Accept": f"{self.TAXII_MEDIA_TYPE}, application/stix+json;version=2.1, application/json"}
        if target_url and allowed_origin is not None:
            if get_url_origin(target_url) != allowed_origin:
                return headers
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        elif self.username and self.password:
            tok = base64.b64encode(f"{self.username}:{self.password}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {tok}"
        return headers

    def discover(self, discovery_url: str, *, source_id: str = "taxii21-feed") -> Tuple[str, List[str]]:
        """Query a TAXII 2.1 discovery URL and return `(default_api_root, all_api_roots)` (same-origin only)."""
        disc_origin = get_url_origin(discovery_url)
        status, body, _ = self.http.get_cached_or_fetch(
            discovery_url,
            headers=self._build_headers(target_url=discovery_url, allowed_origin=disc_origin),
            ttl_seconds=300,
            source_id=source_id,
        )
        if status != 200 or not body:
            raise RuntimeError(f"TAXII discovery HTTP {status} at {discovery_url}")
        data = json.loads(body)
        if not isinstance(data, dict):
            raise RuntimeError("Invalid TAXII discovery payload")
        # Enforce same-origin API roots to prevent cross-origin TAXII credential exfiltration
        roots = [str(r).strip() for r in (data.get("api_roots") or []) if str(r).strip()]
        default_root = str(data.get("default") or (roots[0] if roots else discovery_url)).strip()
        resolved_default = urljoin(discovery_url, default_root)
        if get_url_origin(resolved_default) != disc_origin:
            raise PermissionError(
                f"Blocked cross-origin TAXII default API root '{resolved_default}' "
                f"(discovery origin: {disc_origin[0]}://{disc_origin[1]}:{disc_origin[2]})"
            )
        resolved_roots = [
            urljoin(discovery_url, r)
            for r in (roots or [default_root])
            if get_url_origin(urljoin(discovery_url, r)) == disc_origin
        ]
        if not resolved_roots:
            resolved_roots = [resolved_default]
        return resolved_default, resolved_roots

    def list_collections(
        self,
        api_root_url: str,
        *,
        source_id: str = "taxii21-feed",
        allowed_origin: Optional[Tuple[str, str, int]] = None,
    ) -> List[Dict[str, Any]]:
        """Return TAXII 2.1 collection descriptors from `{api_root}/collections/`."""
        col_url = api_root_url.rstrip("/") + "/collections/"
        eff_origin = allowed_origin or get_url_origin(api_root_url)
        status, body, _ = self.http.get_cached_or_fetch(
            col_url,
            headers=self._build_headers(target_url=col_url, allowed_origin=eff_origin),
            ttl_seconds=300,
            source_id=source_id,
        )
        if status != 200 or not body:
            raise RuntimeError(f"TAXII collections HTTP {status} at {col_url}")
        payload = json.loads(body)
        cols = payload.get("collections") if isinstance(payload, dict) else []
        return [c for c in (cols or []) if isinstance(c, dict)]

    def poll_collection(
        self,
        server_url: str,
        *,
        collection_id: Optional[str] = None,
        added_after: Optional[str] = None,
        limit: int = 100,
        max_pages: int = 5,
        source_id: str = "taxii21-feed",
        ttl_seconds: int = 300,
        force_refresh: bool = False,
        poll_all_collections: bool = False,
        resume: bool = False,
    ) -> Dict[str, Any]:
        """
        Poll a TAXII 2.1 server (Discovery URL or direct API Root URL), persist per-collection
        sync watermarks in `taxii_collection_state`, and ingest paginated STIX 2.1 object envelopes.
        """
        sid = _ensure_enterprise_source(self.db, source_id)
        poll_started_iso = _utc_now_iso()

        server_origin = get_url_origin(server_url)
        api_root = server_url.rstrip("/")
        if server_url.rstrip("/").endswith("taxii2") or "/taxii2" in server_url:
            try:
                api_root, _ = self.discover(server_url, source_id=sid)
            except PermissionError:
                raise
            except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError):
                # Fall back to treating server_url directly as an API root if discovery fails
                api_root = server_url.rstrip("/")

        target_collections: List[str] = []
        if collection_id:
            target_collections = [collection_id]
        else:
            cols = self.list_collections(api_root, source_id=sid, allowed_origin=server_origin)
            readable = [str(c["id"]) for c in cols if c.get("id") and c.get("can_read", True)]
            if readable:
                target_collections = readable if poll_all_collections else [readable[0]]
            else:
                return {
                    "source": sid,
                    "api_root": api_root,
                    "collections_polled": [],
                    "pages_fetched": 0,
                    "objects_received": 0,
                    "entities_ingested": 0,
                    "relationships_ingested": 0,
                    "errors": ["No readable TAXII 2.1 collections found"],
                }

        all_stix_objects: List[Dict[str, Any]] = []
        pages_fetched = 0
        last_next: Optional[str] = None
        errors: List[str] = []

        for cid in target_collections:
            saved_wm = self.get_collection_watermark(api_root, cid) if resume else None
            eff_added_after = added_after or (saved_wm.get("last_polled_at") if saved_wm else None)
            next_cursor: Optional[str] = None
            col_objs_count = 0
            for _page in range(max_pages):
                q_params: List[str] = []
                if eff_added_after:
                    q_params.append(f"added_after={quote_plus(str(eff_added_after))}")
                if limit > 0:
                    q_params.append(f"limit={int(limit)}")
                if next_cursor:
                    q_params.append(f"next={quote_plus(next_cursor)}")
                obj_url = f"{api_root.rstrip('/')}/collections/{quote_plus(cid)}/objects/"
                if q_params:
                    obj_url = f"{obj_url}?{'&'.join(q_params)}"

                status, body, _ = self.http.get_cached_or_fetch(
                    obj_url,
                    headers=self._build_headers(target_url=obj_url, allowed_origin=server_origin),
                    ttl_seconds=ttl_seconds,
                    force_refresh=force_refresh,
                    source_id=sid,
                )
                if status != 200 or not body:
                    errors.append(f"TAXII collection {cid} HTTP {status}")
                    break

                envelope = json.loads(body)
                if not isinstance(envelope, dict):
                    break
                objs = [o for o in (envelope.get("objects") or []) if isinstance(o, dict)]
                all_stix_objects.extend(objs)
                col_objs_count += len(objs)
                pages_fetched += 1

                more = bool(envelope.get("more"))
                next_val = envelope.get("next")
                last_next = str(next_val) if next_val else None
                if not more or not next_val or str(next_val) == next_cursor:
                    break
                next_cursor = str(next_val)

            if pages_fetched > 0:
                self._save_collection_watermark(
                    api_root,
                    cid,
                    added_after=eff_added_after,
                    next_cursor=last_next,
                    polled_at=poll_started_iso,
                    objects_count=col_objs_count,
                )

        ingest_stats = {"entities_ingested": 0, "relationships_ingested": 0, "skipped": 0}
        if all_stix_objects:
            bundle = {
                "type": "bundle",
                "id": "bundle--taxii21-poll",
                "objects": all_stix_objects,
            }
            ingest_stats = _ingest_stix_bundle(self.db, bundle, sid)

        return {
            "source": sid,
            "api_root": api_root,
            "collections_polled": target_collections,
            "pages_fetched": pages_fetched,
            "objects_received": len(all_stix_objects),
            "entities_ingested": int(ingest_stats.get("entities_upserted", 0)),
            "relationships_ingested": int(ingest_stats.get("relationships_synced", 0)),
            "next_cursor": last_next,
            "errors": errors,
        }


# ---------------------------------------------------------------------------
# MISP OSINT JSON Feed Poller (`manifest.json` + `<uuid>.json`)
# ---------------------------------------------------------------------------


def sync_misp_osint_feed(
    db: CTIGraphDB,
    http: CachedHttpClient,
    *,
    feed_url: str = CIRCL_MISP_OSINT_FEED_URL,
    max_events: int = 10,
    ttl_seconds: int = 3600,
    force_refresh: bool = False,
    source_id: str = "misp-osint-feed",
) -> Dict[str, Any]:
    """
    Poll a MISP OSINT feed directory (`manifest.json` + `<uuid>.json` event payloads)
    and normalize attributes + Galaxy tags into canonical CTI graph nodes and edges.
    """
    base_url = feed_url.rstrip("/") + "/"
    manifest_url = urljoin(base_url, "manifest.json")
    status, m_body, from_cache = http.get_cached_or_fetch(
        manifest_url,
        headers={"Accept": "application/json"},
        ttl_seconds=ttl_seconds,
        force_refresh=force_refresh,
        source_id=source_id,
    )
    if status != 200 or not m_body:
        return {
            "source": source_id,
            "status": status,
            "events_processed": 0,
            "indicators_ingested": 0,
            "error": f"HTTP {status}",
        }

    manifest = json.loads(m_body)
    if not isinstance(manifest, dict):
        return {"source": source_id, "events_processed": 0, "indicators_ingested": 0, "error": "Invalid manifest.json"}

    # Sort newest events first by timestamp / date
    def _manifest_sort_key(item: Tuple[str, Any]) -> Tuple[int, str]:
        meta = item[1] if isinstance(item[1], dict) else {}
        ts_val = int(meta.get("timestamp") or 0) if str(meta.get("timestamp") or "").isdigit() else 0
        return (ts_val, str(meta.get("date") or ""))

    ordered_uuids = [
        uuid_str
        for uuid_str, _ in sorted(manifest.items(), key=_manifest_sort_key, reverse=True)
        if isinstance(uuid_str, str) and uuid_str.strip()
    ][:max_events]

    sid = _ensure_enterprise_source(db, source_id)
    events_processed = 0
    indicators_ingested = 0
    actors_linked = 0

    base_origin = get_url_origin(base_url)
    for ev_uuid in ordered_uuids:
        clean_uuid = ev_uuid.strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", clean_uuid):
            continue
        ev_url = urljoin(base_url, f"{clean_uuid}.json")
        if get_url_origin(ev_url) != base_origin:
            continue
        e_status, e_body, _ = http.get_cached_or_fetch(
            ev_url,
            headers={"Accept": "application/json"},
            ttl_seconds=ttl_seconds,
            force_refresh=force_refresh,
            source_id=source_id,
        )
        if e_status != 200 or not e_body:
            continue
        payload = json.loads(e_body)
        ev = payload.get("Event") if isinstance(payload, dict) and isinstance(payload.get("Event"), dict) else payload
        if not isinstance(ev, dict):
            continue

        ev_info = str(ev.get("info") or f"MISP Event {ev_uuid}").strip()
        ev_obs = _parse_iso(ev.get("timestamp") or ev.get("date"), _utc_now_iso())
        rep_id, _ = db.upsert_entity(
            entity_type="report",
            canonical_name=ev_info,
            sub_type="threat-research",
            source_id=sid,
            description=f"MISP OSINT Event {ev_uuid}: {ev_info}",
            published_at=_parse_iso(ev.get("date"), ev_obs),
            observed_at=ev_obs,
            evidence_reference=ev_url,
            attributes={"misp_event_uuid": ev_uuid},
        )
        events_processed += 1

        # Extract MISP Galaxy threat-actor, malware, and ATT&CK tags
        actor_targets: List[Tuple[str, str]] = []
        technique_ids: List[str] = []
        for tag_obj in ev.get("Tag") or []:
            tname = str(tag_obj.get("name") or "") if isinstance(tag_obj, dict) else str(tag_obj)
            m_act = _GALAXY_ACTOR_RE.search(tname)
            if m_act:
                aname = m_act.group(1).strip()
                aid, _ = db.upsert_entity(entity_type="threat-actor", canonical_name=aname, source_id=sid, observed_at=ev_obs)
                actor_targets.append((aid, aname))
                actors_linked += 1
            m_mal = _GALAXY_MALWARE_RE.search(tname)
            if m_mal:
                mname = m_mal.group(1).strip()
                mid, _ = db.upsert_entity(entity_type="malware", canonical_name=mname, source_id=sid, observed_at=ev_obs)
                actor_targets.append((mid, mname))
            m_att = _GALAXY_ATTACK_RE.search(tname)
            if m_att:
                atk_name = m_att.group(1).strip()
                apid, _ = db.upsert_entity(entity_type="attack-pattern", canonical_name=atk_name, source_id=sid, observed_at=ev_obs)
                technique_ids.append(apid)

        for aid, _ in actor_targets:
            for apid in technique_ids:
                db.upsert_relationship(
                    source_id=aid,
                    relationship_type="USES_TECHNIQUE",
                    target_id=apid,
                    evidence_source_id=sid,
                    epistemic_claim="REPORTED",
                    evidence_snippet=f"MISP event '{ev_info}' tags both adversary/malware and ATT&CK technique.",
                    evidence_grade=4,
                    observed_at=ev_obs,
                    source_reference=ev_url,
                )

        # Normalize Attributes (top-level + Object attributes)
        raw_attrs: List[Dict[str, Any]] = [a for a in (ev.get("Attribute") or []) if isinstance(a, dict)]
        for obj in ev.get("Object") or []:
            if isinstance(obj, dict):
                raw_attrs.extend(a for a in (obj.get("Attribute") or []) if isinstance(a, dict))

        for attr in raw_attrs[:300]:
            atype = str(attr.get("type") or "").strip().lower()
            raw_val = str(attr.get("value") or "").strip()
            if not raw_val:
                continue
            attr_obs = _parse_iso(attr.get("timestamp"), ev_obs)

            if atype == "vulnerability" or _CVE_RE.fullmatch(raw_val):
                cve = _normalize_cve(raw_val)
                if not cve:
                    continue
                vid, _ = db.upsert_entity(
                    entity_type="vulnerability",
                    canonical_name=cve,
                    sub_type="cve",
                    source_id=sid,
                    observed_at=attr_obs,
                    evidence_reference=ev_url,
                )
                db.upsert_relationship(
                    source_id=vid,
                    relationship_type="REPORTED_IN",
                    target_id=rep_id,
                    evidence_source_id=sid,
                    epistemic_claim="REPORTED",
                    evidence_snippet=f"MISP event '{ev_info}' references vulnerability {cve}.",
                    evidence_grade=4,
                    observed_at=attr_obs,
                    source_reference=ev_url,
                )
                continue

            # Handle compound `ip-dst|port`
            base_type = atype.split("|", 1)[0]
            sub_type = _MISP_ATTR_TYPE_MAP.get(base_type)
            if not sub_type:
                continue
            val = raw_val.split("|", 1)[0].strip() if "|" in raw_val else raw_val
            if sub_type == "ipv4-addr" and check_warninglist(val, "ipv4-addr"):
                continue
            if sub_type == "domain-name" and check_warninglist(val.lower(), "domain-name"):
                continue
            if sub_type == "url" and check_warninglist(val, "url"):
                continue

            ind_id, _ = db.upsert_entity(
                entity_type="indicator",
                canonical_name=val if sub_type == "url" else val.lower(),
                sub_type=sub_type,
                source_id=sid,
                description=str(attr.get("comment") or f"MISP {atype} indicator from '{ev_info}'."),
                tags=["misp-osint", atype],
                observed_at=attr_obs,
                evidence_reference=ev_url,
                attributes={"misp_event_uuid": ev_uuid, "misp_attribute_type": atype},
            )
            indicators_ingested += 1

            db.upsert_relationship(
                source_id=ind_id,
                relationship_type="REPORTED_IN",
                target_id=rep_id,
                evidence_source_id=sid,
                epistemic_claim="REPORTED",
                evidence_snippet=f"MISP event '{ev_info}' observed {atype} indicator {val}.",
                evidence_grade=4,
                observed_at=attr_obs,
                source_reference=ev_url,
            )
            for target_eid, tname in actor_targets[:3]:
                db.upsert_relationship(
                    source_id=ind_id,
                    relationship_type="INDICATES",
                    target_id=target_eid,
                    evidence_source_id=sid,
                    epistemic_claim="REPORTED",
                    evidence_snippet=f"MISP event '{ev_info}' associates {val} with {tname}.",
                    evidence_grade=4,
                    observed_at=attr_obs,
                    source_reference=ev_url,
                )

    return {
        "source": source_id,
        "status": status,
        "from_cache": bool(from_cache),
        "events_processed": events_processed,
        "indicators_ingested": indicators_ingested,
        "actors_linked": actors_linked,
    }
