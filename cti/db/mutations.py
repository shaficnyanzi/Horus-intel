"""CTIGraphDB provenance-aware entity, alias, validity, and relationship writes."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import requests
import sqlite3
from typing import Any, Dict, List, Optional, Sequence, Tuple

from cti.models import (
    ADMIRALTY_WEIGHTS,
    BEHAVIORAL_CLOUD_RELATIONSHIPS,
    CLOUD_ENTITY_TYPES,
    EPISTEMIC_RANK,
    STRUCTURAL_CLOUD_RELATIONSHIPS,
    get_confidence_band,
    is_commodity_cloud_policy,
    is_generic_or_dictionary_term,
    make_cloud_entity_id,
    make_entity_id,
    make_relationship_id,
    now_utc_iso,
    validate_entity_record,
    validate_relationship_record,
)
from cti.normalizer import (
    canonicalize_indicator_subtype,
    canonicalize_observable,
    check_warninglist,
    normalize_cloud_identifier,
    validate_cve_id,
)
from cti.scoring import (
    compute_entity_confidence,
    compute_relationship_confidence,
    compute_relationship_freshness,
    parse_and_validate_timestamp,
)
from cti.search_index import (
    has_fts5_index,
    index_entity_in_fts5,
)


from cti.db.constants import (
    classify_hosting_provider_asn,
    is_shared_cloud_or_hosting_provider,
    normalize_source_id,
    validate_information_credibility,
)


class _MutationMixin:
    def register_source(
        self,
        source_id: str,
        name: str,
        admiralty_reliability: str = "UNKNOWN",
        information_credibility: str = "UNKNOWN",
        source_type: str = "feed",
        url: str = "",
        credibility_note: str = "",
        reliability_rationale: str = "",
    ) -> str:
        if self.read_only:
            raise RuntimeError("Cannot perform write operation on CTIGraphDB in read-only mode")
        sid = normalize_source_id(source_id)
        raw_rel = admiralty_reliability.strip().upper() if admiralty_reliability else "UNKNOWN"
        rating = (
            raw_rel
            if raw_rel in ADMIRALTY_WEIGHTS
            else (raw_rel[:1] if raw_rel[:1] in ADMIRALTY_WEIGHTS else "UNKNOWN")
        )
        cred, note = validate_information_credibility(information_credibility, credibility_note)
        weight = ADMIRALTY_WEIGHTS.get(rating, 0.40)
        with self.conn:
            self.conn.execute(
                """
                INSERT OR IGNORE INTO sources (
                    id, name, admiralty_reliability, information_credibility,
                    credibility_note, reliability_rationale, historical_ids_json,
                    reliability_weight, source_type, url
                ) VALUES (?, ?, ?, ?, ?, ?, '[]', ?, ?, ?)
                """,
                (sid, name, rating, cred, note, reliability_rationale, weight, source_type, url),
            )
        return sid

    def get_alias_matches(
        self, name_or_alias: str, entity_type: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Inspect all non-auto-registered entities matching `name_or_alias` in `entity_aliases`
        (optionally scoped to `entity_type`).
        Exposes ambiguity (`is_ambiguous = True`) whenever >1 distinct `entity_id` matches.
        """
        norm = name_or_alias.strip().lower()
        etype_filter = entity_type.strip().lower() if entity_type and entity_type.strip() else None
        if not norm:
            return {
                "alias_norm": "",
                "entity_type_filter": etype_filter,
                "is_ambiguous": False,
                "entity_ids": [],
                "matches": [],
            }

        if etype_filter:
            rows = self.conn.execute(
                """
                SELECT a.alias_norm, a.entity_type, a.entity_id, a.alias_display,
                       a.source_id, a.is_ambiguous, e.canonical_name
                FROM entity_aliases a
                JOIN entities e ON a.entity_id = e.id
                WHERE a.alias_norm = ?
                  AND a.entity_type = ?
                  AND COALESCE(a.is_auto_registered, 0) = 0
                ORDER BY a.entity_id
                """,
                (norm, etype_filter),
            ).fetchall()
        else:
            rows = self.conn.execute(
                """
                SELECT a.alias_norm, a.entity_type, a.entity_id, a.alias_display,
                       a.source_id, a.is_ambiguous, e.canonical_name
                FROM entity_aliases a
                JOIN entities e ON a.entity_id = e.id
                WHERE a.alias_norm = ?
                  AND COALESCE(a.is_auto_registered, 0) = 0
                ORDER BY a.entity_type, a.entity_id
                """,
                (norm,),
            ).fetchall()

        matches = [dict(r) for r in rows]
        distinct_entity_ids = list(dict.fromkeys(str(r["entity_id"]) for r in rows))
        # P0 Guardrail: Generic dictionary terms or technical mechanisms (e.g. 'beacon', 'zinc')
        # must not resolve definitively without explicit entity_type scoping or contextual disambiguation.
        is_generic_term = is_generic_or_dictionary_term(norm)
        is_ambig = (len(distinct_entity_ids) > 1) or (is_generic_term and not etype_filter and len(distinct_entity_ids) > 0)
        ambig_reason = (
            "GENERIC_DICTIONARY_TERM_WITHOUT_TYPE_SCOPE"
            if (is_generic_term and not etype_filter and len(distinct_entity_ids) > 0)
            else ("MULTIPLE_MATCHING_ENTITIES" if len(distinct_entity_ids) > 1 else None)
        )
        return {
            "alias_norm": norm,
            "entity_type_filter": etype_filter,
            "is_ambiguous": is_ambig,
            "ambiguity_reason": ambig_reason,
            "is_generic_dictionary_term": is_generic_term,
            "entity_ids": distinct_entity_ids,
            "matches": matches,
        }

    def resolve_alias(
        self, name_or_alias: str, entity_type: Optional[str] = None
    ) -> Optional[str]:
        """
        Return canonical `entity_id` if `name_or_alias` unambiguously resolves to a single
        entity (scoped to `entity_type` when provided).
        Never arbitrarily assigns an ambiguous alias to an entity; returns `None` if ambiguous.
        """
        info = self.get_alias_matches(name_or_alias, entity_type=entity_type)
        if info["is_ambiguous"] or len(info["entity_ids"]) != 1:
            return None
        return str(info["entity_ids"][0])

    def add_alias(
        self,
        entity_id: str,
        alias_display: str,
        source_id: str = "system",
        entity_type: Optional[str] = None,
        is_auto_registered: bool = False,
    ) -> Dict[str, Any]:
        """
        Register an alias for `entity_id` in `entity_aliases` without silently replacing
        ownership of existing aliases belonging to other entities.
        - Scoped by `(alias_norm, entity_type, entity_id)`.
        - If multiple distinct `entity_id`s share `alias_norm`, all matching rows are
          preserved and flagged `is_ambiguous = 1`.
        """
        if self.read_only:
            raise RuntimeError("Cannot perform write operation on CTIGraphDB in read-only mode")
        norm = alias_display.strip().lower()
        if not norm:
            return {
                "alias_norm": "",
                "entity_id": entity_id,
                "entity_type": entity_type or "",
                "is_ambiguous": False,
                "entity_ids": [],
            }

        etype = (entity_type or "").strip().lower()
        if not etype:
            ent_row = self.conn.execute(
                "SELECT entity_type FROM entities WHERE id = ?", (entity_id,)
            ).fetchone()
            etype = str(ent_row["entity_type"]).strip().lower() if ent_row else ""

        canon_source = normalize_source_id(source_id) if source_id != "system" else "system"
        auto_flag = 1 if is_auto_registered else 0

        with self.conn:
            self.conn.execute(
                """
                INSERT INTO entity_aliases (
                    alias_norm, entity_type, entity_id, alias_display,
                    source_id, is_ambiguous, is_auto_registered
                ) VALUES (?, ?, ?, ?, ?, 0, ?)
                ON CONFLICT(alias_norm, entity_type, entity_id) DO UPDATE SET
                    alias_display = excluded.alias_display,
                    source_id = excluded.source_id
                """,
                (norm, etype, entity_id, alias_display.strip(), canon_source, auto_flag),
            )

            active_rows = self.conn.execute(
                """
                SELECT DISTINCT entity_id
                FROM entity_aliases
                WHERE alias_norm = ? AND COALESCE(is_auto_registered, 0) = 0
                ORDER BY entity_id
                """,
                (norm,),
            ).fetchall()
            distinct_ids = [str(r["entity_id"]) for r in active_rows]
            ambiguous_flag = 1 if len(distinct_ids) > 1 else 0
            if not is_auto_registered:
                self.conn.execute(
                    """
                    UPDATE entity_aliases
                    SET is_ambiguous = ?
                    WHERE alias_norm = ? AND COALESCE(is_auto_registered, 0) = 0
                    """,
                    (ambiguous_flag, norm),
                )

        return {
            "alias_norm": norm,
            "entity_id": entity_id,
            "entity_type": etype,
            "is_ambiguous": bool(ambiguous_flag),
            "entity_ids": distinct_ids,
        }

    def _record_rejected_observation(
        self,
        *,
        source_id: str,
        original_value: Any,
        entity_type: str,
        rejection_reason: str,
        description: str = "",
        published_at: Optional[str] = None,
        first_observed_at: Optional[str] = None,
        last_observed_at: Optional[str] = None,
        collected_at: Optional[str] = None,
        attributes: Optional[Dict[str, Any]] = None,
    ) -> None:
        """
        Record a rejected or unverified entity observation into `observation_history`
        without creating or modifying canonical entities, ensuring that raw source
        claims remain fully auditable and recoverable.
        """
        collected_now = (collected_at.strip() if collected_at and collected_at.strip() else None) or now_utc_iso()
        src_row = self.conn.execute(
            "SELECT name, admiralty_reliability FROM sources WHERE id = ?",
            (source_id,),
        ).fetchone()
        src_name = str(src_row["name"]) if src_row else source_id
        src_rel = str(src_row["admiralty_reliability"] or "UNKNOWN") if src_row else "UNKNOWN"
        attrs = dict(attributes or {})
        attrs["rejection_reason"] = rejection_reason
        attrs["rejected_entity_type"] = entity_type

        try:
            with self.conn:
                self.conn.execute(
                    """
                    INSERT INTO observation_history (
                        entity_id, indicator_hash, source_id, source_name, original_value, normalized_value,
                        indicator_type, threat_type, tags_json, attributes_json,
                        source_reliability, information_credibility, credibility_note, source_claim_status,
                        is_benign_claim, published_at, first_observed_at, last_observed_at,
                        collected_at, source_reference, evidence_snippet, is_backfill, migration_note
                    ) VALUES (NULL, NULL, ?, ?, ?, ?, ?, ?, '[]', ?, ?, 'UNKNOWN', '', 'UNVERIFIED', 0, ?, ?, ?, ?, '', ?, 0, 'REJECTED_BY_VALIDATION')
                    """,
                    (
                        source_id,
                        src_name,
                        str(original_value or ""),
                        "",
                        entity_type,
                        "",
                        json.dumps(attrs),
                        src_rel,
                        published_at,
                        first_observed_at,
                        last_observed_at,
                        collected_now,
                        description[:300] if description else f"Rejected observation '{original_value}': {rejection_reason}",
                    ),
                )
        except (sqlite3.Error, ValueError, TypeError):
            pass

    def upsert_entity(
        self,
        *,
        entity_type: str,
        canonical_name: str,
        source_id: str,
        original_value: Optional[str] = None,
        sub_type: str = "",
        description: str = "",
        attributes: Optional[Dict[str, Any]] = None,
        aliases: Optional[Sequence[str]] = None,
        tags: Optional[Sequence[str]] = None,
        observed_at: Optional[str] = None,
        published_at: Optional[str] = None,
        first_observed_at: Optional[str] = None,
        last_observed_at: Optional[str] = None,
        first_reported_at: Optional[str] = None,
        last_reported_at: Optional[str] = None,
        collected_at: Optional[str] = None,
        source_claim_status: str = "REPORTED",
        information_credibility: str = "UNKNOWN",
        credibility_note: str = "",
        evidence_reference: str = "",
        is_benign_claim: bool = False,
        is_revoked: bool = False,
        provider: Optional[str] = None,
        tenant_id: Optional[str] = None,
        account_scope_id: Optional[str] = None,
        entity_subtype: Optional[str] = None,
        native_id: Optional[str] = None,
        raw_native_id: Optional[str] = None,
        display_name: Optional[str] = None,
        region: Optional[str] = None,
    ) -> Tuple[str, bool]:
        """
        Insert or update a canonical entity, record the source observation in both
        `entity_observations` (per-source summary) and `observation_history` (append-only
        provenance log), preserve `original_value` alongside `canonical_name`, separate
        publication/observation/reporting/collection timestamps without inventing missing
        timestamps, check MISP Warninglists, support first-class cloud entities, and recompute explainable confidence.
        Returns (entity_id, is_newly_inserted).
        """
        if self.read_only:
            raise RuntimeError("Cannot perform write operation on CTIGraphDB in read-only mode")
        source_id = normalize_source_id(source_id)
        obs_cred, obs_cred_note = validate_information_credibility(
            information_credibility, credibility_note
        )
        etype = entity_type.strip().lower()
        raw_input = original_value if original_value is not None else canonical_name
        raw_name = canonical_name.strip()

        # Cloud context extraction & normalization (Phase 4B.3.2)
        norm_cloud_provider: Optional[str] = None
        norm_cloud_tenant: Optional[str] = None
        norm_cloud_scope: Optional[str] = None
        norm_cloud_subtype: Optional[str] = None
        norm_cloud_native_id: Optional[str] = None
        norm_cloud_raw_native_id: Optional[str] = None
        norm_cloud_display_name: Optional[str] = None
        norm_cloud_region: Optional[str] = None

        if etype in CLOUD_ENTITY_TYPES:
            raw_prov = provider or (attributes or {}).get("provider") or ""
            norm_cloud_provider = str(raw_prov).strip().lower()
            norm_cloud_tenant = str(tenant_id or (attributes or {}).get("tenant_id") or "UNSCOPED").strip()
            norm_cloud_scope = str(account_scope_id or (attributes or {}).get("account_scope_id") or "UNSCOPED").strip()

            raw_nid = str(
                raw_native_id
                or native_id
                or (attributes or {}).get("raw_native_id")
                or (attributes or {}).get("native_id")
                or raw_input
                or raw_name
            ).strip()
            norm_cloud_raw_native_id = raw_nid

            sub = str(
                entity_subtype
                or sub_type
                or (attributes or {}).get("entity_subtype")
                or (attributes or {}).get("sub_type")
                or ""
            ).strip()

            extra_attrs = {
                k: v for k, v in (attributes or {}).items()
                if k not in (
                    "raw_id", "raw_native_id", "provider", "entity_type", "entity_subtype",
                    "account_scope_id", "tenant_id", "region", "display_name", "native_id"
                )
            }
            norm_info = normalize_cloud_identifier(
                provider=norm_cloud_provider,
                raw_native_id=raw_nid,
                account_scope_id=norm_cloud_scope,
                tenant_id=norm_cloud_tenant,
                entity_type=etype,
                entity_subtype=sub,
                **extra_attrs,
            )
            norm_cloud_native_id = norm_info["native_id"]
            if norm_info.get("account_scope_id") and norm_cloud_scope in ("UNSCOPED", "GLOBAL", ""):
                norm_cloud_scope = norm_info["account_scope_id"]
            if norm_info.get("tenant_id") and norm_cloud_tenant in ("UNSCOPED", ""):
                norm_cloud_tenant = norm_info["tenant_id"]
            if norm_info.get("region"):
                norm_cloud_region = norm_info["region"]
            if not sub and norm_info.get("entity_subtype"):
                sub = norm_info["entity_subtype"]

            norm_cloud_subtype = sub
            sub_type = sub

            disp = str(display_name or (attributes or {}).get("display_name") or raw_name).strip()
            norm_cloud_display_name = disp
            if region:
                norm_cloud_region = str(region).strip()
            elif not norm_cloud_region and attributes and attributes.get("region"):
                norm_cloud_region = str(attributes.get("region")).strip()

            raw_name = disp

        # Check if an unambiguous alias for this entity_type already maps to an existing canonical entity
        existing_id = self.resolve_alias(raw_name, entity_type=etype)
        if existing_id:
            ent_row = self.conn.execute(
                "SELECT id, entity_type, canonical_name, sub_type FROM entities WHERE id = ?",
                (existing_id,),
            ).fetchone()
            if ent_row and ent_row["entity_type"] == etype:
                raw_name = str(ent_row["canonical_name"])
                if not sub_type:
                    sub_type = str(ent_row["sub_type"] or "")

        warninglist_hit: Optional[str] = None
        if etype == "indicator":
            clean_name = raw_name
            asn_context = ""
            if " (" in clean_name and clean_name.endswith(")"):
                clean_name, asn_part = clean_name.split(" (", 1)
                clean_name = clean_name.strip()
                asn_context = asn_part[:-1].strip()
            if sub_type == "port-telemetry" and " — " in clean_name:
                clean_name = clean_name.split(" — ", 1)[0].strip()

            canon_name, inferred_sub = canonicalize_observable(clean_name, sub_type)
            raw_name = canon_name
            sub_type = canonicalize_indicator_subtype(sub_type, raw_name, inferred_sub)
            warninglist_hit = check_warninglist(raw_name, sub_type)
            if asn_context:
                if attributes is None:
                    attributes = {}
                if "asn_or_context" not in attributes:
                    attributes["asn_or_context"] = asn_context

        # Centralized entity record validation (Phase 2B.3 Workstream B & Phase 4B.3.2)
        ent_check = validate_entity_record(
            entity_type=etype,
            canonical_name=raw_name,
            sub_type=sub_type,
            attributes=attributes,
            source_id=source_id,
            provider=norm_cloud_provider,
            tenant_id=norm_cloud_tenant,
            account_scope_id=norm_cloud_scope,
            native_id=norm_cloud_native_id,
            raw_native_id=norm_cloud_raw_native_id,
            display_name=norm_cloud_display_name,
            region=norm_cloud_region,
        )
        if not ent_check["is_valid"]:
            self._record_rejected_observation(
                source_id=source_id,
                original_value=raw_input,
                entity_type=etype,
                rejection_reason=str(ent_check["rejection_reason"]),
                description=description,
                published_at=published_at,
                first_observed_at=first_observed_at,
                last_observed_at=last_observed_at,
                collected_at=collected_at,
                attributes=attributes,
            )
            raise ValueError(ent_check["rejection_reason"])

        if etype == "vulnerability":
            raw_name = str(ent_check["canonical_name"])
            if not sub_type:
                sub_type = "cve"

        if etype in CLOUD_ENTITY_TYPES:
            if ent_check.get("provider"):
                norm_cloud_provider = ent_check["provider"]
            if ent_check.get("tenant_id"):
                norm_cloud_tenant = ent_check["tenant_id"]
            if ent_check.get("account_scope_id"):
                norm_cloud_scope = ent_check["account_scope_id"]
            if ent_check.get("native_id"):
                norm_cloud_native_id = ent_check["native_id"]
            if ent_check.get("raw_native_id"):
                norm_cloud_raw_native_id = ent_check["raw_native_id"]
            if ent_check.get("entity_subtype"):
                norm_cloud_subtype = ent_check["entity_subtype"]
                sub_type = ent_check["entity_subtype"]
            entity_id = make_cloud_entity_id(
                entity_type=etype,
                provider=norm_cloud_provider or "generic-cloud",
                tenant_id=norm_cloud_tenant or "UNSCOPED",
                account_scope_id=norm_cloud_scope or "UNSCOPED",
                native_id=norm_cloud_native_id or raw_name,
            )
        else:
            entity_id = make_entity_id(etype, raw_name)
        collected_now = (collected_at.strip() if collected_at and collected_at.strip() else None) or now_utc_iso()

        # Explicit source-provided timestamps (validate & convert to UTC; NEVER invent if missing/invalid)
        raw_obs_first = (first_observed_at or observed_at or "").strip() or None
        raw_obs_last = (last_observed_at or observed_at or "").strip() or None
        raw_pub_ts = (published_at or "").strip() or None
        raw_rep_first = (first_reported_at or raw_pub_ts or "").strip() or None
        raw_rep_last = (last_reported_at or raw_pub_ts or "").strip() or None

        ts_warnings: List[str] = []
        raw_ts_provenance: Dict[str, str] = {}
        invalid_ts_raw: Optional[str] = None
        has_future_ts = False

        def _norm_ts(field_name: str, val: Optional[str]) -> Optional[str]:
            nonlocal invalid_ts_raw, has_future_ts
            if not val:
                return None
            raw_ts_provenance[field_name] = val
            info = parse_and_validate_timestamp(val)
            if not info["is_valid"]:
                ts_warnings.append(f"{field_name}: {info['warning']}")
                if invalid_ts_raw is None:
                    invalid_ts_raw = val
                return None
            if info["is_future"]:
                has_future_ts = True
                if info["warning"]:
                    ts_warnings.append(f"{field_name}: {info['warning']}")
            return str(info["normalized_utc"])

        obs_first = _norm_ts("first_observed_at", raw_obs_first)
        obs_last = _norm_ts("last_observed_at", raw_obs_last)
        pub_ts = _norm_ts("published_at", raw_pub_ts)
        rep_first = _norm_ts("first_reported_at", raw_rep_first)
        rep_last = _norm_ts("last_reported_at", raw_rep_last)

        src_row = self.conn.execute(
            "SELECT name, admiralty_reliability FROM sources WHERE id = ?",
            (source_id,),
        ).fetchone()
        src_name = str(src_row["name"]) if src_row else source_id
        src_rel = str(src_row["admiralty_reliability"] or "UNKNOWN") if src_row else "UNKNOWN"

        cur = self.conn.cursor()
        existing = cur.execute(
            "SELECT * FROM entities WHERE id = ?", (entity_id,)
        ).fetchone()

        if not existing and etype in CLOUD_ENTITY_TYPES and norm_cloud_provider:
            try:
                cloud_match = cur.execute(
                    """
                    SELECT * FROM entities
                    WHERE entity_type = ? AND provider = ? AND tenant_id = ? AND account_scope_id = ? AND native_id = ?
                    """,
                    (etype, norm_cloud_provider, norm_cloud_tenant or "UNSCOPED", norm_cloud_scope or "UNSCOPED", norm_cloud_native_id),
                ).fetchone()
                if cloud_match:
                    existing = cloud_match
                    entity_id = str(cloud_match["id"])
                else:
                    meta_match = cur.execute(
                        """
                        SELECT entity_id FROM cloud_metadata
                        WHERE entity_type = ? AND provider = ? AND tenant_id = ? AND account_scope_id = ? AND native_id = ?
                        """,
                        (etype, norm_cloud_provider, norm_cloud_tenant or "UNSCOPED", norm_cloud_scope or "UNSCOPED", norm_cloud_native_id),
                    ).fetchone()
                    if meta_match:
                        existing = cur.execute("SELECT * FROM entities WHERE id = ?", (meta_match["entity_id"],)).fetchone()
                        if existing:
                            entity_id = str(existing["id"])
            except sqlite3.OperationalError:
                pass

        is_new = existing is None
        merged_attrs: Dict[str, Any] = {}
        if existing and existing["attributes_json"]:
            try:
                merged_attrs = json.loads(existing["attributes_json"])
            except (json.JSONDecodeError, TypeError, ValueError):
                merged_attrs = {}
        if attributes:
            for k, v in attributes.items():
                if v is not None and v != "" and v != []:
                    merged_attrs[k] = v

        if is_new and "created_at" not in merged_attrs:
            merged_attrs["created_at"] = collected_now

        if raw_ts_provenance:
            prev_raw_ts = merged_attrs.get("original_timestamps")
            if not isinstance(prev_raw_ts, dict):
                prev_raw_ts = {}
            prev_raw_ts.update(raw_ts_provenance)
            merged_attrs["original_timestamps"] = prev_raw_ts
        if ts_warnings:
            merged_attrs["timestamp_validation_warning"] = "; ".join(ts_warnings)
        if invalid_ts_raw:
            merged_attrs["invalid_timestamp_raw"] = invalid_ts_raw
        if has_future_ts:
            merged_attrs["has_future_timestamp"] = True

        # Non-conflated CVE attributes for vulnerability entities (Phase 2B.3 Workstream A)
        if etype == "vulnerability":
            existing_sources: List[str] = []
            if not is_new:
                existing_sources = [
                    str(r[0])
                    for r in self.conn.execute(
                        "SELECT source_id FROM entity_observations WHERE entity_id = ?",
                        (entity_id,),
                    ).fetchall()
                ]

            cve_eval = validate_cve_id(
                raw_name,
                source_id=source_id,
                existing_sources=existing_sources,
                in_cisa_kev=merged_attrs.get("in_cisa_kev"),
                kev_snapshot_timestamp=merged_attrs.get("kev_snapshot_timestamp"),
                kev_snapshot_version=merged_attrs.get("kev_snapshot_version"),
                nvd_enriched=merged_attrs.get("nvd_enriched"),
                cvss_v3_score=merged_attrs.get("cvss_v3_score"),
                severity=merged_attrs.get("severity"),
                exploitation_status=merged_attrs.get("exploitation_status"),
                source_reliability=src_rel,
            )
            merged_attrs["cve_syntax_status"] = "VALID_FORMAT"
            merged_attrs["cve_existence_status"] = cve_eval["existence_status"]
            merged_attrs["cve_validation_state"] = cve_eval["validation_state"]
            merged_attrs["existence_verified_by"] = cve_eval["existence_verified_by"]
            if "in_cisa_kev" in merged_attrs and merged_attrs["in_cisa_kev"] is None:
                pass
            elif cve_eval["in_cisa_kev"] is not None:
                merged_attrs["in_cisa_kev"] = cve_eval["in_cisa_kev"]
            else:
                merged_attrs.setdefault("in_cisa_kev", None)
            if cve_eval.get("kev_check_status"):
                merged_attrs["kev_check_status"] = cve_eval["kev_check_status"]
            if cve_eval.get("kev_snapshot_timestamp"):
                merged_attrs["kev_snapshot_timestamp"] = cve_eval["kev_snapshot_timestamp"]
            if cve_eval.get("kev_snapshot_version"):
                merged_attrs["kev_snapshot_version"] = cve_eval["kev_snapshot_version"]
            if cve_eval["nvd_enriched"] is not None:
                merged_attrs["nvd_enriched"] = cve_eval["nvd_enriched"]
            if cve_eval["exploitation_status"] != "UNKNOWN" or "exploitation_status" not in merged_attrs:
                merged_attrs["exploitation_status"] = cve_eval["exploitation_status"]
            if cve_eval["severity"] != "UNKNOWN" or "severity" not in merged_attrs:
                merged_attrs["severity"] = cve_eval["severity"]

        # If this is a shared hosting/cloud provider infrastructure entity, record provider context
        if etype == "infrastructure" and is_shared_cloud_or_hosting_provider(
            raw_name, sub_type, merged_attrs
        ):
            asn_info = classify_hosting_provider_asn(
                raw_name, explicit_asn=merged_attrs.get("verified_asn")
            )
            merged_attrs.setdefault("infrastructure_role", "shared_hosting_provider")
            merged_attrs.setdefault("is_shared_provider", True)
            if asn_info["asn_handle"]:
                merged_attrs.setdefault("asn_handle", asn_info["asn_handle"])
            if asn_info["provider_organization"]:
                merged_attrs.setdefault("provider_organization", asn_info["provider_organization"])
            if asn_info["provider_category"] != "unknown":
                merged_attrs.setdefault("provider_category", asn_info["provider_category"])
            if asn_info["verified_asn"]:
                merged_attrs.setdefault("verified_asn", asn_info["verified_asn"])

        desc_final = description.strip() if description else (existing["description"] if existing else "")
        first_seen = existing["first_seen_at"] if existing else collected_now
        last_seen = max(str(existing["last_seen_at"]), collected_now) if existing else collected_now
        revoked_flag = 1 if (is_revoked or (existing and existing["is_revoked"])) else 0
        warn_final = warninglist_hit or (existing["warninglist_match"] if existing else None)
        orig_final = (existing["original_value"] if existing and existing["original_value"] else None) or raw_input

        ent_first_obs = (existing["first_observed_at"] if existing else None) or obs_first
        if existing and existing["first_observed_at"] and obs_first:
            ent_first_obs = min(str(existing["first_observed_at"]), obs_first)
        ent_last_obs = (existing["last_observed_at"] if existing else None) or obs_last
        if existing and existing["last_observed_at"] and obs_last:
            ent_last_obs = max(str(existing["last_observed_at"]), obs_last)

        ent_first_rep = (existing["first_reported_at"] if existing else None) or rep_first
        if existing and existing["first_reported_at"] and rep_first:
            ent_first_rep = min(str(existing["first_reported_at"]), rep_first)
        ent_last_rep = (existing["last_reported_at"] if existing else None) or rep_last
        if existing and existing["last_reported_at"] and rep_last:
            ent_last_rep = max(str(existing["last_reported_at"]), rep_last)

        if etype in CLOUD_ENTITY_TYPES:
            if norm_cloud_provider:
                merged_attrs.setdefault("provider", norm_cloud_provider)
            if norm_cloud_tenant:
                merged_attrs.setdefault("tenant_id", norm_cloud_tenant)
            if norm_cloud_scope:
                merged_attrs.setdefault("account_scope_id", norm_cloud_scope)
            if norm_cloud_subtype:
                merged_attrs.setdefault("entity_subtype", norm_cloud_subtype)
            if norm_cloud_native_id:
                merged_attrs.setdefault("native_id", norm_cloud_native_id)
            if norm_cloud_raw_native_id:
                merged_attrs.setdefault("raw_native_id", norm_cloud_raw_native_id)
            if norm_cloud_display_name:
                merged_attrs.setdefault("display_name", norm_cloud_display_name)
            if norm_cloud_region:
                merged_attrs.setdefault("region", norm_cloud_region)

        if etype == "cloud-policy" and norm_cloud_native_id and is_commodity_cloud_policy(norm_cloud_native_id):
            merged_attrs["is_commodity_policy"] = True
            merged_attrs["dampen_correlation"] = True

        # Centralized write-time intelligence domain classification invariant
        from cti.domains import DOMAIN_ORDER, classify_intel_domains

        url_hint = str(merged_attrs.get("url") or "")
        inferred_domains = classify_intel_domains(
            text=f"{raw_name} {desc_final} {url_hint}",
            source_id=source_id,
            entity_type=etype,
            sub_type=sub_type,
            tags=tags or (),
            attributes=merged_attrs,
        )
        if inferred_domains:
            prev_domains = [
                d for d in (merged_attrs.get("intel_domains") or [])
                if d in DOMAIN_ORDER
            ]
            union_set = set(prev_domains) | set(inferred_domains)
            primary_dom = str(merged_attrs.get("primary_domain") or "")
            if primary_dom not in union_set:
                primary_dom = inferred_domains[0]
            ordered_domains = [primary_dom] + [
                d for d in DOMAIN_ORDER if d in union_set and d != primary_dom
            ]
            merged_attrs["intel_domains"] = ordered_domains
            merged_attrs["primary_domain"] = ordered_domains[0]

        ent_cols = {col[1] for col in self.conn.execute("PRAGMA table_info(entities)").fetchall()}
        has_cloud_cols = "provider" in ent_cols

        with self.conn:
            if is_new:
                if has_cloud_cols:
                    self.conn.execute(
                        """
                        INSERT INTO entities (
                            id, entity_type, canonical_name, original_value, sub_type, description,
                            attributes_json, first_reported_at, last_reported_at,
                            first_observed_at, last_observed_at, first_seen_at, last_seen_at,
                            last_collected_at, source_reliability, information_credibility,
                            is_revoked, warninglist_match,
                            provider, tenant_id, account_scope_id, entity_subtype,
                            native_id, raw_native_id, display_name, region
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            entity_id,
                            etype,
                            raw_name,
                            orig_final,
                            sub_type,
                            desc_final,
                            json.dumps(merged_attrs),
                            ent_first_rep,
                            ent_last_rep,
                            ent_first_obs,
                            ent_last_obs,
                            first_seen,
                            last_seen,
                            collected_now,
                            src_rel,
                            obs_cred,
                            revoked_flag,
                            warn_final,
                            norm_cloud_provider,
                            norm_cloud_tenant,
                            norm_cloud_scope,
                            norm_cloud_subtype,
                            norm_cloud_native_id,
                            norm_cloud_raw_native_id,
                            norm_cloud_display_name,
                            norm_cloud_region,
                        ),
                    )
                else:
                    self.conn.execute(
                        """
                        INSERT INTO entities (
                            id, entity_type, canonical_name, original_value, sub_type, description,
                            attributes_json, first_reported_at, last_reported_at,
                            first_observed_at, last_observed_at, first_seen_at, last_seen_at,
                            last_collected_at, source_reliability, information_credibility,
                            is_revoked, warninglist_match
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            entity_id,
                            etype,
                            raw_name,
                            orig_final,
                            sub_type,
                            desc_final,
                            json.dumps(merged_attrs),
                            ent_first_rep,
                            ent_last_rep,
                            ent_first_obs,
                            ent_last_obs,
                            first_seen,
                            last_seen,
                            collected_now,
                            src_rel,
                            obs_cred,
                            revoked_flag,
                            warn_final,
                        ),
                    )
            else:
                if has_cloud_cols:
                    self.conn.execute(
                        """
                        UPDATE entities
                        SET original_value = COALESCE(original_value, ?),
                            sub_type = CASE WHEN sub_type = '' THEN ? ELSE sub_type END,
                            description = COALESCE(NULLIF(?, ''), description),
                            attributes_json = ?,
                            first_reported_at = ?,
                            last_reported_at = ?,
                            first_observed_at = ?,
                            last_observed_at = ?,
                            last_seen_at = ?,
                            last_collected_at = ?,
                            is_revoked = ?,
                            warninglist_match = COALESCE(warninglist_match, ?),
                            provider = COALESCE(provider, ?),
                            tenant_id = COALESCE(tenant_id, ?),
                            account_scope_id = COALESCE(account_scope_id, ?),
                            entity_subtype = COALESCE(entity_subtype, ?),
                            native_id = COALESCE(native_id, ?),
                            raw_native_id = COALESCE(raw_native_id, ?),
                            display_name = COALESCE(?, display_name),
                            region = COALESCE(?, region)
                        WHERE id = ?
                        """,
                        (
                            orig_final,
                            sub_type,
                            desc_final,
                            json.dumps(merged_attrs),
                            ent_first_rep,
                            ent_last_rep,
                            ent_first_obs,
                            ent_last_obs,
                            last_seen,
                            collected_now,
                            revoked_flag,
                            warn_final,
                            norm_cloud_provider,
                            norm_cloud_tenant,
                            norm_cloud_scope,
                            norm_cloud_subtype,
                            norm_cloud_native_id,
                            norm_cloud_raw_native_id,
                            norm_cloud_display_name,
                            norm_cloud_region,
                            entity_id,
                        ),
                    )
                else:
                    self.conn.execute(
                        """
                        UPDATE entities
                        SET original_value = COALESCE(original_value, ?),
                            sub_type = CASE WHEN sub_type = '' THEN ? ELSE sub_type END,
                            description = COALESCE(NULLIF(?, ''), description),
                            attributes_json = ?,
                            first_reported_at = ?,
                            last_reported_at = ?,
                            first_observed_at = ?,
                            last_observed_at = ?,
                            last_seen_at = ?,
                            last_collected_at = ?,
                            is_revoked = ?,
                            warninglist_match = COALESCE(warninglist_match, ?)
                        WHERE id = ?
                        """,
                        (
                            orig_final,
                            sub_type,
                            desc_final,
                            json.dumps(merged_attrs),
                            ent_first_rep,
                            ent_last_rep,
                            ent_first_obs,
                            ent_last_obs,
                            last_seen,
                            collected_now,
                            revoked_flag,
                            warn_final,
                            entity_id,
                        ),
                    )

            if etype in CLOUD_ENTITY_TYPES and norm_cloud_provider:
                try:
                    self.conn.execute(
                        """
                        INSERT INTO cloud_metadata (
                            entity_id, entity_type, provider, tenant_id, account_scope_id,
                            entity_subtype, native_id, raw_native_id, display_name, region,
                            attributes_json, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(entity_id) DO UPDATE SET
                            provider = excluded.provider,
                            tenant_id = excluded.tenant_id,
                            account_scope_id = excluded.account_scope_id,
                            entity_subtype = excluded.entity_subtype,
                            native_id = excluded.native_id,
                            raw_native_id = excluded.raw_native_id,
                            display_name = COALESCE(excluded.display_name, cloud_metadata.display_name),
                            region = COALESCE(excluded.region, cloud_metadata.region),
                            attributes_json = excluded.attributes_json,
                            updated_at = excluded.updated_at
                        """,
                        (
                            entity_id,
                            etype,
                            norm_cloud_provider,
                            norm_cloud_tenant or "UNSCOPED",
                            norm_cloud_scope or "UNSCOPED",
                            norm_cloud_subtype or sub_type,
                            norm_cloud_native_id or raw_name,
                            norm_cloud_raw_native_id or raw_name,
                            norm_cloud_display_name or raw_name,
                            norm_cloud_region,
                            json.dumps(merged_attrs),
                            collected_now,
                            collected_now,
                        ),
                    )
                except sqlite3.OperationalError:
                    pass

            # Record aliases in `entity_aliases` ONLY for non-report/non-indicator entities.
            # Report titles and raw indicator URLs/observables are preserved in `canonical_name`
            # and `original_value`, never auto-registered as entity aliases.
            if etype not in ("report", "indicator"):
                self.add_alias(entity_id, raw_name, source_id, entity_type=etype)
                if raw_input and raw_input.strip() and raw_input.strip() != raw_name:
                    self.add_alias(entity_id, raw_input.strip(), source_id, entity_type=etype)
                for al in aliases or []:
                    if al and al.strip():
                        self.add_alias(entity_id, al.strip(), source_id, entity_type=etype)
            else:
                for al in aliases or []:
                    al_clean = (al or "").strip()
                    if not al_clean:
                        continue
                    al_lower = al_clean.lower()
                    if al_lower.startswith(("http://", "https://", "hxxp://", "hxxps://")):
                        continue
                    if al_lower in (raw_name.lower(), (raw_input or "").strip().lower()):
                        continue
                    self.add_alias(entity_id, al_clean, source_id, entity_type=etype)

            # Upsert per-source observation summary in `entity_observations`
            obs_row = self.conn.execute(
                """
                SELECT observed_value, tags_json, attributes_json, first_observed_at, last_observed_at,
                       original_value, information_credibility, credibility_note,
                       source_claim_status, is_benign_claim, published_at, evidence_reference
                FROM entity_observations
                WHERE entity_id = ? AND source_id = ?
                """,
                (entity_id, source_id),
            ).fetchone()
            existing_tags = json.loads(obs_row["tags_json"]) if obs_row and obs_row["tags_json"] else []
            domain_tags = [f"domain:{d}" for d in (merged_attrs.get("intel_domains") or [])]
            combined_tags = sorted(set(existing_tags) | set(tags or []) | set(domain_tags))
            existing_obs_attrs = json.loads(obs_row["attributes_json"]) if obs_row and obs_row["attributes_json"] else {}
            prior_obs_attrs = dict(existing_obs_attrs) if isinstance(existing_obs_attrs, dict) else {}
            if attributes:
                for k, v in attributes.items():
                    if v is not None and v != "" and v != []:
                        existing_obs_attrs[k] = v

            eo_first_obs = (obs_row["first_observed_at"] if obs_row else None) or obs_first
            if obs_row and obs_row["first_observed_at"] and obs_first:
                eo_first_obs = min(str(obs_row["first_observed_at"]), obs_first)
            eo_last_obs = obs_last or (obs_row["last_observed_at"] if obs_row else None)
            if obs_row and obs_row["last_observed_at"] and obs_last:
                eo_last_obs = max(str(obs_row["last_observed_at"]), obs_last)
            eo_orig = (obs_row["original_value"] if obs_row and obs_row["original_value"] else None) or raw_input
            eo_cred = obs_cred if obs_cred != "UNKNOWN" else (str(obs_row["information_credibility"] or "UNKNOWN") if obs_row else "UNKNOWN")
            eo_cred_note = obs_cred_note or (str(obs_row["credibility_note"] or "") if obs_row else "")
            eo_pub = pub_ts or (obs_row["published_at"] if obs_row else None)
            eo_ev_ref = evidence_reference or (obs_row["evidence_reference"] if obs_row else None)

            is_unchanged_repeat = bool(
                obs_row is not None
                and str(obs_row["observed_value"] or "") == raw_name
                and combined_tags == sorted(set(existing_tags))
                and existing_obs_attrs == prior_obs_attrs
                and str(obs_row["source_claim_status"] or "REPORTED").upper() == source_claim_status.upper()
                and int(obs_row["is_benign_claim"] or 0) == (1 if is_benign_claim else 0)
                and eo_cred == str(obs_row["information_credibility"] or "UNKNOWN")
                and eo_cred_note == str(obs_row["credibility_note"] or "")
                and (not pub_ts or pub_ts == str(obs_row["published_at"] or ""))
                and (not evidence_reference or evidence_reference == str(obs_row["evidence_reference"] or ""))
                and (not obs_first or (obs_row["first_observed_at"] is not None and obs_first >= str(obs_row["first_observed_at"])))
                and (not obs_last or (obs_row["last_observed_at"] is not None and obs_last <= str(obs_row["last_observed_at"])))
            )

            self.conn.execute(
                """
                INSERT OR REPLACE INTO entity_observations (
                    entity_id, source_id, observed_value, original_value,
                    tags_json, attributes_json, source_reliability, information_credibility,
                    credibility_note, source_claim_status, is_benign_claim, published_at,
                    first_observed_at, last_observed_at, collected_at, evidence_reference
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entity_id,
                    source_id,
                    raw_name,
                    eo_orig,
                    json.dumps(combined_tags),
                    json.dumps(existing_obs_attrs),
                    src_rel,
                    eo_cred,
                    eo_cred_note,
                    source_claim_status.upper(),
                    1 if is_benign_claim else 0,
                    eo_pub,
                    eo_first_obs,
                    eo_last_obs,
                    collected_now,
                    eo_ev_ref,
                ),
            )

            ind_hash: Optional[str] = None
            if etype == "indicator":
                ind_hash = hashlib.sha256(f"{sub_type}:{raw_name}".encode()).hexdigest()[:32]

            # Append immutable provenance record to `observation_history` only on first sight or material change
            if not is_unchanged_repeat:
                self.conn.execute(
                    """
                    INSERT INTO observation_history (
                        entity_id, indicator_hash, source_id, source_name, original_value, normalized_value,
                        indicator_type, threat_type, tags_json, attributes_json,
                        source_reliability, information_credibility, credibility_note, source_claim_status,
                        is_benign_claim, published_at, first_observed_at, last_observed_at,
                        collected_at, source_reference, evidence_snippet, is_backfill, migration_note
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '')
                    """,
                    (
                        entity_id,
                        ind_hash,
                        source_id,
                        src_name,
                        raw_input,
                        raw_name,
                        sub_type or "",
                        str((attributes or {}).get("threat_type") or ""),
                        json.dumps(list(tags or [])),
                        json.dumps(attributes or {}),
                        src_rel,
                        obs_cred,
                        obs_cred_note,
                        source_claim_status.upper(),
                        1 if is_benign_claim else 0,
                        pub_ts,
                        obs_first,
                        obs_last,
                        collected_now,
                        evidence_reference or str((attributes or {}).get("url") or ""),
                        description[:300] if description else f"Observed '{raw_input}' via {src_name}",
                    ),
                )

        self._recompute_entity_score(entity_id)
        if getattr(self, "_fts5_ready", None) is None:
            self._fts5_ready = has_fts5_index(self.conn)
        if self._fts5_ready:
            try:
                index_entity_in_fts5(self.conn, entity_id)
            except sqlite3.Error:
                pass
        return entity_id, is_new

    def _recompute_entity_score(self, entity_id: str) -> None:
        if self.read_only:
            raise RuntimeError("Cannot perform write operation on CTIGraphDB in read-only mode")
        ent = self.conn.execute(
            "SELECT * FROM entities WHERE id = ?", (entity_id,)
        ).fetchone()
        if not ent:
            return

        obs_rows = self.conn.execute(
            """
            SELECT eo.source_id, eo.is_benign_claim,
                   COALESCE(s.admiralty_reliability, eo.source_reliability) AS admiralty_reliability,
                   eo.information_credibility
            FROM entity_observations eo
            LEFT JOIN sources s ON eo.source_id = s.id
            WHERE eo.entity_id = ?
            """,
            (entity_id,),
        ).fetchall()

        ratings = [str(r["admiralty_reliability"] or "UNKNOWN") for r in obs_rows]
        cred_ratings = [str(r["information_credibility"] or "UNKNOWN") for r in obs_rows]
        benign_claims = sum(1 for r in obs_rows if r["is_benign_claim"])
        malicious_claims = sum(1 for r in obs_rows if not r["is_benign_claim"])
        has_conflict = benign_claims > 0 and malicious_claims > 0

        ent_attrs = json.loads(ent["attributes_json"] or "{}")
        if ent["entity_type"] == "indicator":
            # Never substitute local collection time (`last_seen_at`) when an indicator
            # lacks an observation or reporting timestamp.
            effective_ts = (
                ent["last_observed_at"]
                or ent["last_reported_at"]
                or ent["first_observed_at"]
                or ent["first_reported_at"]
                or ent_attrs.get("invalid_timestamp_raw")
            )
        else:
            effective_ts = (
                ent["last_observed_at"]
                or ent["last_reported_at"]
                or ent["first_observed_at"]
                or ent["first_reported_at"]
                or ent["last_seen_at"]
            )

        score_info = compute_entity_confidence(
            entity_type=ent["entity_type"],
            sub_type=ent["sub_type"] or "",
            admiralty_ratings=ratings,
            credibility_ratings=cred_ratings,
            independent_source_count=len(obs_rows),
            last_seen_at=effective_ts,
            is_revoked=bool(ent["is_revoked"]),
            warninglist_match=ent["warninglist_match"],
            has_conflict=has_conflict,
            cve_existence_status=ent_attrs.get("cve_existence_status"),
        )

        best_rel = score_info["source_reliability"]["best_rating"]
        best_cred = score_info["information_credibility"]["best_credibility"]

        with self.conn:
            self.conn.execute(
                """
                UPDATE entities
                SET confidence_score = ?,
                    freshness_score = ?,
                    evidence_credibility_score = ?,
                    operational_relevance_score = ?,
                    source_reliability = ?,
                    information_credibility = ?,
                    score_breakdown_json = ?
                WHERE id = ?
                """,
                (
                    score_info["confidence_score"],
                    score_info["freshness_score"],
                    score_info["evidence_credibility_score"],
                    score_info["operational_relevance_score"],
                    best_rel,
                    best_cred,
                    json.dumps(score_info),
                    entity_id,
                ),
            )

    def upsert_relationship_validity(
        self,
        relationship_id: str,
        valid_from: Optional[str] = None,
        valid_until: Optional[str] = None,
        temporal_status: Optional[str] = None,
        evidence_id: Optional[int] = None,
        source_id: Optional[str] = None,
        evidence_snippet: str = "",
        interval_id: Optional[str] = None,
        reference_time: Optional[dt.datetime] = None,
    ) -> str:
        """
        Record or update a discrete validity interval for a relationship (Phase 4B.2.1 / Phase 4B.2.2.1).
        Supports multiple distinct, non-contiguous intervals for the same relationship.
        Validates interval bounds and temporal assertion status.
        Protects explicit analyst assertions and maintains genuine provenance per source.
        """
        if self.read_only:
            raise RuntimeError("Cannot perform write operation on CTIGraphDB in read-only mode")

        from cti.models import make_validity_interval_id, validate_validity_interval

        val_check = validate_validity_interval(
            valid_from=valid_from,
            valid_until=valid_until,
            temporal_status=temporal_status,
            reference_time=reference_time,
        )
        if not val_check["is_valid"]:
            raise ValueError(val_check["rejection_reason"])

        norm_from = val_check["valid_from"]
        norm_until = val_check["valid_until"]
        norm_status = val_check["temporal_status"]
        now_ts = now_utc_iso()

        # Defensively sanitize source_id against foreign key failure
        if source_id:
            s_row = self.conn.execute("SELECT 1 FROM sources WHERE id = ?", (source_id,)).fetchone()
            if not s_row:
                source_id = None

        # Defensively sanitize evidence_id against foreign key failure
        if evidence_id is not None:
            e_row = self.conn.execute("SELECT 1 FROM relationship_evidence WHERE id = ?", (evidence_id,)).fetchone()
            if not e_row:
                evidence_id = None

        if interval_id:
            int_id = interval_id
            existing = self.conn.execute(
                "SELECT * FROM relationship_validity WHERE id = ?", (int_id,)
            ).fetchone()
        else:
            # Phase 4B.2.2.1 Provenance Matching:
            # Independent assertions from different sources (or distinct evidence items)
            # must NEVER collapse onto each other.
            base_query = """
                SELECT * FROM relationship_validity
                WHERE relationship_id = ?
                  AND ((valid_from IS NULL AND ? IS NULL) OR valid_from = ?)
                  AND ((valid_until IS NULL AND ? IS NULL) OR valid_until = ?)
                  AND ((source_id IS NULL AND ? IS NULL) OR source_id = ?)
            """
            base_params = [relationship_id, norm_from, norm_from, norm_until, norm_until, source_id, source_id]

            existing = None
            if evidence_id is not None:
                # 1. Exact match on same source AND same evidence
                ev_query = base_query + " AND evidence_id = ?"
                existing = self.conn.execute(ev_query, base_params + [evidence_id]).fetchone()
                if not existing:
                    # 2. Check if an interval exists for this source with matching bounds where evidence_id IS NULL
                    null_ev_query = base_query + " AND evidence_id IS NULL"
                    existing = self.conn.execute(null_ev_query, base_params).fetchone()
            else:
                existing = self.conn.execute(base_query, base_params).fetchone()

            if existing:
                int_id = str(existing["id"])
            else:
                c_row = self.conn.execute(
                    "SELECT COUNT(*) FROM relationship_validity WHERE relationship_id = ?",
                    (relationship_id,),
                ).fetchone()
                seq = (c_row[0] if c_row else 0) + 1
                int_id = make_validity_interval_id(
                    relationship_id=relationship_id,
                    valid_from=norm_from,
                    valid_until=norm_until,
                    sequence=seq,
                    source_id=source_id,
                    evidence_id=evidence_id,
                )
                while self.conn.execute("SELECT 1 FROM relationship_validity WHERE id = ?", (int_id,)).fetchone():
                    seq += 1
                    int_id = make_validity_interval_id(
                        relationship_id=relationship_id,
                        valid_from=norm_from,
                        valid_until=norm_until,
                        sequence=seq,
                        source_id=source_id,
                        evidence_id=evidence_id,
                    )

        existing_val = existing or (
            self.conn.execute(
                "SELECT * FROM relationship_validity WHERE id = ?", (int_id,)
            ).fetchone()
            if interval_id
            else None
        )

        with self.conn:
            if existing_val:
                existing_src = str(existing_val["source_id"] or "")
                existing_stat = str(existing_val["temporal_status"] or "UNKNOWN")
                # Phase 4B.2.2.1: Protect explicit analyst assertions from non-analyst overwrite
                if existing_src == "analyst" and existing_stat in ("CURRENT", "HISTORICAL"):
                    if source_id != "analyst":
                        raise ValueError(
                            f"Cannot overwrite explicit analyst assertion ({existing_stat}) from non-analyst source '{source_id}'"
                        )
                    if norm_status == "UNKNOWN" and (temporal_status is None or not str(temporal_status).strip()):
                        norm_status = existing_stat

                self.conn.execute(
                    """
                    UPDATE relationship_validity
                    SET valid_from = ?,
                        valid_until = ?,
                        temporal_status = ?,
                        evidence_id = COALESCE(?, evidence_id),
                        source_id = COALESCE(?, source_id),
                        evidence_snippet = CASE WHEN ? != '' THEN ? ELSE evidence_snippet END,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        norm_from,
                        norm_until,
                        norm_status,
                        evidence_id,
                        source_id,
                        evidence_snippet,
                        evidence_snippet,
                        now_ts,
                        int_id,
                    ),
                )
            else:
                self.conn.execute(
                    """
                    INSERT INTO relationship_validity (
                        id, relationship_id, valid_from, valid_until, temporal_status,
                        evidence_id, source_id, evidence_snippet, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        int_id,
                        relationship_id,
                        norm_from,
                        norm_until,
                        norm_status,
                        evidence_id,
                        source_id,
                        evidence_snippet,
                        now_ts,
                        now_ts,
                    ),
                )

        return int_id

    def upsert_relationship(
        self,
        *,
        source_id: str,
        relationship_type: str,
        target_id: str,
        evidence_source_id: str,
        epistemic_claim: str = "REPORTED",
        source_status: Optional[str] = None,
        evidence_snippet: str,
        evidence_grade: int = 3,
        information_credibility: str = "UNKNOWN",
        credibility_note: str = "",
        report_entity_id: Optional[str] = None,
        source_reference: str = "",
        analytical_notes: str = "",
        analyst_interpretation: str = "",
        needs_review: bool = False,
        is_contradiction: bool = False,
        observed_at: Optional[str] = None,
        published_at: Optional[str] = None,
        first_observed_at: Optional[str] = None,
        last_observed_at: Optional[str] = None,
        first_reported_at: Optional[str] = None,
        last_reported_at: Optional[str] = None,
        collected_at: Optional[str] = None,
        via_commodity_tool: bool = False,
        allow_legacy_review: bool = False,
        valid_from: Optional[str] = None,
        valid_until: Optional[str] = None,
        temporal_status: Optional[str] = None,
        reference_time: Optional[dt.datetime] = None,
        cross_account: bool = False,
        relationship_attributes: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, bool]:
        """
        Create or update an evidence-backed relationship between two entities.
        Separates `source_status` (source-reported claim) from `epistemic_status`
        (CloudSentinel analytical conclusion) and separates observation/reporting/collection
        timestamps without inventing missing timestamps.
        Validates relationship against RELATIONSHIP_TYPE_REGISTRY and entity endpoints.
        """
        if self.read_only:
            raise RuntimeError("Cannot perform write operation on CTIGraphDB in read-only mode")

        # Phase 4B.2.2.1 Timestamp Validation (Workstream C):
        # Validate all explicit caller timestamps, reject inverted observation/reporting ranges,
        # normalize to UTC ISO-8601, and preserve NULL values without partial mutation.
        from cti.scoring import parse_and_validate_timestamp

        def _validate_and_norm_ts(val: Optional[str], field_name: str) -> Tuple[Optional[str], Optional[dt.datetime]]:
            if val is None or not str(val).strip():
                return None, None
            info = parse_and_validate_timestamp(str(val).strip(), reference_time=reference_time)
            if not info["is_valid"]:
                raise ValueError(f"Invalid timestamp for {field_name} '{val}': {info.get('warning') or 'malformed'}")
            return str(info["normalized_utc"]), info["datetime_utc"]

        norm_obs_first, dt_obs_first = _validate_and_norm_ts(first_observed_at, "first_observed_at")
        norm_obs_last, dt_obs_last = _validate_and_norm_ts(last_observed_at, "last_observed_at")
        norm_observed, dt_observed = _validate_and_norm_ts(observed_at, "observed_at")
        norm_pub_ts, dt_published = _validate_and_norm_ts(published_at, "published_at")
        norm_rep_first, dt_rep_first = _validate_and_norm_ts(first_reported_at, "first_reported_at")
        norm_rep_last, dt_rep_last = _validate_and_norm_ts(last_reported_at, "last_reported_at")
        norm_collected, _ = _validate_and_norm_ts(collected_at, "collected_at")
        norm_val_from, _ = _validate_and_norm_ts(valid_from, "valid_from")
        norm_val_until, _ = _validate_and_norm_ts(valid_until, "valid_until")

        # Inversion checks on explicit observation timestamps
        eff_obs_first_dt = dt_obs_first or dt_observed
        eff_obs_last_dt = dt_obs_last or dt_observed
        if eff_obs_first_dt and eff_obs_last_dt and eff_obs_first_dt > eff_obs_last_dt:
            raise ValueError(
                f"first_observed_at ({norm_obs_first or norm_observed}) cannot be after last_observed_at ({norm_obs_last or norm_observed})"
            )

        # Inversion checks on explicit reporting timestamps
        eff_rep_first_dt = dt_rep_first or dt_published
        eff_rep_last_dt = dt_rep_last or dt_published
        if eff_rep_first_dt and eff_rep_last_dt and eff_rep_first_dt > eff_rep_last_dt:
            raise ValueError(
                f"first_reported_at ({norm_rep_first or norm_pub_ts}) cannot be after last_reported_at ({norm_rep_last or norm_pub_ts})"
            )

        rel_type = (relationship_type or "").strip().upper()

        # Look up endpoint entities
        src_ent = self.conn.execute(
            "SELECT * FROM entities WHERE id = ?", (source_id,)
        ).fetchone()
        tgt_ent = self.conn.execute(
            "SELECT * FROM entities WHERE id = ?", (target_id,)
        ).fetchone()

        src_type = str(src_ent["entity_type"]) if src_ent else None
        tgt_type = str(tgt_ent["entity_type"]) if tgt_ent else None

        src_prov = None
        src_tenant = None
        src_scope = None
        src_sub = None
        tgt_prov = None
        tgt_tenant = None
        tgt_scope = None
        tgt_sub = None
        if src_ent:
            s_keys = src_ent.keys()
            src_prov = src_ent["provider"] if "provider" in s_keys and src_ent["provider"] else None
            src_tenant = src_ent["tenant_id"] if "tenant_id" in s_keys and src_ent["tenant_id"] else None
            src_scope = src_ent["account_scope_id"] if "account_scope_id" in s_keys and src_ent["account_scope_id"] else None
            src_sub = src_ent["entity_subtype"] if "entity_subtype" in s_keys and src_ent["entity_subtype"] else (src_ent["sub_type"] if "sub_type" in s_keys else None)
            if src_ent["attributes_json"]:
                try:
                    s_attrs = json.loads(src_ent["attributes_json"])
                    src_prov = src_prov or s_attrs.get("provider")
                    src_tenant = src_tenant or s_attrs.get("tenant_id")
                    src_scope = src_scope or s_attrs.get("account_scope_id")
                    src_sub = src_sub or s_attrs.get("entity_subtype") or s_attrs.get("sub_type")
                except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError):
                    pass
        if tgt_ent:
            t_keys = tgt_ent.keys()
            tgt_prov = tgt_ent["provider"] if "provider" in t_keys and tgt_ent["provider"] else None
            tgt_tenant = tgt_ent["tenant_id"] if "tenant_id" in t_keys and tgt_ent["tenant_id"] else None
            tgt_scope = tgt_ent["account_scope_id"] if "account_scope_id" in t_keys and tgt_ent["account_scope_id"] else None
            tgt_sub = tgt_ent["entity_subtype"] if "entity_subtype" in t_keys and tgt_ent["entity_subtype"] else (tgt_ent["sub_type"] if "sub_type" in t_keys else None)
            if tgt_ent["attributes_json"]:
                try:
                    t_attrs = json.loads(tgt_ent["attributes_json"])
                    tgt_prov = tgt_prov or t_attrs.get("provider")
                    tgt_tenant = tgt_tenant or t_attrs.get("tenant_id")
                    tgt_scope = tgt_scope or t_attrs.get("account_scope_id")
                    tgt_sub = tgt_sub or t_attrs.get("entity_subtype") or t_attrs.get("sub_type")
                except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError):
                    pass

        rel_check = validate_relationship_record(
            relationship_type=rel_type,
            source_entity_type=src_type,
            target_entity_type=tgt_type,
            source_id=source_id,
            target_id=target_id,
            evidence_snippet=evidence_snippet,
            source_provider=src_prov,
            target_provider=tgt_prov,
            source_tenant_id=src_tenant,
            target_tenant_id=tgt_tenant,
            source_account_scope_id=src_scope,
            target_account_scope_id=tgt_scope,
            source_entity_subtype=src_sub,
            target_entity_subtype=tgt_sub,
            cross_account=cross_account,
            relationship_attributes=relationship_attributes,
        )

        if not rel_check["is_valid"]:
            if allow_legacy_review or needs_review:
                epistemic_claim = "UNVERIFIED"
                needs_review = True
                vocab_warn = f"[VOCABULARY_WARNING: {rel_check['rejection_reason']}]"
                analytical_notes = f"{vocab_warn} {analytical_notes}".strip()
            else:
                raise ValueError(rel_check["rejection_reason"])

        evidence_source_id = normalize_source_id(evidence_source_id)
        ev_cred, ev_cred_note = validate_information_credibility(
            information_credibility, credibility_note
        )
        claim = epistemic_claim.strip().upper()
        src_claim = (source_status or claim).strip().upper()
        rel_id = make_relationship_id(source_id, rel_type, target_id)
        collected_now = (collected_at.strip() if collected_at and collected_at.strip() else None) or norm_val_from or now_utc_iso()

        obs_first = norm_obs_first or norm_observed or norm_val_from
        obs_last = norm_obs_last or norm_observed or norm_val_from
        pub_ts = norm_pub_ts or norm_val_from
        rep_first = norm_rep_first or pub_ts
        rep_last = norm_rep_last or pub_ts

        src_row = self.conn.execute(
            "SELECT admiralty_reliability FROM sources WHERE id = ?",
            (evidence_source_id,),
        ).fetchone()
        src_rel = str(src_row["admiralty_reliability"] or "UNKNOWN") if src_row else "UNKNOWN"

        existing = self.conn.execute(
            "SELECT * FROM relationships WHERE id = ?", (rel_id,)
        ).fetchone()
        is_new = existing is None
        commodity_flag_val = 1 if via_commodity_tool else 0

        if is_new:
            best_status = claim
            first_seen = collected_now
            last_seen = collected_now
            conflict_flag = 1 if is_contradiction else 0
            review_flag = 1 if (needs_review or claim == "UNVERIFIED") else 0
            notes_final = analytical_notes or (json.dumps(relationship_attributes) if relationship_attributes else "")
            r_first_obs = obs_first
            r_last_obs = obs_last
            r_first_rep = rep_first
            r_last_rep = rep_last
        else:
            old_status = str(existing["epistemic_status"] or "REPORTED")
            existing_commodity = int(dict(existing).get("via_commodity_tool") or 0)
            commodity_flag_val = 1 if (existing_commodity == 1 or via_commodity_tool) else 0

            # If the existing relationship was explicitly flagged for review as UNVERIFIED
            # (e.g., by migration cleanup), do not automatically promote it unless new
            # CONFIRMED evidence is supplied.
            if existing["needs_review"] and old_status == "UNVERIFIED" and claim != "CONFIRMED":
                best_status = "UNVERIFIED"
                review_flag = 1
            else:
                best_status = (
                    claim
                    if EPISTEMIC_RANK.get(claim, 1) >= EPISTEMIC_RANK.get(old_status, 1)
                    else old_status
                )
                review_flag = 1 if (existing["needs_review"] or needs_review or best_status == "UNVERIFIED") else 0

            first_seen = existing["first_seen_at"]
            last_seen = max(str(existing["last_seen_at"]), collected_now)
            conflict_flag = 1 if (existing["has_conflict"] or is_contradiction) else 0
            notes_final = analytical_notes or (json.dumps(relationship_attributes) if relationship_attributes else str(existing["analytical_notes"] or ""))
            if existing["first_observed_at"] and obs_first:
                r_first_obs = min(str(existing["first_observed_at"]), obs_first)
            else:
                r_first_obs = existing["first_observed_at"] or obs_first

            if existing["last_observed_at"] and obs_last:
                r_last_obs = max(str(existing["last_observed_at"]), obs_last)
            else:
                r_last_obs = obs_last or existing["last_observed_at"]

            if existing["first_reported_at"] and rep_first:
                r_first_rep = min(str(existing["first_reported_at"]), rep_first)
            else:
                r_first_rep = existing["first_reported_at"] or rep_first

            if existing["last_reported_at"] and rep_last:
                r_last_rep = max(str(existing["last_reported_at"]), rep_last)
            else:
                r_last_rep = rep_last or existing["last_reported_at"]

        ev_observed = norm_observed or obs_last or obs_first or None

        with self.conn:
            if is_new:
                self.conn.execute(
                    """
                    INSERT INTO relationships (
                        id, source_id, relationship_type, target_id,
                        source_status, epistemic_status, first_observed_at, last_observed_at,
                        first_reported_at, last_reported_at, first_seen_at, last_seen_at,
                        created_at, analytical_notes, needs_review, has_conflict, via_commodity_tool
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rel_id,
                        source_id,
                        rel_type,
                        target_id,
                        src_claim,
                        best_status,
                        r_first_obs,
                        r_last_obs,
                        r_first_rep,
                        r_last_rep,
                        first_seen,
                        last_seen,
                        collected_now,
                        notes_final,
                        review_flag,
                        conflict_flag,
                        commodity_flag_val,
                    ),
                )
            else:
                self.conn.execute(
                    """
                    UPDATE relationships
                    SET source_status = COALESCE(source_status, ?),
                        epistemic_status = ?,
                        first_observed_at = ?,
                        last_observed_at = ?,
                        first_reported_at = ?,
                        last_reported_at = ?,
                        last_seen_at = ?,
                        analytical_notes = ?,
                        needs_review = ?,
                        has_conflict = ?,
                        via_commodity_tool = ?
                    WHERE id = ?
                    """,
                    (
                        src_claim,
                        best_status,
                        r_first_obs,
                        r_last_obs,
                        r_first_rep,
                        r_last_rep,
                        last_seen,
                        notes_final,
                        review_flag,
                        conflict_flag,
                        commodity_flag_val,
                        rel_id,
                    ),
                )

            try:
                safe_ev_grade = max(1, min(5, int(evidence_grade)))
            except (TypeError, ValueError):
                safe_ev_grade = 3
            ev_cur = self.conn.execute(
                """
                INSERT OR IGNORE INTO relationship_evidence (
                    relationship_id, source_id, report_entity_id, source_reference,
                    epistemic_claim, evidence_snippet, evidence_grade,
                    source_reliability, information_credibility, credibility_note,
                    analyst_interpretation, is_contradiction, published_at,
                    first_observed_at, last_observed_at, observed_at, collected_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rel_id,
                    evidence_source_id,
                    report_entity_id,
                    source_reference,
                    claim,
                    evidence_snippet.strip()[:600],
                    safe_ev_grade,
                    src_rel,
                    ev_cred,
                    ev_cred_note,
                    analyst_interpretation or analytical_notes,
                    1 if is_contradiction else 0,
                    norm_pub_ts or norm_val_from,
                    obs_first,
                    obs_last,
                    ev_observed,
                    norm_collected or (norm_val_from if valid_from else None),
                ),
            )

            ev_id = ev_cur.lastrowid
            if not ev_id or ev_id == 0:
                ev_row = self.conn.execute(
                    """
                    SELECT id FROM relationship_evidence
                    WHERE relationship_id = ? AND source_id = ? AND epistemic_claim = ? AND evidence_snippet = ?
                    ORDER BY id DESC LIMIT 1
                    """,
                    (rel_id, evidence_source_id, claim, evidence_snippet.strip()[:600]),
                ).fetchone()
                ev_id = ev_row["id"] if ev_row else None

            # Persist validity interval (Phase 4B.2.1 / Phase 4B.2.2.1 / Phase 4B.3.2 / Phase 4B.3.3E.1)
            val_f = norm_val_from
            val_u = norm_val_until
            t_stat = (temporal_status.strip().upper() if temporal_status and temporal_status.strip() else None)

            if rel_type in STRUCTURAL_CLOUD_RELATIONSHIPS:
                if val_f is None:
                    val_f = obs_first or norm_observed or norm_collected
                if t_stat is None:
                    t_stat = "CURRENT" if val_u is None else "HISTORICAL"
            elif rel_type == "ASSUMED_IDENTITY":
                if val_f is None:
                    val_f = obs_last or obs_first or norm_observed or norm_collected
                if val_u is not None:
                    if t_stat is None:
                        t_stat = "HISTORICAL"
                else:
                    if t_stat is None:
                        t_stat = "UNKNOWN"
            elif rel_type in BEHAVIORAL_CLOUD_RELATIONSHIPS:
                if val_f is None:
                    val_f = obs_last or obs_first or norm_observed or norm_collected
                if val_u is None:
                    val_u = val_f
                if t_stat is None:
                    t_stat = "HISTORICAL"
            elif val_f is None and val_u is None and t_stat is None:
                if obs_last:
                    val_f = obs_first
                    val_u = obs_last
                    t_stat = "HISTORICAL"
                elif obs_first:
                    val_f = obs_first
                    val_u = None
                    t_stat = "UNKNOWN"
                else:
                    t_stat = "UNKNOWN"

            self.upsert_relationship_validity(
                relationship_id=rel_id,
                valid_from=val_f,
                valid_until=val_u,
                temporal_status=t_stat,
                evidence_id=ev_id,
                source_id=evidence_source_id,
                evidence_snippet=evidence_snippet.strip()[:600],
                reference_time=reference_time,
            )

        self._recompute_relationship_score(
            rel_id, via_commodity_tool=via_commodity_tool
        )
        return rel_id, is_new

    def _recompute_relationship_score(
        self, rel_id: str, via_commodity_tool: Optional[bool] = None
    ) -> None:
        if self.read_only:
            raise RuntimeError("Cannot perform write operation on CTIGraphDB in read-only mode")
        rel = self.conn.execute(
            """
            SELECT r.*,
                   e_src.canonical_name AS src_name,
                   e_src.entity_type AS source_type,
                   e_src.sub_type AS source_sub_type,
                   e_src.attributes_json AS source_attributes_json,
                   e_tgt.canonical_name AS tgt_name,
                   e_tgt.entity_type AS target_type,
                   e_tgt.sub_type AS target_sub_type,
                   e_tgt.attributes_json AS target_attributes_json
            FROM relationships r
            LEFT JOIN entities e_src ON r.source_id = e_src.id
            LEFT JOIN entities e_tgt ON r.target_id = e_tgt.id
            WHERE r.id = ?
            """,
            (rel_id,),
        ).fetchone()
        if not rel:
            return

        rel_dict = dict(rel)
        stored_commodity = bool(rel_dict.get("via_commodity_tool"))
        is_commodity_flag = (
            stored_commodity
            if via_commodity_tool is None
            else (via_commodity_tool or stored_commodity)
        )

        ev_rows = self.conn.execute(
            """
            SELECT re.*, COALESCE(s.admiralty_reliability, re.source_reliability) AS admiralty_reliability
            FROM relationship_evidence re
            LEFT JOIN sources s ON re.source_id = s.id
            WHERE re.relationship_id = ?
            """,
            (rel_id,),
        ).fetchall()

        ratings = [str(r["admiralty_reliability"] or "UNKNOWN") for r in ev_rows]
        cred_ratings = [str(r["information_credibility"] or "UNKNOWN") for r in ev_rows]
        distinct_sources = len({r["source_id"] for r in ev_rows if not r["is_contradiction"]})
        grades = [int(r["evidence_grade"] or 3) for r in ev_rows if not r["is_contradiction"]]
        avg_grade = sum(grades) / len(grades) if grades else 3.0
        has_conflict = bool(rel["has_conflict"]) or any(r["is_contradiction"] for r in ev_rows)

        score_info = compute_relationship_confidence(
            relationship_type=rel["relationship_type"],
            epistemic_status=rel["epistemic_status"],
            source_status=rel["source_status"],
            admiralty_ratings=ratings,
            credibility_ratings=cred_ratings,
            independent_source_count=max(1, distinct_sources),
            avg_evidence_grade=avg_grade,
            has_conflict=has_conflict,
            via_Shared_or_commodity_tool=is_commodity_flag,
            target_name=str(rel["tgt_name"] or ""),
        )
        if is_commodity_flag:
            score_info["confidence_score"] = min(float(score_info["confidence_score"]), 35.0)
            score_info["attribution_confidence_score"] = min(
                float(score_info.get("attribution_confidence_score", score_info["confidence_score"])),
                35.0,
            )
            score_info["confidence_band"] = get_confidence_band(score_info["confidence_score"])

        # Compute diagnostic snapshot of relationship freshness with calculated_at timestamp
        now_dt = dt.datetime.now(dt.timezone.utc)
        calc_at = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        rel_for_freshness = dict(rel_dict)
        rel_for_freshness["evidence"] = [dict(ev) for ev in ev_rows]
        tgt_row = self.conn.execute("SELECT * FROM entities WHERE id = ?", (rel["target_id"],)).fetchone()
        tgt_dict = dict(tgt_row) if tgt_row else None

        freshness_snapshot = compute_relationship_freshness(
            rel_for_freshness,
            counterparty_entity=tgt_dict,
            reference_time=now_dt,
        )
        freshness_snapshot["calculated_at"] = calc_at
        score_info["freshness"] = freshness_snapshot

        with self.conn:
            self.conn.execute(
                """
                UPDATE relationships
                SET confidence_score = ?,
                    attribution_confidence_score = ?,
                    score_breakdown_json = ?,
                    has_conflict = ?,
                    via_commodity_tool = ?
                WHERE id = ?
                """,
                (
                    score_info["confidence_score"],
                    score_info["attribution_confidence_score"],
                    json.dumps(score_info),
                    1 if has_conflict else 0,
                    1 if is_commodity_flag else 0,
                    rel_id,
                ),
            )
            if is_commodity_flag:
                self.conn.execute(
                    "UPDATE relationships SET confidence_score = MIN(confidence_score, 35.0), attribution_confidence_score = MIN(attribution_confidence_score, 35.0) WHERE id = ?",
                    (rel_id,),
                )
            elif rel["needs_review"] and rel["epistemic_status"] == "UNVERIFIED":
                cap = 25.0 if rel["relationship_type"] == "COMMUNICATES_WITH" else 35.0
                self.conn.execute(
                    "UPDATE relationships SET confidence_score = MIN(confidence_score, ?) WHERE id = ?",
                    (cap, rel_id),
                )
