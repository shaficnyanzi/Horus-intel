"""CTIGraphDB lookup, batch retrieval, graph summary, and integrity audit queries."""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Dict, List, Optional, Sequence

from cti.models import (
    is_cloud_platform_term,
    is_generic_or_dictionary_term,
    validate_entity_record,
    validate_relationship_record,
)




class _QueryMixin:
    def get_relationship_validity_intervals(
        self, relationship_id: str
    ) -> List[Dict[str, Any]]:
        """
        Fetch all validity intervals for a relationship ordered chronologically (Phase 4B.2.1).
        """
        rows = self.conn.execute(
            """
            SELECT rv.*, s.name AS source_name
            FROM relationship_validity rv
            LEFT JOIN sources s ON rv.source_id = s.id
            WHERE rv.relationship_id = ?
            ORDER BY
                CASE WHEN rv.valid_from IS NULL THEN 1 ELSE 0 END,
                rv.valid_from ASC,
                rv.valid_until ASC,
                rv.created_at ASC
            """,
            (relationship_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_batch_relationship_validity_intervals(
        self, relationship_ids: Sequence[str], chunk_size: int = 500
    ) -> Dict[str, List[Dict[str, Any]]]:
        """
        Batch fetch all validity intervals for a collection of relationship IDs (Phase 4B.2.4).
        Safely chunks input identifiers to respect SQLite parameter limits.
        Returns a mapping of relationship_id -> list of validity interval dicts,
        preserving chronological ordering matching get_relationship_validity_intervals().
        """
        rel_ids = [str(rid) for rid in relationship_ids if rid]
        if not rel_ids:
            return {}

        results: Dict[str, List[Dict[str, Any]]] = {rid: [] for rid in rel_ids}
        unique_ids = list(dict.fromkeys(rel_ids))

        for i in range(0, len(unique_ids), chunk_size):
            chunk = unique_ids[i : i + chunk_size]
            placeholders = ",".join("?" * len(chunk))
            rows = self.conn.execute(
                f"""
                SELECT rv.*, s.name AS source_name
                FROM relationship_validity rv
                LEFT JOIN sources s ON rv.source_id = s.id
                WHERE rv.relationship_id IN ({placeholders})
                ORDER BY
                    rv.relationship_id ASC,
                    CASE WHEN rv.valid_from IS NULL THEN 1 ELSE 0 END,
                    rv.valid_from ASC,
                    rv.valid_until ASC,
                    rv.created_at ASC
                """,
                chunk,
            ).fetchall()
            for row in rows:
                row_dict = dict(row)
                rid = str(row_dict["relationship_id"])
                if rid in results:
                    results[rid].append(row_dict)

        return results

    def get_batch_relationship_evidence(
        self, relationship_ids: Sequence[str], chunk_size: int = 500
    ) -> Dict[str, List[Dict[str, Any]]]:
        """
        Batch fetch all evidence records for a collection of relationship IDs (Phase 4B.2.4).
        Safely chunks input identifiers to respect SQLite parameter limits.
        Returns a mapping of relationship_id -> list of evidence dicts,
        preserving deterministic ordering (evidence_grade DESC, observed_at DESC).
        """
        rel_ids = [str(rid) for rid in relationship_ids if rid]
        if not rel_ids:
            return {}

        results: Dict[str, List[Dict[str, Any]]] = {rid: [] for rid in rel_ids}
        unique_ids = list(dict.fromkeys(rel_ids))

        for i in range(0, len(unique_ids), chunk_size):
            chunk = unique_ids[i : i + chunk_size]
            placeholders = ",".join("?" * len(chunk))
            rows = self.conn.execute(
                f"""
                SELECT re.*, s.name AS source_name, s.admiralty_reliability
                FROM relationship_evidence re
                LEFT JOIN sources s ON re.source_id = s.id
                WHERE re.relationship_id IN ({placeholders})
                ORDER BY
                    re.relationship_id ASC,
                    re.evidence_grade DESC,
                    re.observed_at DESC
                """,
                chunk,
            ).fetchall()
            for row in rows:
                row_dict = dict(row)
                rid = str(row_dict["relationship_id"])
                if rid in results:
                    results[rid].append(row_dict)

        return results

    def get_relationship_evidence(
        self, relationship_id: str
    ) -> List[Dict[str, Any]]:
        """
        Fetch all evidence records for a single relationship ordered by grade and observation recency (Phase 4B.2.4).
        """
        if not relationship_id:
            return []
        res = self.get_batch_relationship_evidence([relationship_id])
        return res.get(str(relationship_id), [])

    def find_entity(
        self, query: str, entity_type: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """
        Find a single entity by exact ID, unambiguous alias match, canonical name,
        MITRE ID, or unambiguous substring match.
        Never arbitrarily selects an entity when `query` matches an ambiguous alias.
        """
        q = query.strip()
        if not q:
            return None
        etype_filter = entity_type.strip().lower() if entity_type and entity_type.strip() else None

        # 1. Exact entity ID
        if etype_filter:
            row = self.conn.execute(
                "SELECT * FROM entities WHERE id = ? AND entity_type = ?",
                (q, etype_filter),
            ).fetchone()
        else:
            row = self.conn.execute(
                "SELECT * FROM entities WHERE id = ?", (q,)
            ).fetchone()
        if row:
            return dict(row)

        # 2. Exact alias match (abort if alias is ambiguous for the requested scope)
        alias_info = self.get_alias_matches(q, entity_type=etype_filter)
        if alias_info["is_ambiguous"]:
            return None
        if len(alias_info["entity_ids"]) == 1:
            row = self.conn.execute(
                "SELECT * FROM entities WHERE id = ?",
                (alias_info["entity_ids"][0],),
            ).fetchone()
            if row:
                return dict(row)

        # 3. Case-insensitive canonical name match
        if etype_filter:
            rows = self.conn.execute(
                "SELECT * FROM entities WHERE LOWER(canonical_name) = LOWER(?) AND entity_type = ?",
                (q, etype_filter),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM entities WHERE LOWER(canonical_name) = LOWER(?)",
                (q,),
            ).fetchall()
        if len(rows) > 1:
            return None
        if len(rows) == 1:
            return dict(rows[0])

        # 4. Check explicit structured identifiers (e.g. mitre_id: T1580, mitre_group_id: G0016, cve_id: CVE-2024-3400)
        q_upper = q.upper()
        if etype_filter:
            row = self.conn.execute(
                """
                SELECT * FROM entities
                WHERE entity_type = ?
                  AND (
                      json_extract(attributes_json, '$.mitre_id') = ?
                      OR json_extract(attributes_json, '$.mitre_group_id') = ?
                      OR json_extract(attributes_json, '$.cve_id') = ?
                  )
                ORDER BY confidence_score DESC LIMIT 1
                """,
                (etype_filter, q_upper, q_upper, q_upper),
            ).fetchone()
        else:
            row = self.conn.execute(
                """
                SELECT * FROM entities
                WHERE json_extract(attributes_json, '$.mitre_id') = ?
                   OR json_extract(attributes_json, '$.mitre_group_id') = ?
                   OR json_extract(attributes_json, '$.cve_id') = ?
                ORDER BY confidence_score DESC LIMIT 1
                """,
                (q_upper, q_upper, q_upper),
            ).fetchone()
        if row:
            return dict(row)

        # 4b. Check cloud native_id, raw_native_id, or display_name (Phase 4B.3.2)
        try:
            if etype_filter:
                cloud_row = self.conn.execute(
                    """
                    SELECT * FROM entities
                    WHERE entity_type = ?
                      AND (
                          LOWER(native_id) = LOWER(?)
                          OR LOWER(raw_native_id) = LOWER(?)
                          OR LOWER(display_name) = LOWER(?)
                          OR json_extract(attributes_json, '$.native_id') = ?
                          OR json_extract(attributes_json, '$.raw_native_id') = ?
                      )
                    ORDER BY confidence_score DESC LIMIT 1
                    """,
                    (etype_filter, q, q, q, q, q),
                ).fetchone()
            else:
                cloud_row = self.conn.execute(
                    """
                    SELECT * FROM entities
                    WHERE LOWER(native_id) = LOWER(?)
                       OR LOWER(raw_native_id) = LOWER(?)
                       OR LOWER(display_name) = LOWER(?)
                       OR json_extract(attributes_json, '$.native_id') = ?
                       OR json_extract(attributes_json, '$.raw_native_id') = ?
                    ORDER BY confidence_score DESC LIMIT 1
                    """,
                    (q, q, q, q, q),
                ).fetchone()
            if cloud_row:
                return dict(cloud_row)
        except sqlite3.OperationalError:
            pass

        # 5. Guarded substring match:
        # Phase 4B.1 Guardrails:
        # - Platform queries (AWS, Azure, GCP, Kubernetes) must NEVER resolve via substring match to
        #   unrelated ATT&CK techniques, indicators, malware, or actors. If not matched above, return None.
        # - Generic dictionary terms (beacon, zinc) must NOT resolve via arbitrary substring match.
        # - Short queries (< 3 chars) must not trigger substring searches.
        if is_cloud_platform_term(q) or (is_generic_or_dictionary_term(q) and not etype_filter) or len(q) < 3:
            return None

        if etype_filter:
            sub_rows = self.conn.execute(
                """
                SELECT DISTINCT e.* FROM entities e
                LEFT JOIN entity_aliases a
                    ON e.id = a.entity_id
                    AND COALESCE(a.is_ambiguous, 0) = 0
                    AND COALESCE(a.is_auto_registered, 0) = 0
                WHERE e.entity_type = ?
                  AND (e.canonical_name LIKE ? OR a.alias_display LIKE ?)
                ORDER BY e.confidence_score DESC
                """,
                (etype_filter, f"%{q}%", f"%{q}%"),
            ).fetchall()
        else:
            sub_rows = self.conn.execute(
                """
                SELECT DISTINCT e.* FROM entities e
                LEFT JOIN entity_aliases a
                    ON e.id = a.entity_id
                    AND COALESCE(a.is_ambiguous, 0) = 0
                    AND COALESCE(a.is_auto_registered, 0) = 0
                WHERE e.canonical_name LIKE ? OR a.alias_display LIKE ?
                ORDER BY e.confidence_score DESC
                """,
                (f"%{q}%", f"%{q}%"),
            ).fetchall()
        # If ambiguous (multiple distinct entities match), return None rather than arbitrarily selecting one
        if len(sub_rows) == 1:
            return dict(sub_rows[0])
        return None

    def get_batch_entities(
        self, entity_ids: Sequence[str], chunk_size: int = 500
    ) -> Dict[str, Dict[str, Any]]:
        """
        Batch fetch entities by ID (Phase 4B.2.4).
        Safely chunks input identifiers to respect SQLite parameter limits.
        Returns a mapping of entity_id -> entity dict.
        """
        eids = [str(eid) for eid in entity_ids if eid]
        if not eids:
            return {}

        results: Dict[str, Dict[str, Any]] = {}
        unique_eids = list(dict.fromkeys(eids))

        for i in range(0, len(unique_eids), chunk_size):
            chunk = unique_eids[i : i + chunk_size]
            placeholders = ",".join("?" * len(chunk))
            rows = self.conn.execute(
                f"SELECT * FROM entities WHERE id IN ({placeholders})",
                chunk,
            ).fetchall()
            for row in rows:
                results[str(row["id"])] = dict(row)

        return results

    def get_entity_aliases(
        self, entity_id: str, include_auto_registered: bool = False
    ) -> List[str]:
        if include_auto_registered:
            rows = self.conn.execute(
                "SELECT DISTINCT alias_display FROM entity_aliases WHERE entity_id = ? ORDER BY alias_display",
                (entity_id,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                """
                SELECT DISTINCT alias_display
                FROM entity_aliases
                WHERE entity_id = ? AND COALESCE(is_auto_registered, 0) = 0
                ORDER BY alias_display
                """,
                (entity_id,),
            ).fetchall()
        return [str(r["alias_display"]) for r in rows]

    def get_entity_observations(self, entity_id: str) -> List[Dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT eo.*, s.name AS source_name, s.admiralty_reliability, s.information_credibility AS src_credibility
            FROM entity_observations eo
            LEFT JOIN sources s ON eo.source_id = s.id
            WHERE eo.entity_id = ?
            ORDER BY COALESCE(eo.last_observed_at, eo.collected_at) DESC
            """,
            (entity_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_observation_history(
        self,
        *,
        entity_id: Optional[str] = None,
        normalized_value: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Return append-only observation history rows ordered chronologically."""
        if entity_id:
            rows = self.conn.execute(
                "SELECT * FROM observation_history WHERE entity_id = ? ORDER BY id ASC",
                (entity_id,),
            ).fetchall()
        elif normalized_value:
            rows = self.conn.execute(
                "SELECT * FROM observation_history WHERE normalized_value = ? ORDER BY id ASC",
                (normalized_value,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM observation_history ORDER BY id ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def get_entity_relationships(
        self, entity_id: str
    ) -> List[Dict[str, Any]]:
        """
        Fetch all 1-hop incoming and outgoing relationships for `entity_id`,
        including full evidence records and counterparty entity metadata.
        Optimized with batch evidence and validity interval retrieval (Phase 4B.2.4).
        """
        rows = self.conn.execute(
            """
            SELECT
                r.*,
                e_src.canonical_name AS source_name,
                e_src.entity_type AS source_type,
                e_src.sub_type AS source_sub_type,
                e_src.confidence_score AS source_confidence,
                e_src.freshness_score AS source_freshness,
                e_src.attributes_json AS source_attributes_json,
                e_tgt.canonical_name AS target_name,
                e_tgt.entity_type AS target_type,
                e_tgt.sub_type AS target_sub_type,
                e_tgt.confidence_score AS target_confidence,
                e_tgt.freshness_score AS target_freshness,
                e_tgt.attributes_json AS target_attributes_json
            FROM relationships r
            JOIN entities e_src ON r.source_id = e_src.id
            JOIN entities e_tgt ON r.target_id = e_tgt.id
            WHERE r.source_id = ? OR r.target_id = ?
            ORDER BY r.confidence_score DESC, r.last_seen_at DESC, r.id ASC
            """,
            (entity_id, entity_id),
        ).fetchall()

        if not rows:
            return []

        rel_ids = [str(r["id"]) for r in rows]
        evidence_map = self.get_batch_relationship_evidence(rel_ids)
        validity_map = self.get_batch_relationship_validity_intervals(rel_ids)

        results: List[Dict[str, Any]] = []
        for r in rows:
            rel_dict = dict(r)
            rid = str(r["id"])
            rel_dict["evidence"] = evidence_map.get(rid, [])
            rel_dict["validity_intervals"] = validity_map.get(rid, [])
            if rel_dict.get("analytical_notes"):
                try:
                    rel_dict["attributes"] = json.loads(rel_dict["analytical_notes"])
                except (json.JSONDecodeError, TypeError, ValueError):
                    pass
            results.append(rel_dict)

        return results

    def get_batch_entities_relationships(
        self, entity_ids: Sequence[str], chunk_size: int = 500
    ) -> Dict[str, List[Dict[str, Any]]]:
        """
        Fetch all 1-hop relationships for multiple entities simultaneously (Phase 4B.2.4).
        Returns a mapping of entity_id -> list of relationship dicts (with evidence & validity).
        Preserves deterministic ordering by confidence_score DESC, last_seen_at DESC.
        """
        eids = [str(eid) for eid in entity_ids if eid]
        if not eids:
            return {}

        results: Dict[str, List[Dict[str, Any]]] = {eid: [] for eid in eids}
        unique_eids = list(dict.fromkeys(eids))

        # Query all relationships where source_id IN (...) OR target_id IN (...)
        all_rel_rows: List[sqlite3.Row] = []
        for i in range(0, len(unique_eids), chunk_size):
            chunk = unique_eids[i : i + chunk_size]
            placeholders = ",".join("?" * len(chunk))
            rows = self.conn.execute(
                f"""
                SELECT
                    r.*,
                    e_src.canonical_name AS source_name,
                    e_src.entity_type AS source_type,
                    e_src.sub_type AS source_sub_type,
                    e_src.confidence_score AS source_confidence,
                    e_src.freshness_score AS source_freshness,
                    e_src.attributes_json AS source_attributes_json,
                    e_tgt.canonical_name AS target_name,
                    e_tgt.entity_type AS target_type,
                    e_tgt.sub_type AS target_sub_type,
                    e_tgt.confidence_score AS target_confidence,
                    e_tgt.freshness_score AS target_freshness,
                    e_tgt.attributes_json AS target_attributes_json
                FROM relationships r
                JOIN entities e_src ON r.source_id = e_src.id
                JOIN entities e_tgt ON r.target_id = e_tgt.id
                WHERE r.source_id IN ({placeholders}) OR r.target_id IN ({placeholders})
                ORDER BY r.confidence_score DESC, r.last_seen_at DESC, r.id ASC
                """,
                chunk + chunk,
            ).fetchall()
            all_rel_rows.extend(rows)

        if not all_rel_rows:
            return results

        rel_ids = list(dict.fromkeys(str(r["id"]) for r in all_rel_rows))
        evidence_map = self.get_batch_relationship_evidence(rel_ids)
        validity_map = self.get_batch_relationship_validity_intervals(rel_ids)

        rel_dict_cache: Dict[str, Dict[str, Any]] = {}
        for r in all_rel_rows:
            rid = str(r["id"])
            if rid not in rel_dict_cache:
                rd = dict(r)
                rd["evidence"] = evidence_map.get(rid, [])
                rd["validity_intervals"] = validity_map.get(rid, [])
                if rd.get("analytical_notes"):
                    try:
                        rd["attributes"] = json.loads(rd["analytical_notes"])
                    except (json.JSONDecodeError, TypeError, ValueError):
                        pass
                rel_dict_cache[rid] = rd
            else:
                rd = rel_dict_cache[rid]

            src_id = str(r["source_id"])
            tgt_id = str(r["target_id"])
            if src_id in results:
                results[src_id].append(rd)
            if tgt_id in results and tgt_id != src_id:
                results[tgt_id].append(rd)

        return results

    def get_graph_summary(self) -> Dict[str, Any]:
        cur = self.conn.cursor()
        by_type = {
            str(r[0]): int(r[1])
            for r in cur.execute(
                "SELECT entity_type, COUNT(*) FROM entities GROUP BY entity_type"
            ).fetchall()
        }
        by_rel = {
            str(r[0]): int(r[1])
            for r in cur.execute(
                "SELECT relationship_type, COUNT(*) FROM relationships GROUP BY relationship_type"
            ).fetchall()
        }
        by_epistemic = {
            str(r[0]): int(r[1])
            for r in cur.execute(
                "SELECT epistemic_status, COUNT(*) FROM relationships GROUP BY epistemic_status"
            ).fetchall()
        }
        total_evidence = int(
            cur.execute("SELECT COUNT(*) FROM relationship_evidence").fetchone()[0]
        )
        has_val_tbl = cur.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='relationship_validity'"
        ).fetchone()
        total_validity = int(
            cur.execute("SELECT COUNT(*) FROM relationship_validity").fetchone()[0]
            if has_val_tbl
            else 0
        )
        return {
            "entities_by_type": by_type,
            "relationships_by_type": by_rel,
            "relationships_by_epistemic_status": by_epistemic,
            "total_entities": sum(by_type.values()),
            "total_relationships": sum(by_rel.values()),
            "total_evidence_records": total_evidence,
            "total_validity_intervals": total_validity,
        }

    def inspect_entity_integrity(self, entity_id_or_row: Optional[Any] = None) -> Dict[str, Any]:
        """
        Inspect the integrity and canonical vocabulary conformance of an entity record,
        or audit the entire entities table if entity_id_or_row is None.
        """
        if entity_id_or_row is None:
            rows = self.conn.execute("SELECT * FROM entities").fetchall()
            unsupported = []
            invalid_cve = []
            empty_name = []
            valid_count = 0
            for r in rows:
                check = self.inspect_entity_integrity(r)
                if not check["is_valid"]:
                    if check["status"] == "UNSUPPORTED_ENTITY_TYPE":
                        unsupported.append(r["id"])
                    elif check["status"] == "INVALID_CVE_FORMAT":
                        invalid_cve.append(r["id"])
                    elif check["status"] == "EMPTY_CANONICAL_NAME":
                        empty_name.append(r["id"])
                else:
                    valid_count += 1
            return {
                "total_entities": len(rows),
                "valid_entities": valid_count,
                "unsupported_type_count": len(unsupported),
                "unsupported_entities": unsupported,
                "invalid_cve_syntax_count": len(invalid_cve),
                "invalid_cve_entities": invalid_cve,
                "empty_name_count": len(empty_name),
                "empty_name_entities": empty_name,
            }

        if isinstance(entity_id_or_row, (dict, sqlite3.Row)):
            row = entity_id_or_row
        else:
            row = self.conn.execute(
                "SELECT * FROM entities WHERE id = ?", (str(entity_id_or_row),)
            ).fetchone()
        if not row:
            return {
                "is_valid": False,
                "status": "NOT_FOUND",
                "rejection_reason": "Entity not found in database.",
            }

        etype = str(row["entity_type"])
        cname = str(row["canonical_name"])
        sub = str(row["sub_type"] or "")
        attrs = (
            json.loads(row["attributes_json"])
            if isinstance(row["attributes_json"], str)
            else (row.get("attributes") or {})
        )
        return validate_entity_record(etype, cname, sub_type=sub, attributes=attrs)

    def inspect_relationship_integrity(self, rel_id_or_row: Optional[Any] = None) -> Dict[str, Any]:
        """
        Inspect the integrity and canonical vocabulary conformance of a relationship record,
        or audit the entire relationships table if rel_id_or_row is None.
        """
        if rel_id_or_row is None:
            rows = self.conn.execute("SELECT * FROM relationships").fetchall()
            unsupported = []
            invalid_endpoints = []
            valid_count = 0
            for r in rows:
                check = self.inspect_relationship_integrity(r)
                if not check["is_valid"]:
                    if check["status"] == "UNSUPPORTED_RELATIONSHIP_TYPE":
                        unsupported.append(r["id"])
                    else:
                        invalid_endpoints.append(r["id"])
                else:
                    valid_count += 1
            return {
                "total_relationships": len(rows),
                "valid_relationships": valid_count,
                "unsupported_type_count": len(unsupported),
                "unsupported_relationships": unsupported,
                "invalid_endpoint_count": len(invalid_endpoints),
                "invalid_endpoint_relationships": invalid_endpoints,
            }

        if isinstance(rel_id_or_row, (dict, sqlite3.Row)):
            r = dict(rel_id_or_row)
        else:
            r_row = self.conn.execute(
                "SELECT * FROM relationships WHERE id = ?", (str(rel_id_or_row),)
            ).fetchone()
            r = dict(r_row) if r_row else None
        if not r:
            return {
                "is_valid": False,
                "status": "NOT_FOUND",
                "rejection_reason": "Relationship not found in database.",
            }

        src_id = str(r["source_id"])
        tgt_id = str(r["target_id"])
        rel_type = str(r["relationship_type"])

        # Phase 4B.2.4: Reuse pre-joined entity types if already present in r
        src_etype = r.get("source_type") or r.get("source_entity_type")
        tgt_etype = r.get("target_type") or r.get("target_entity_type")

        if not src_etype or not tgt_etype:
            needed_ids = []
            if not src_etype:
                needed_ids.append(src_id)
            if not tgt_etype and tgt_id not in needed_ids:
                needed_ids.append(tgt_id)

            if needed_ids:
                placeholders = ",".join("?" * len(needed_ids))
                ent_rows = {
                    str(row["id"]): str(row["entity_type"])
                    for row in self.conn.execute(
                        f"SELECT id, entity_type FROM entities WHERE id IN ({placeholders})",
                        needed_ids,
                    ).fetchall()
                }
                if not src_etype:
                    src_etype = ent_rows.get(src_id)
                if not tgt_etype:
                    tgt_etype = ent_rows.get(tgt_id)

        return validate_relationship_record(
            relationship_type=rel_type,
            source_entity_type=str(src_etype) if src_etype else None,
            target_entity_type=str(tgt_etype) if tgt_etype else None,
            source_id=src_id,
            target_id=tgt_id,
        )
