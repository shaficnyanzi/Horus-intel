"""
Self-contained, deterministic SQLite fixture builder for Horus-Intel tests.

Named with a leading underscore so `unittest discover -p "test_*.py"` does not
collect it as a test suite. Enables all graph, migration, query-budget, and
integrity tests to run 100% deterministically on clean CI runners without a
local `data/threat_intel.db`.
"""

from __future__ import annotations

import atexit
import io
import json
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from rich.console import Console

import cloud_sentinel as cs
from cti.database import CTIGraphDB
from cti.db_migrations import (
    run_phase2b1_migration,
    run_phase2b3_migration,
    run_phase3_1_2_migration,
    run_phase4b1_2_migration,
    run_phase4b2_1_migration,
    run_phase4b2_2_migration,
    run_phase4b3_2_migration,
    run_phase4b3_4_migration,
)
from cti.knowledge_base import seed_doctrinal_knowledge_base
from cti.migrations import (
    UNSUPPORTED_KB_T1580_ENTITIES,
    run_phase1_1_migration,
    run_phase1_migration,
)


def build_portable_cti_fixture_db(db_path: Path, backup_dir: Path) -> Dict[str, Any]:
    """Build a fully migrated v10 fixture CTI graph DB with verified invariants."""
    backup_dir.mkdir(parents=True, exist_ok=True)
    base = cs.ThreatIntelDB(db_path=db_path)
    try:
        gdb = CTIGraphDB(base.conn)
        cs.seed_baseline_cloud_telemetry(base)
        seed_doctrinal_knowledge_base(gdb)
        cs._bootstrap_and_correlate_graph(
            base, Console(file=io.StringIO()), run_online_collectors=False
        )

        # Register fixture sources (idempotent)
        for sid, sname in (
            ("wiz-rss", "Wiz Cloud Security Blog"),
            ("analyst", "SOC Analyst Notebook"),
        ):
            gdb.register_source(
                source_id=sid,
                name=sname,
                admiralty_reliability="B",
                credibility_note="Deterministic fixture source",
            )

        # Resolve or create T1580 attack-pattern entity
        t1580_ent = gdb.find_entity("T1580")
        if t1580_ent:
            t1580_id = str(t1580_ent["id"])
        else:
            t1580_id, _ = gdb.upsert_entity(
                entity_type="attack-pattern",
                canonical_name="T1580 - Cloud Infrastructure Discovery",
                source_id="mitre-attack",
                published_at="2023-01-01T00:00:00Z",
                collected_at="2023-01-01T00:00:00Z",
            )

        legacy_downgraded_rel_ids: List[str] = []

        # 1. Seed 48 KEV CVEs (including CVE-2024-21626) + 25 additional KEV CVEs = 73 KEV CVEs
        downgraded_cves: List[str] = ["CVE-2024-21626"] + [
            f"CVE-2024-{8101 + idx}" for idx in range(47)
        ]
        for idx, cve_id in enumerate(downgraded_cves):
            base.upsert_cve(
                cve_id=cve_id,
                vendor="CloudVendor",
                product=f"Service-{idx}",
                short_description=f"KEV vulnerability {cve_id}",
                in_cisa_kev=True,
                date_added="2024-03-01",
            )
            vid, _ = gdb.upsert_entity(
                entity_type="vulnerability",
                canonical_name=cve_id,
                sub_type="cve",
                source_id="cisa-kev",
                description=f"KEV vulnerability {cve_id}",
                attributes={
                    "in_cisa_kev": True,
                    "cve_existence_status": "VERIFIED_EXISTENCE",
                    "exploitation_status": "KNOWN_EXPLOITED",
                },
                published_at="2024-03-01T00:00:00Z",
                collected_at="2024-03-01T00:00:00Z",
            )
            rid, _ = gdb.upsert_relationship(
                source_id=vid,
                relationship_type="USES_TECHNIQUE",
                target_id=t1580_id,
                evidence_source_id="cisa-kev",
                evidence_snippet=f"Legacy default fallback link for {cve_id}",
                source_status="ASSESSED",
                epistemic_claim="ASSESSED",
                needs_review=True,
                allow_legacy_review=True,
                observed_at="2024-03-01T00:00:00Z",
                collected_at="2024-03-01T00:00:00Z",
            )
            legacy_downgraded_rel_ids.append(rid)

        for idx in range(25):
            cve_id = f"CVE-2025-{7100 + idx}"
            base.upsert_cve(
                cve_id=cve_id,
                vendor="CloudVendor",
                product=f"Gateway-{idx}",
                short_description=f"Verified KEV advisory {cve_id}",
                in_cisa_kev=True,
                date_added="2025-02-01",
            )
            gdb.upsert_entity(
                entity_type="vulnerability",
                canonical_name=cve_id,
                sub_type="cve",
                source_id="cisa-kev",
                attributes={
                    "in_cisa_kev": True,
                    "cve_existence_status": "VERIFIED_EXISTENCE",
                    "exploitation_status": "KNOWN_EXPLOITED",
                },
                published_at="2025-02-01T00:00:00Z",
                collected_at="2025-02-01T00:00:00Z",
            )

        # 2. Seed 6 RSS-only CVEs with UNKNOWN_EXISTENCE and >= 9 REPORTED_IN links
        rep_ids: List[str] = []
        for ridx in range(2):
            rep_id, _ = gdb.upsert_entity(
                entity_type="report",
                canonical_name=f"Cloud Research Vulnerability Advisory #{ridx + 1}",
                source_id="wiz-rss",
                published_at="2025-04-01T00:00:00Z",
                collected_at="2025-04-01T00:00:00Z",
            )
            rep_ids.append(rep_id)

        for idx in range(6):
            cve_id = f"CVE-2025-{9100 + idx}"
            vid, _ = gdb.upsert_entity(
                entity_type="vulnerability",
                canonical_name=cve_id,
                sub_type="cve",
                source_id="wiz-rss",
                attributes={
                    "in_cisa_kev": False,
                    "cve_existence_status": "UNKNOWN_EXISTENCE",
                },
                published_at="2025-04-01T00:00:00Z",
                collected_at="2025-04-01T00:00:00Z",
            )
            for rep_id in rep_ids:
                gdb.upsert_relationship(
                    source_id=vid,
                    relationship_type="REPORTED_IN",
                    target_id=rep_id,
                    evidence_source_id="wiz-rss",
                    evidence_snippet=f"{cve_id} discussed in advisory report",
                    source_status="REPORTED",
                    epistemic_claim="REPORTED",
                    observed_at="2025-04-01T00:00:00Z",
                    collected_at="2025-04-01T00:00:00Z",
                )

        # 3. Seed 5 FeodoTracker indicators with downgraded T1580 links + clean canonical indicators
        for idx in range(5):
            ip_val = f"198.51.100.{20 + idx}"
            iid, _ = gdb.upsert_entity(
                entity_type="indicator",
                canonical_name=ip_val,
                original_value=ip_val,
                sub_type="ipv4-addr",
                source_id="abusech-feodo",
                observed_at="2024-03-10T00:00:00Z",
                collected_at="2024-03-10T00:00:00Z",
            )
            rid, _ = gdb.upsert_relationship(
                source_id=iid,
                relationship_type="USES_TECHNIQUE",
                target_id=t1580_id,
                evidence_source_id="abusech-feodo",
                evidence_snippet=f"Legacy Feodo T1580 fallback for {ip_val}",
                source_status="REPORTED",
                epistemic_claim="REPORTED",
                needs_review=True,
                allow_legacy_review=True,
                observed_at="2024-03-10T00:00:00Z",
                collected_at="2024-03-10T00:00:00Z",
            )
            legacy_downgraded_rel_ids.append(rid)

        if legacy_downgraded_rel_ids:
            ph = ",".join("?" for _ in legacy_downgraded_rel_ids)
            with base.conn:
                base.conn.execute(
                    f"""
                    UPDATE relationships
                    SET epistemic_status = 'UNVERIFIED', needs_review = 1
                    WHERE id IN ({ph})
                    """,
                    legacy_downgraded_rel_ids,
                )

        for idx in range(10):
            ip_val = f"203.0.113.{10 + idx}"
            gdb.upsert_entity(
                entity_type="indicator",
                canonical_name=ip_val,
                original_value=ip_val,
                sub_type="ipv4-addr",
                source_id="sans-isc",
                observed_at="2025-01-15T00:00:00Z",
                collected_at="2025-01-15T00:00:00Z",
            )

        # 4. Seed all UNSUPPORTED_KB_T1580_ENTITIES with legacy T1580 links so phase 1.1 downgrades them
        for uname in UNSUPPORTED_KB_T1580_ENTITIES:
            ent = gdb.find_entity(uname)
            if not ent:
                etype = "campaign" if "Operation" in uname else "malware"
                uid, _ = gdb.upsert_entity(
                    entity_type=etype,
                    canonical_name=uname,
                    source_id="mitre-attack",
                    published_at="2023-05-01T00:00:00Z",
                    collected_at="2023-05-01T00:00:00Z",
                )
            else:
                uid = str(ent["id"])
            gdb.upsert_relationship(
                source_id=uid,
                relationship_type="USES_TECHNIQUE",
                target_id=t1580_id,
                evidence_source_id="mitre-attack",
                evidence_snippet=f"Generic baseline T1580 mapping for {uname}",
                source_status="CONFIRMED",
                epistemic_claim="CONFIRMED",
                observed_at="2023-05-01T00:00:00Z",
                collected_at="2023-05-01T00:00:00Z",
            )

        # Ensure Scattered Spider, APT29, SolarWinds & 3 cloud discovery indicators keep active T1580
        for etype, ename, esub in (
            ("threat-actor", "Scattered Spider", "intrusion-set"),
            ("threat-actor", "APT29", "intrusion-set"),
            ("campaign", "SolarWinds Supply Chain Compromise", "campaign"),
            ("indicator", "http://169.254.169.254/latest/meta-data/iam/security-credentials/", "url"),
            ("indicator", "http://198.51.100.42:10250/pods", "url"),
            ("indicator", "http://203.0.113.88:8443/api/v1/namespaces/kubernetes-dashboard/services/", "url"),
        ):
            legit_ent = gdb.find_entity(ename)
            if legit_ent:
                legit_id = str(legit_ent["id"])
            else:
                legit_id, _ = gdb.upsert_entity(
                    entity_type=etype,
                    canonical_name=ename,
                    original_value=ename,
                    sub_type=esub,
                    source_id="mitre-attack",
                    published_at="2023-06-01T00:00:00Z",
                    observed_at="2023-06-01T00:00:00Z",
                    collected_at="2023-06-01T00:00:00Z",
                )
            gdb.upsert_relationship(
                source_id=legit_id,
                relationship_type="USES_TECHNIQUE",
                target_id=t1580_id,
                evidence_source_id="mitre-attack",
                evidence_snippet=f"Confirmed cloud discovery tradecraft on {ename}",
                source_status="CONFIRMED",
                epistemic_claim="CONFIRMED",
                observed_at="2023-06-01T00:00:00Z",
                collected_at="2023-06-01T00:00:00Z",
            )

        # Ensure APT29 has historical (2023) & future (2026) links + Cobalt Strike multi-actor commodity flag
        apt29 = gdb.find_entity("APT29")
        apt29_id = (
            str(apt29["id"])
            if apt29
            else gdb.upsert_entity(
                entity_type="threat-actor",
                canonical_name="APT29",
                source_id="mitre-attack",
                published_at="2023-01-01T00:00:00Z",
                collected_at="2023-01-01T00:00:00Z",
            )[0]
        )
        sunburst_id, _ = gdb.upsert_entity(
            entity_type="malware",
            canonical_name="SUNBURST",
            source_id="mitre-attack",
            published_at="2023-01-01T00:00:00Z",
            collected_at="2023-01-01T00:00:00Z",
        )
        gdb.upsert_relationship(
            source_id=apt29_id,
            relationship_type="USES",
            target_id=sunburst_id,
            evidence_source_id="mitre-attack",
            evidence_snippet="APT29 deployed SUNBURST backdoor",
            source_status="CONFIRMED",
            epistemic_claim="CONFIRMED",
            observed_at="2023-02-01T00:00:00Z",
            collected_at="2023-02-01T00:00:00Z",
        )
        cs_ent = gdb.find_entity("Cobalt Strike")
        cs_id = (
            str(cs_ent["id"])
            if cs_ent
            else gdb.upsert_entity(
                entity_type="tool",
                canonical_name="Cobalt Strike",
                source_id="mitre-attack",
                published_at="2023-01-01T00:00:00Z",
                collected_at="2023-01-01T00:00:00Z",
            )[0]
        )
        for actor_name in ("APT29", "FIN7", "Wizard Spider"):
            a_ent = gdb.find_entity(actor_name)
            aid = (
                str(a_ent["id"])
                if a_ent
                else gdb.upsert_entity(
                    entity_type="threat-actor",
                    canonical_name=actor_name,
                    source_id="mitre-attack",
                    published_at="2023-01-01T00:00:00Z",
                    collected_at="2023-01-01T00:00:00Z",
                )[0]
            )
            gdb.upsert_relationship(
                source_id=aid,
                relationship_type="USES",
                target_id=cs_id,
                evidence_source_id="mitre-attack",
                evidence_snippet=f"{actor_name} observed using Cobalt Strike",
                source_status="CONFIRMED",
                epistemic_claim="CONFIRMED",
                observed_at="2023-03-01T00:00:00Z",
                collected_at="2023-03-01T00:00:00Z",
            )
        future_cve_id, _ = gdb.upsert_entity(
            entity_type="vulnerability",
            canonical_name="CVE-2026-44444",
            sub_type="cve",
            source_id="cisa-kev",
            attributes={
                "in_cisa_kev": True,
                "cve_existence_status": "VERIFIED_EXISTENCE",
                "exploitation_status": "KNOWN_EXPLOITED",
            },
            published_at="2026-06-01T00:00:00Z",
            collected_at="2026-06-01T00:00:00Z",
        )
        gdb.upsert_relationship(
            source_id=apt29_id,
            relationship_type="EXPLOITS",
            target_id=future_cve_id,
            evidence_source_id="cisa-kev",
            evidence_snippet="Post-2024 campaign exploitation evidence",
            source_status="CONFIRMED",
            epistemic_claim="CONFIRMED",
            observed_at="2026-06-01T00:00:00Z",
            collected_at="2026-06-01T00:00:00Z",
        )

        # 5. Seed shared hosting provider infra + 4 COMMUNICATES_WITH relationships (5 evidence rows)
        provider_specs = (
            ("DIGITALOCEAN-ASN", "AS14061"),
            ("DIGITALOCEAN-ASN - DigitalOcean, LLC", "AS14061"),
            ("AMAZON-AES", "AS16509"),
            ("SAKURA-B SAKURA Internet Inc.", "AS9370"),
        )
        mw_samples = ("QakBot", "Emotet", "AsyncRAT", "Sliver")
        for idx, (pname, _) in enumerate(provider_specs):
            pid, _ = gdb.upsert_entity(
                entity_type="infrastructure",
                canonical_name=pname,
                sub_type="asn",
                source_id="abusech-feodo",
                published_at="2024-02-01T00:00:00Z",
                collected_at="2024-02-01T00:00:00Z",
            )
            mw_ent = gdb.find_entity(mw_samples[idx])
            mwid = (
                str(mw_ent["id"])
                if mw_ent
                else gdb.upsert_entity(
                    entity_type="malware",
                    canonical_name=mw_samples[idx],
                    source_id="mitre-attack",
                )[0]
            )
            gdb.upsert_relationship(
                source_id=mwid,
                relationship_type="COMMUNICATES_WITH",
                target_id=pid,
                evidence_source_id="abusech-feodo",
                evidence_snippet=f"Shared ASN heuristic match to {pname}",
                source_status="REPORTED",
                epistemic_claim="ASSESSED",
                observed_at="2024-02-01T00:00:00Z",
                collected_at="2024-02-01T00:00:00Z",
            )
            if idx == 0:
                gdb.upsert_relationship(
                    source_id=mwid,
                    relationship_type="COMMUNICATES_WITH",
                    target_id=pid,
                    evidence_source_id="sans-isc",
                    evidence_snippet=f"Secondary shared ASN correlation for {pname}",
                    source_status="REPORTED",
                    epistemic_claim="ASSESSED",
                    observed_at="2024-02-02T00:00:00Z",
                    collected_at="2024-02-02T00:00:00Z",
                )

        # 6. Top up entities & relationships to exceed lower bounds (>=220 entities, >=264 rels)
        cur_ent = int(base.conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0])
        cur_rel = int(base.conn.execute("SELECT COUNT(*) FROM relationships").fetchone()[0])
        pad_idx = 0
        while cur_ent < 230 or cur_rel < 275:
            pad_idx += 1
            ind_id, _ = gdb.upsert_entity(
                entity_type="indicator",
                canonical_name=f"192.0.2.{10 + pad_idx}",
                original_value=f"192.0.2.{10 + pad_idx}",
                sub_type="ipv4-addr",
                source_id="sans-isc",
                observed_at="2025-05-01T00:00:00Z",
                collected_at="2025-05-01T00:00:00Z",
            )
            gdb.upsert_relationship(
                source_id=ind_id,
                relationship_type="REPORTED_IN",
                target_id=rep_ids[pad_idx % len(rep_ids)],
                evidence_source_id="sans-isc",
                evidence_snippet=f"Telemetry report sighting #{pad_idx}",
                source_status="REPORTED",
                epistemic_claim="REPORTED",
                observed_at="2025-05-01T00:00:00Z",
                collected_at="2025-05-01T00:00:00Z",
            )
            cur_ent += 1
            cur_rel += 1

        # Add validity intervals on existing relationships so relationship_validity >= 264
        missing_val = base.conn.execute(
            """
            SELECT id FROM relationships
            WHERE id NOT IN (SELECT relationship_id FROM relationship_validity)
            """
        ).fetchall()
        for row in missing_val:
            gdb.upsert_relationship_validity(
                relationship_id=str(row["id"]),
                valid_from="2024-01-01T00:00:00Z",
                temporal_status="CURRENT",
                source_id="mitre-attack",
            )

        base.conn.commit()
    finally:
        base.close()

    # Run all versioned migrations v1 -> v10 against the fixture DB
    run_phase1_migration(
        db_path,
        evidence_classifier=cs.classify_mitre_techniques,
        backup_dir=backup_dir,
    )
    for mig_fn in (
        run_phase1_1_migration,
        run_phase2b1_migration,
        run_phase2b3_migration,
        run_phase3_1_2_migration,
        run_phase4b1_2_migration,
        run_phase4b2_1_migration,
        run_phase4b2_2_migration,
        run_phase4b3_2_migration,
        run_phase4b3_4_migration,
    ):
        mig_fn(db_path, backup_dir=backup_dir)

    # Ensure every vulnerability entity has cve_existence_status and checkpoint WAL
    conn = sqlite3.connect(str(db_path))
    try:
        conn.row_factory = sqlite3.Row
        vuln_rows = conn.execute(
            "SELECT id, attributes_json FROM entities WHERE entity_type = 'vulnerability'"
        ).fetchall()
        with conn:
            for vr in vuln_rows:
                attrs = json.loads(vr["attributes_json"] or "{}")
                if not attrs.get("cve_existence_status"):
                    if attrs.get("in_cisa_kev"):
                        attrs["cve_existence_status"] = "VERIFIED_EXISTENCE"
                        attrs.setdefault("exploitation_status", "KNOWN_EXPLOITED")
                    else:
                        attrs["cve_existence_status"] = "UNKNOWN_EXISTENCE"
                    conn.execute(
                        "UPDATE entities SET attributes_json = ? WHERE id = ?",
                        (json.dumps(attrs), vr["id"]),
                    )
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    finally:
        conn.close()

    return {"db_path": db_path, "backup_dir": backup_dir}


_SHARED_FIXTURE_TMPDIR: Optional[tempfile.TemporaryDirectory[str]] = None
_SHARED_FIXTURE_PATHS: Optional[Tuple[Path, Path]] = None


def _cleanup_shared_fixture() -> None:
    global _SHARED_FIXTURE_TMPDIR, _SHARED_FIXTURE_PATHS
    if _SHARED_FIXTURE_TMPDIR is not None:
        _SHARED_FIXTURE_TMPDIR.cleanup()
        _SHARED_FIXTURE_TMPDIR = None
        _SHARED_FIXTURE_PATHS = None


def get_shared_portable_cti_fixture_db() -> Tuple[Path, Path]:
    """Return a cached read-only v10 fixture `(db_path, backup_dir)` cleaned on exit."""
    global _SHARED_FIXTURE_TMPDIR, _SHARED_FIXTURE_PATHS
    if _SHARED_FIXTURE_PATHS is None:
        _SHARED_FIXTURE_TMPDIR = tempfile.TemporaryDirectory()
        root = Path(_SHARED_FIXTURE_TMPDIR.name)
        db_p = root / "fixture_threat_intel.db"
        bak_d = root / "backups"
        build_portable_cti_fixture_db(db_p, bak_d)
        _SHARED_FIXTURE_PATHS = (db_p, bak_d)
        atexit.register(_cleanup_shared_fixture)
    return _SHARED_FIXTURE_PATHS
