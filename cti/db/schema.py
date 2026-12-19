"""CTIGraphDB schema creation, triggers, and default source seeding."""

from __future__ import annotations

import json

from cti.models import (
    ADMIRALTY_WEIGHTS,
)




class _SchemaMixin:
    def _verify_read_only_schema(self) -> None:
        """
        Verify that required graph tables exist when operating in read-only mode.
        Performs ZERO DDL, ZERO table rebuilds, and ZERO write queries.
        Fails cleanly if the database schema is uninitialized or incompatible.
        """
        required_tables = {
            "sources",
            "entities",
            "entity_aliases",
            "relationships",
            "relationship_evidence",
            "relationship_validity",
            "observation_history",
        }
        existing_tables = {
            str(r[0])
            for r in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        missing = required_tables - existing_tables
        if missing:
            raise RuntimeError(
                f"Database schema is uninitialized or incompatible with CTIGraphDB in read-only mode: missing required tables {sorted(missing)}"
            )

    def _init_graph_schema(self) -> None:
        with self.conn:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sources (
                    id TEXT PRIMARY KEY NOT NULL,
                    name TEXT NOT NULL,
                    admiralty_reliability TEXT NOT NULL DEFAULT 'UNKNOWN',
                    information_credibility TEXT NOT NULL DEFAULT 'UNKNOWN',
                    credibility_note TEXT DEFAULT '',
                    reliability_rationale TEXT DEFAULT '',
                    historical_ids_json TEXT DEFAULT '[]',
                    reliability_weight REAL NOT NULL DEFAULT 0.40,
                    source_type TEXT DEFAULT 'feed',
                    url TEXT,
                    last_synced_at TEXT
                );

                CREATE TABLE IF NOT EXISTS entities (
                    id TEXT PRIMARY KEY NOT NULL,
                    entity_type TEXT NOT NULL,
                    canonical_name TEXT NOT NULL,
                    original_value TEXT,
                    sub_type TEXT DEFAULT '',
                    description TEXT DEFAULT '',
                    attributes_json TEXT DEFAULT '{}',
                    first_reported_at TEXT,
                    last_reported_at TEXT,
                    first_observed_at TEXT,
                    last_observed_at TEXT,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    last_collected_at TEXT,
                    source_reliability TEXT DEFAULT 'UNKNOWN',
                    information_credibility TEXT DEFAULT 'UNKNOWN',
                    confidence_score REAL DEFAULT 50.0,
                    evidence_credibility_score REAL DEFAULT 50.0,
                    freshness_score REAL DEFAULT 1.0,
                    operational_relevance_score REAL DEFAULT 100.0,
                    score_breakdown_json TEXT DEFAULT '{}',
                    is_revoked INTEGER DEFAULT 0,
                    warninglist_match TEXT
                );

                CREATE TABLE IF NOT EXISTS entity_aliases (
                    alias_norm TEXT NOT NULL,
                    entity_type TEXT NOT NULL DEFAULT '',
                    entity_id TEXT NOT NULL,
                    alias_display TEXT NOT NULL,
                    source_id TEXT DEFAULT 'system',
                    is_ambiguous INTEGER DEFAULT 0,
                    is_auto_registered INTEGER DEFAULT 0,
                    PRIMARY KEY (alias_norm, entity_type, entity_id),
                    FOREIGN KEY(entity_id) REFERENCES entities(id)
                );

                CREATE INDEX IF NOT EXISTS idx_entity_aliases_norm ON entity_aliases(alias_norm);
                CREATE INDEX IF NOT EXISTS idx_entity_aliases_entity_id ON entity_aliases(entity_id);

                CREATE TABLE IF NOT EXISTS entity_observations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    entity_id TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    observed_value TEXT,
                    original_value TEXT,
                    tags_json TEXT DEFAULT '[]',
                    attributes_json TEXT DEFAULT '{}',
                    source_reliability TEXT DEFAULT 'UNKNOWN',
                    information_credibility TEXT DEFAULT 'UNKNOWN',
                    credibility_note TEXT DEFAULT '',
                    source_claim_status TEXT DEFAULT 'REPORTED',
                    is_benign_claim INTEGER DEFAULT 0,
                    published_at TEXT,
                    first_observed_at TEXT,
                    last_observed_at TEXT,
                    collected_at TEXT,
                    evidence_reference TEXT DEFAULT '',
                    UNIQUE(entity_id, source_id),
                    FOREIGN KEY(entity_id) REFERENCES entities(id),
                    FOREIGN KEY(source_id) REFERENCES sources(id)
                );

                CREATE TABLE IF NOT EXISTS observation_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    entity_id TEXT,
                    indicator_hash TEXT,
                    source_id TEXT NOT NULL,
                    source_name TEXT NOT NULL,
                    original_value TEXT NOT NULL,
                    normalized_value TEXT NOT NULL,
                    indicator_type TEXT DEFAULT '',
                    threat_type TEXT DEFAULT '',
                    tags_json TEXT DEFAULT '[]',
                    attributes_json TEXT DEFAULT '{}',
                    source_reliability TEXT DEFAULT 'UNKNOWN',
                    information_credibility TEXT DEFAULT 'UNKNOWN',
                    credibility_note TEXT DEFAULT '',
                    source_claim_status TEXT DEFAULT 'REPORTED',
                    is_benign_claim INTEGER DEFAULT 0,
                    published_at TEXT,
                    first_observed_at TEXT,
                    last_observed_at TEXT,
                    collected_at TEXT NOT NULL,
                    source_reference TEXT DEFAULT '',
                    evidence_snippet TEXT DEFAULT '',
                    is_backfill INTEGER DEFAULT 0,
                    migration_note TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS relationships (
                    id TEXT PRIMARY KEY NOT NULL,
                    source_id TEXT NOT NULL,
                    relationship_type TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    source_status TEXT NOT NULL DEFAULT 'REPORTED',
                    epistemic_status TEXT NOT NULL DEFAULT 'REPORTED',
                    confidence_score REAL DEFAULT 50.0,
                    attribution_confidence_score REAL,
                    score_breakdown_json TEXT DEFAULT '{}',
                    first_observed_at TEXT,
                    last_observed_at TEXT,
                    first_reported_at TEXT,
                    last_reported_at TEXT,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    created_at TEXT,
                    analytical_notes TEXT DEFAULT '',
                    needs_review INTEGER DEFAULT 0,
                    has_conflict INTEGER DEFAULT 0,
                    via_commodity_tool INTEGER DEFAULT 0,
                    FOREIGN KEY(source_id) REFERENCES entities(id),
                    FOREIGN KEY(target_id) REFERENCES entities(id)
                );

                CREATE TABLE IF NOT EXISTS relationship_evidence (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    relationship_id TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    report_entity_id TEXT,
                    source_reference TEXT DEFAULT '',
                    epistemic_claim TEXT NOT NULL DEFAULT 'REPORTED',
                    evidence_snippet TEXT NOT NULL,
                    evidence_grade INTEGER DEFAULT 3,
                    source_reliability TEXT DEFAULT 'UNKNOWN',
                    information_credibility TEXT DEFAULT 'UNKNOWN',
                    credibility_note TEXT DEFAULT '',
                    analyst_interpretation TEXT DEFAULT '',
                    is_contradiction INTEGER DEFAULT 0,
                    published_at TEXT,
                    first_observed_at TEXT,
                    last_observed_at TEXT,
                    observed_at TEXT DEFAULT NULL,
                    collected_at TEXT,
                    UNIQUE(relationship_id, source_id, epistemic_claim, evidence_snippet),
                    FOREIGN KEY(relationship_id) REFERENCES relationships(id),
                    FOREIGN KEY(source_id) REFERENCES sources(id)
                );

                CREATE TABLE IF NOT EXISTS relationship_validity (
                    id TEXT PRIMARY KEY NOT NULL,
                    relationship_id TEXT NOT NULL,
                    valid_from TEXT,
                    valid_until TEXT,
                    temporal_status TEXT NOT NULL DEFAULT 'UNKNOWN',
                    evidence_id INTEGER,
                    source_id TEXT,
                    evidence_snippet TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    CHECK (temporal_status IN ('CURRENT', 'HISTORICAL', 'UNKNOWN')),
                    CHECK (valid_from IS NULL OR valid_until IS NULL OR valid_from <= valid_until),
                    FOREIGN KEY(relationship_id) REFERENCES relationships(id) ON DELETE CASCADE,
                    FOREIGN KEY(evidence_id) REFERENCES relationship_evidence(id),
                    FOREIGN KEY(source_id) REFERENCES sources(id)
                );

                CREATE INDEX IF NOT EXISTS idx_entities_type ON entities(entity_type);
                CREATE INDEX IF NOT EXISTS idx_entities_name ON entities(canonical_name COLLATE NOCASE);
                CREATE INDEX IF NOT EXISTS idx_obs_hist_entity ON observation_history(entity_id);
                CREATE INDEX IF NOT EXISTS idx_obs_hist_norm ON observation_history(normalized_value);
                CREATE INDEX IF NOT EXISTS idx_rel_source ON relationships(source_id);
                CREATE INDEX IF NOT EXISTS idx_rel_target ON relationships(target_id);
                CREATE INDEX IF NOT EXISTS idx_rel_type ON relationships(relationship_type);
                CREATE INDEX IF NOT EXISTS idx_ev_rel ON relationship_evidence(relationship_id);
                CREATE INDEX IF NOT EXISTS idx_rel_val_rel_id ON relationship_validity(relationship_id);
                CREATE INDEX IF NOT EXISTS idx_rel_val_status ON relationship_validity(temporal_status);
                CREATE INDEX IF NOT EXISTS idx_rel_val_bounds ON relationship_validity(valid_from, valid_until);
                CREATE INDEX IF NOT EXISTS idx_rel_val_ev_id ON relationship_validity(evidence_id);
                """
            )
            self._ensure_phase1_columns()
            self._ensure_observation_history_triggers()

    def _ensure_observation_history_triggers(self) -> None:
        """Enforce append-only immutability on observation_history at the SQLite engine level."""
        self.conn.executescript(
            """
            CREATE TRIGGER IF NOT EXISTS trg_observation_history_no_update
            BEFORE UPDATE ON observation_history
            BEGIN
                SELECT RAISE(ABORT, 'observation_history is append-only: UPDATE is prohibited');
            END;

            CREATE TRIGGER IF NOT EXISTS trg_observation_history_no_delete
            BEFORE DELETE ON observation_history
            BEGIN
                SELECT RAISE(ABORT, 'observation_history is append-only: DELETE is prohibited');
            END;
            """
        )

    def _ensure_phase1_columns(self) -> None:
        """Ensure pre-existing tables have all Phase 1 and Phase 1.1 provenance and timestamp columns."""
        def _cols(tbl: str) -> set[str]:
            return {
                str(r[1])
                for r in self.conn.execute(f"PRAGMA table_info({tbl})").fetchall()
            }

        def _add(tbl: str, col: str, cdef: str) -> None:
            if col not in _cols(tbl):
                self.conn.execute(f"ALTER TABLE {tbl} ADD COLUMN {col} {cdef}")

        for c, d in [
            ("information_credibility", "TEXT NOT NULL DEFAULT 'UNKNOWN'"),
            ("credibility_note", "TEXT DEFAULT ''"),
            ("reliability_rationale", "TEXT DEFAULT ''"),
            ("historical_ids_json", "TEXT DEFAULT '[]'"),
        ]:
            _add("sources", c, d)

        for c, d in [
            ("original_value", "TEXT"),
            ("first_reported_at", "TEXT"),
            ("last_reported_at", "TEXT"),
            ("first_observed_at", "TEXT"),
            ("last_observed_at", "TEXT"),
            ("last_collected_at", "TEXT"),
            ("source_reliability", "TEXT DEFAULT 'UNKNOWN'"),
            ("information_credibility", "TEXT DEFAULT 'UNKNOWN'"),
            ("evidence_credibility_score", "REAL"),
            ("operational_relevance_score", "REAL"),
        ]:
            _add("entities", c, d)

        for c, d in [
            ("original_value", "TEXT"),
            ("published_at", "TEXT"),
            ("collected_at", "TEXT"),
            ("source_reliability", "TEXT DEFAULT 'UNKNOWN'"),
            ("information_credibility", "TEXT DEFAULT 'UNKNOWN'"),
            ("credibility_note", "TEXT DEFAULT ''"),
            ("source_claim_status", "TEXT DEFAULT 'REPORTED'"),
            ("evidence_reference", "TEXT DEFAULT ''"),
        ]:
            _add("entity_observations", c, d)

        for c, d in [
            ("credibility_note", "TEXT DEFAULT ''"),
            ("is_backfill", "INTEGER DEFAULT 0"),
            ("migration_note", "TEXT DEFAULT ''"),
        ]:
            _add("observation_history", c, d)

        # Relax NOT NULL on entity_observations.first_observed_at / last_observed_at if present from pre-Phase-1
        eo_info = {
            str(r[1]): int(r[3])
            for r in self.conn.execute("PRAGMA table_info(entity_observations)").fetchall()
        }
        if eo_info.get("first_observed_at", 0) == 1 or eo_info.get("last_observed_at", 0) == 1:
            self.conn.executescript(
                """
                CREATE TABLE entity_observations_v1_tmp (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    entity_id TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    observed_value TEXT,
                    original_value TEXT,
                    tags_json TEXT DEFAULT '[]',
                    attributes_json TEXT DEFAULT '{}',
                    source_reliability TEXT DEFAULT 'UNKNOWN',
                    information_credibility TEXT DEFAULT 'UNKNOWN',
                    credibility_note TEXT DEFAULT '',
                    source_claim_status TEXT DEFAULT 'REPORTED',
                    is_benign_claim INTEGER DEFAULT 0,
                    published_at TEXT,
                    first_observed_at TEXT,
                    last_observed_at TEXT,
                    collected_at TEXT,
                    evidence_reference TEXT DEFAULT '',
                    UNIQUE(entity_id, source_id),
                    FOREIGN KEY(entity_id) REFERENCES entities(id),
                    FOREIGN KEY(source_id) REFERENCES sources(id)
                );
                INSERT INTO entity_observations_v1_tmp (
                    id, entity_id, source_id, observed_value, original_value,
                    tags_json, attributes_json, source_reliability, information_credibility,
                    credibility_note, source_claim_status, is_benign_claim, published_at,
                    first_observed_at, last_observed_at, collected_at, evidence_reference
                )
                SELECT
                    id, entity_id, source_id, observed_value,
                    COALESCE(original_value, observed_value),
                    tags_json, attributes_json,
                    COALESCE(source_reliability, 'UNKNOWN'),
                    COALESCE(information_credibility, 'UNKNOWN'),
                    COALESCE(credibility_note, ''),
                    COALESCE(source_claim_status, 'REPORTED'),
                    is_benign_claim, published_at,
                    first_observed_at, last_observed_at,
                    COALESCE(collected_at, last_observed_at),
                    COALESCE(evidence_reference, '')
                FROM entity_observations;
                DROP TABLE entity_observations;
                ALTER TABLE entity_observations_v1_tmp RENAME TO entity_observations;
                """
            )

        for c, d in [
            ("source_status", "TEXT DEFAULT 'REPORTED'"),
            ("first_observed_at", "TEXT"),
            ("last_observed_at", "TEXT"),
            ("first_reported_at", "TEXT"),
            ("last_reported_at", "TEXT"),
            ("created_at", "TEXT"),
            ("analytical_notes", "TEXT DEFAULT ''"),
            ("needs_review", "INTEGER DEFAULT 0"),
            ("attribution_confidence_score", "REAL"),
            ("via_commodity_tool", "INTEGER DEFAULT 0"),
        ]:
            _add("relationships", c, d)
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_rel_via_commodity ON relationships(via_commodity_tool)"
        )

        for c, d in [
            ("source_reference", "TEXT DEFAULT ''"),
            ("published_at", "TEXT"),
            ("first_observed_at", "TEXT"),
            ("last_observed_at", "TEXT"),
            ("collected_at", "TEXT"),
            ("source_reliability", "TEXT DEFAULT 'UNKNOWN'"),
            ("information_credibility", "TEXT DEFAULT 'UNKNOWN'"),
            ("credibility_note", "TEXT DEFAULT ''"),
            ("analyst_interpretation", "TEXT DEFAULT ''"),
        ]:
            _add("relationship_evidence", c, d)

        # Upgrade legacy global-PK entity_aliases table to entity-type-aware composite PK if needed
        ea_cols = _cols("entity_aliases")
        if "entity_type" not in ea_cols or "is_ambiguous" not in ea_cols or "is_auto_registered" not in ea_cols:
            self.conn.executescript(
                """
                CREATE TABLE entity_aliases_v3_tmp (
                    alias_norm TEXT NOT NULL,
                    entity_type TEXT NOT NULL DEFAULT '',
                    entity_id TEXT NOT NULL,
                    alias_display TEXT NOT NULL,
                    source_id TEXT DEFAULT 'system',
                    is_ambiguous INTEGER DEFAULT 0,
                    is_auto_registered INTEGER DEFAULT 0,
                    PRIMARY KEY (alias_norm, entity_type, entity_id),
                    FOREIGN KEY(entity_id) REFERENCES entities(id)
                );
                INSERT OR IGNORE INTO entity_aliases_v3_tmp (
                    alias_norm, entity_type, entity_id, alias_display, source_id,
                    is_ambiguous, is_auto_registered
                )
                SELECT
                    a.alias_norm,
                    COALESCE(e.entity_type, ''),
                    a.entity_id,
                    a.alias_display,
                    COALESCE(a.source_id, 'system'),
                    0,
                    CASE WHEN COALESCE(e.entity_type, '') IN ('report', 'indicator') THEN 1 ELSE 0 END
                FROM entity_aliases a
                LEFT JOIN entities e ON a.entity_id = e.id;
                DROP TABLE entity_aliases;
                ALTER TABLE entity_aliases_v3_tmp RENAME TO entity_aliases;
                """
            )
        self.conn.executescript(
            """
            CREATE INDEX IF NOT EXISTS idx_entity_aliases_norm ON entity_aliases(alias_norm);
            CREATE INDEX IF NOT EXISTS idx_entity_aliases_norm_type ON entity_aliases(alias_norm, entity_type);
            CREATE INDEX IF NOT EXISTS idx_entity_aliases_entity_id ON entity_aliases(entity_id);
            """
        )

        # Phase 4B.2.1: Ensure relationship_validity table and nullable relationship_evidence.observed_at exist
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS relationship_validity (
                id TEXT PRIMARY KEY NOT NULL,
                relationship_id TEXT NOT NULL,
                valid_from TEXT,
                valid_until TEXT,
                temporal_status TEXT NOT NULL DEFAULT 'UNKNOWN',
                evidence_id INTEGER,
                source_id TEXT,
                evidence_snippet TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                CHECK (temporal_status IN ('CURRENT', 'HISTORICAL', 'UNKNOWN')),
                CHECK (valid_from IS NULL OR valid_until IS NULL OR valid_from <= valid_until),
                FOREIGN KEY(relationship_id) REFERENCES relationships(id) ON DELETE CASCADE,
                FOREIGN KEY(evidence_id) REFERENCES relationship_evidence(id),
                FOREIGN KEY(source_id) REFERENCES sources(id)
            );
            CREATE INDEX IF NOT EXISTS idx_rel_val_rel_id ON relationship_validity(relationship_id);
            CREATE INDEX IF NOT EXISTS idx_rel_val_status ON relationship_validity(temporal_status);
            CREATE INDEX IF NOT EXISTS idx_rel_val_bounds ON relationship_validity(valid_from, valid_until);
            CREATE INDEX IF NOT EXISTS idx_rel_val_ev_id ON relationship_validity(evidence_id);
            """
        )

        re_info = {
            str(r[1]): int(r[3])
            for r in self.conn.execute("PRAGMA table_info(relationship_evidence)").fetchall()
        }
        if re_info.get("observed_at", 0) == 1:
            self.conn.executescript(
                """
                CREATE TABLE relationship_evidence_v7_tmp (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    relationship_id TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    report_entity_id TEXT,
                    source_reference TEXT DEFAULT '',
                    epistemic_claim TEXT NOT NULL DEFAULT 'REPORTED',
                    evidence_snippet TEXT NOT NULL,
                    evidence_grade INTEGER DEFAULT 3,
                    source_reliability TEXT DEFAULT 'UNKNOWN',
                    information_credibility TEXT DEFAULT 'UNKNOWN',
                    credibility_note TEXT DEFAULT '',
                    analyst_interpretation TEXT DEFAULT '',
                    is_contradiction INTEGER DEFAULT 0,
                    published_at TEXT,
                    first_observed_at TEXT,
                    last_observed_at TEXT,
                    observed_at TEXT DEFAULT NULL,
                    collected_at TEXT,
                    UNIQUE(relationship_id, source_id, epistemic_claim, evidence_snippet),
                    FOREIGN KEY(relationship_id) REFERENCES relationships(id),
                    FOREIGN KEY(source_id) REFERENCES sources(id)
                );
                INSERT INTO relationship_evidence_v7_tmp (
                    id, relationship_id, source_id, report_entity_id, source_reference,
                    epistemic_claim, evidence_snippet, evidence_grade, source_reliability,
                    information_credibility, credibility_note, analyst_interpretation,
                    is_contradiction, published_at, first_observed_at, last_observed_at,
                    observed_at, collected_at
                )
                SELECT
                    id, relationship_id, source_id, report_entity_id, source_reference,
                    epistemic_claim, evidence_snippet, evidence_grade, source_reliability,
                    information_credibility, credibility_note, analyst_interpretation,
                    is_contradiction, published_at, first_observed_at, last_observed_at,
                    observed_at, collected_at
                FROM relationship_evidence;
                DROP TABLE relationship_evidence;
                ALTER TABLE relationship_evidence_v7_tmp RENAME TO relationship_evidence;
                CREATE INDEX IF NOT EXISTS idx_ev_rel ON relationship_evidence(relationship_id);
                """
            )

    def _seed_default_sources(self) -> None:
        default_sources = [
            (
                "mitre-attack",
                "MITRE ATT&CK STIX 2.1",
                "A",
                "knowledge-base",
                "https://attack.mitre.org",
                "Authoritative peer-reviewed adversary taxonomy maintained by MITRE Corporation.",
                [],
            ),
            (
                "misp-galaxy",
                "MISP Galaxy Threat Actor & Malware Clusters",
                "A",
                "knowledge-base",
                "https://github.com/MISP/misp-galaxy",
                "Authoritative open-source threat actor and malware synonym dictionary maintained by CIRCL/MISP.",
                [],
            ),
            (
                "misp-warninglists",
                "MISP Warninglists False-Positive Gate",
                "A",
                "knowledge-base",
                "https://github.com/MISP/misp-warninglists",
                "Authoritative false-positive exclusion lists maintained by CIRCL/MISP.",
                [],
            ),
            (
                "cisa-kev",
                "CISA Known Exploited Vulnerabilities",
                "A",
                "vulnerability-feed",
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                "Authoritative US government catalog of vulnerabilities with confirmed in-the-wild exploitation.",
                [],
            ),
            (
                "first-epss",
                "FIRST Exploit Prediction Scoring System (EPSS)",
                "A",
                "vulnerability-feed",
                "https://api.first.org/data/v1/epss",
                "Authoritative probability scoring model maintained by FIRST.org.",
                [],
            ),
            (
                "nvd-api",
                "NIST National Vulnerability Database (NVD v2)",
                "A",
                "vulnerability-api",
                "https://services.nvd.nist.gov",
                "Authoritative US government vulnerability metadata and CVSS repository maintained by NIST.",
                [],
            ),
            (
                "local-dns-rdap",
                "Local DNS & IANA RDAP Infrastructure Resolver",
                "A",
                "enrichment",
                "https://rdap.arin.net",
                "Direct protocol resolution against authoritative DNS and Regional Internet Registry RDAP servers.",
                [],
            ),
            (
                "abusech-threatfox",
                "abuse.ch ThreatFox IOC Database",
                "B",
                "ioc-feed",
                "https://threatfox.abuse.ch",
                "Vetted malware IOC sharing platform operated by abuse.ch / Bern University of Applied Sciences.",
                [],
            ),
            (
                "abusech-feodo",
                "abuse.ch Feodo Tracker Botnet C2 Feed",
                "B",
                "ioc-feed",
                "https://feodotracker.abuse.ch",
                "Curated botnet command-and-control tracking feed operated by abuse.ch.",
                ["abuse.ch-feodotracker"],
            ),
            (
                "abusech-urlhaus",
                "abuse.ch URLhaus Malware URL Feed",
                "B",
                "ioc-feed",
                "https://urlhaus.abuse.ch",
                "Curated malware distribution URL feed operated by abuse.ch.",
                ["urlhaus"],
            ),
            (
                "abusech-bazaar",
                "abuse.ch MalwareBazaar Sample Database",
                "B",
                "ioc-feed",
                "https://bazaar.abuse.ch",
                "Curated malware sample intelligence repository operated by abuse.ch.",
                [],
            ),
            (
                "wiz-rss",
                "Wiz Cloud Threat Research",
                "B",
                "research-report",
                "https://www.wiz.io/feed/rss.xml",
                "Primary vendor cloud threat research team with direct cloud telemetry.",
                ["wiz-cloud-threat-research"],
            ),
            (
                "datadog-rss",
                "Datadog Security Labs",
                "B",
                "research-report",
                "https://securitylabs.datadoghq.com/rss/feed.xml",
                "Primary cloud security engineering research team with direct cloud honeypot and runtime telemetry.",
                ["datadog-security-labs"],
            ),
            (
                "unit42-rss",
                "Palo Alto Networks Unit 42",
                "B",
                "research-report",
                "https://unit42.paloaltonetworks.com/feed/",
                "Established incident response and threat intelligence research organization.",
                ["palo-alto-unit-42"],
            ),
            (
                "mandiant-rss",
                "Google Threat Intelligence / Mandiant Research",
                "B",
                "research-report",
                "https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/",
                "Established incident response and threat intelligence research organization.",
                [],
            ),
            (
                "microsoft-rss",
                "Microsoft Security Intelligence",
                "B",
                "research-report",
                "https://www.microsoft.com/en-us/security/blog/feed/",
                "Primary cloud and OS vendor threat intelligence organization.",
                [],
            ),
            (
                "talos-rss",
                "Cisco Talos Intelligence Group",
                "B",
                "research-report",
                "https://blog.talosintelligence.com/rss/",
                "Established network and endpoint threat intelligence research organization.",
                [],
            ),
            (
                "cisa-advisories",
                "CISA Cybersecurity Advisories",
                "A",
                "research-report",
                "https://www.cisa.gov/cybersecurity-advisories/all.xml",
                "Authoritative government joint cybersecurity advisories.",
                [],
            ),
            (
                "certeu-rss",
                "CERT-EU Threat Intelligence Advisories",
                "B",
                "research-report",
                "https://cert.europa.eu/publications/threat-intelligence-rss",
                "Official European Union institutional CERT threat advisories.",
                [],
            ),
            (
                "greynoise-community",
                "GreyNoise Community API",
                "C",
                "enrichment",
                "https://api.greynoise.io",
                "Automated internet-wide passive sensor network (requires context to separate benign scanners from targeted activity).",
                [],
            ),
            (
                "sans-isc",
                "SANS Internet Storm Center (DShield)",
                "C",
                "telemetry",
                "https://isc.sans.edu",
                "Community-contributed firewall and honeypot sensor telemetry.",
                [],
            ),
            (
                "virustotal-v3",
                "VirusTotal API v3",
                "C",
                "enrichment",
                "https://www.virustotal.com",
                "Multi-engine aggregator where individual engine detections vary in false-positive rate.",
                [],
            ),
            (
                "alienvault-otx",
                "AlienVault Open Threat Exchange (OTX)",
                "D",
                "enrichment",
                "https://otx.alienvault.com",
                "Open community pulse platform with unvetted user submissions.",
                [],
            ),
            (
                "correlation-engine",
                "CloudSentinel Deterministic Correlation Engine",
                "B",
                "correlation",
                "local://correlator",
                "Internal deterministic graph correlation rule engine operating over ingested evidence.",
                [],
            ),
        ]
        with self.conn:
            for sid, name, rating, stype, url, rationale, hist_ids in default_sources:
                weight = ADMIRALTY_WEIGHTS.get(rating, 0.40)
                hist_json = json.dumps(hist_ids)
                self.conn.execute(
                    """
                    INSERT OR IGNORE INTO sources (
                        id, name, admiralty_reliability, information_credibility,
                        credibility_note, reliability_rationale, historical_ids_json,
                        reliability_weight, source_type, url
                    ) VALUES (?, ?, ?, 'UNKNOWN', '', ?, ?, ?, ?, ?)
                    """,
                    (sid, name, rating, rationale, hist_json, weight, stype, url),
                )
                self.conn.execute(
                    """
                    UPDATE sources
                    SET reliability_rationale = CASE
                            WHEN reliability_rationale IS NULL OR reliability_rationale = ''
                            THEN ? ELSE reliability_rationale END,
                        historical_ids_json = CASE
                            WHEN historical_ids_json IS NULL OR historical_ids_json = '[]'
                            THEN ? ELSE historical_ids_json END
                    WHERE id = ?
                    """,
                    (rationale, hist_json, sid),
                )
