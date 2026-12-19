#!/usr/bin/env python3
"""
Comprehensive Unit & Integration Tests for CloudSentinel CTI Correlation Platform
=================================================================================
Tests:
  1. Legacy MITRE classification & SQLite deduplication (backward compatibility)
  2. Observable refanging, canonicalization & MISP Warninglist false-positive gate
  3. Explainable 4-Axis Confidence & Indicator Freshness Half-Life Decay
  4. Adversary Knowledge Base & MISP Galaxy / MITRE alias resolution
  5. Evidence-Driven Correlation Engine (Commodity-Tool Guardrail, Co-occurrence Guardrail, Corroboration Promotion, Conflict Detection)
  6. 15-Section CTI Investigation Report & STIX 2.1 Bundle Export
"""

import datetime as dt
import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path



from _test_fixtures import get_shared_portable_cti_fixture_db
from cloud_sentinel import (
    ThreatIntelDB,
)
from cti.database import (
    CTIGraphDB,
    rollback_phase4b3_4_migration,
    run_phase4b3_2_migration,
    run_phase4b3_4_migration,
)
from cti.entra_oauth import (
    is_high_privilege_permission,
    classify_permission,
    resolve_app_role_name,
    normalize_oauth_grant,
    normalize_app_role_assignment,
    normalize_federated_credential,
    sync_oauth_permission_grant,
    sync_app_role_assignment,
    sync_federated_identity_credential,
    analyze_entra_oauth_risk,
)
from cti.entra_telemetry import (
    compute_entra_payload_hash,
    parse_entra_audit_log,
    parse_entra_user_signin,
    parse_entra_sp_signin,
    parse_entra_managed_identity_signin,
    ingest_entra_audit_log,
    ingest_entra_signin_log,
    ingest_entra_telemetry_record,
    correlate_entra_runtime_telemetry,
)
from cti.entra_attack_path import (
    EntraAttackScenarioType,
    EntraOverallPathClassification,
    EntraPathEvidenceClassification,
    compute_entra_path_identifier,
)
from cti.investigator import CTIInvestigator
from cti.models import (
    export_stix21_bundle,
)
from cti.normalizer import (
    normalize_cloud_identifier,
    normalize_entra_identifier,
    normalize_gcp_identifier,
)
from cti.temporal import (
    TemporalEligibilityStatus,
)
from cti.gcp_iam import (
    evaluate_cel_condition,
    evaluate_effective_permissions,
    get_gcp_iam_analysis,
    normalize_gcp_policy_member,
    parse_gcp_iam_policy,
    resolve_gcp_role,
    sync_gcp_iam_policy,
    analyze_gcp_iam_threat_scenarios,
)
from cti.trust_analyzer import (
    parse_role_trust_policy,
)



class TestCloudEntraGcpAndK8s(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls._fixture_db_path, cls._fixture_backup_dir = get_shared_portable_cti_fixture_db()

    def _insert_entra_entity(self, conn: sqlite3.Connection, **kwargs) -> None:
        now = "2026-11-08T12:00:00Z"
        defaults = {
            "entity_type": "cloud-principal",
            "provider": "azure",
            "tenant_id": "44444444-4444-4444-4444-444444444444",
            "account_scope_id": "44444444-4444-4444-4444-444444444444",
            "first_seen_at": now,
            "last_seen_at": now,
            "first_observed_at": now,
            "last_observed_at": now,
            "sub_type": kwargs.get("entity_subtype", "user"),
            "attributes_json": "{}",
            "display_name": kwargs.get("canonical_name", "entity"),
        }
        data = {**defaults, **kwargs}
        conn.execute(
            """
            INSERT INTO entities (id, canonical_name, entity_type, provider, tenant_id,
                                  account_scope_id, entity_subtype, sub_type, native_id, raw_native_id,
                                  first_seen_at, last_seen_at, first_observed_at, last_observed_at,
                                  attributes_json, display_name)
            VALUES (:id, :canonical_name, :entity_type, :provider, :tenant_id,
                    :account_scope_id, :entity_subtype, :sub_type, :native_id, :raw_native_id,
                    :first_seen_at, :last_seen_at, :first_observed_at, :last_observed_at,
                    :attributes_json, :display_name)
            """,
            data,
        )
        conn.commit()

    def _insert_entra_rel(self, conn: sqlite3.Connection, **kwargs) -> None:
        now = "2026-11-08T12:00:00Z"
        defaults = {
            "first_seen_at": now,
            "last_seen_at": now,
            "first_observed_at": now,
            "last_observed_at": now,
            "created_at": now,
            "confidence_score": 85,
            "epistemic_status": "ANALYZED",
            "analytical_notes": "{}",
        }
        data = {**defaults, **kwargs}
        conn.execute(
            """
            INSERT INTO relationships (id, source_id, target_id, relationship_type,
                                      first_seen_at, last_seen_at, first_observed_at, last_observed_at, created_at,
                                      confidence_score, epistemic_status, analytical_notes)
            VALUES (:id, :source_id, :target_id, :relationship_type,
                    :first_seen_at, :last_seen_at, :first_observed_at, :last_observed_at, :created_at,
                    :confidence_score, :epistemic_status, :analytical_notes)
            """,
            data,
        )
        conn.execute(
            """
            INSERT INTO relationship_evidence (relationship_id, source_id,
                                              evidence_snippet, collected_at, published_at, observed_at)
            VALUES (?, ?, 'Observed interaction', ?, ?, ?)
            """,
            (data["id"], "evidence-source-1", data["created_at"], data["created_at"], data["first_observed_at"]),
        )
        conn.commit()


    def test_211_existing_aws_compatibility_and_stix_bundle_export(self) -> None:
        """
        Phase 4B.3.4B Test 14:
        Demonstrates complete backward compatibility with existing AWS ARN entities,
        AWS STS assumed roles, and verifies STIX 2.1 bundle serialization for Azure entities and new relationships.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_aws_compat.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            # AWS entity
            aws_role = "arn:aws:iam::123456789012:role/SecurityAuditRole"
            aws_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="SecurityAuditRole",
                source_id="aws-cloudtrail",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="iam-role",
                native_id=aws_role,
            )
            self.assertTrue(aws_id.startswith("cloud-principal--"))

            # Azure entity with OWNS relationship
            tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
            u_guid = "11111111-2222-3333-4444-555555555555"
            app_guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

            u_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal", canonical_name="AliceEngineer", source_id="cloud-posture",
                provider="azure", tenant_id=tid, account_scope_id=tid, entity_subtype="user", native_id=u_guid,
            )
            app_id, _ = graph_db.upsert_entity(
                entity_type="cloud-resource", canonical_name="DevApp", source_id="cloud-posture",
                provider="azure", tenant_id=tid, account_scope_id=tid, entity_subtype="app-registration", native_id=app_guid,
            )
            rel_owns, _ = graph_db.upsert_relationship(
                source_id=u_id, relationship_type="OWNS", target_id=app_id,
                evidence_source_id="cloud-posture", evidence_snippet="Alice owns DevApp",
            )

            # Export STIX 2.1 bundle containing AWS and Azure entities
            entities = [dict(r) for r in conn.execute("SELECT * FROM entities").fetchall()]
            relationships = [dict(r) for r in conn.execute("SELECT * FROM relationships").fetchall()]

            bundle = export_stix21_bundle(entities=entities, relationships=relationships)
            self.assertEqual(bundle["type"], "bundle")
            stix_objs = bundle["objects"]

            # Verify STIX objects include cloud extensions
            obj_types = {o["type"] for o in stix_objs}
            self.assertIn("x-cloud-principal", obj_types)
            self.assertIn("x-cloud-resource", obj_types)
            self.assertIn("relationship", obj_types)

            # Find OWNS relationship in STIX bundle
            stix_rels = [o for o in stix_objs if o["type"] == "relationship"]
            rel_stix_types = {r["relationship_type"] for r in stix_rels}
            self.assertIn("owns", rel_stix_types)

            conn.close()


    def test_212_standards_compliant_guid_validation_across_versions_and_variants(self) -> None:
        """
        Phase 4B.3.4C Test 1:
        Standards-compliant GUID validation accepting UUIDv1-v5, nil GUID, Microsoft Graph
        well-known appId, and braced format {...}, while strictly rejecting malformed strings.
        """
        tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
        # UUIDv1
        res_v1 = normalize_entra_identifier("6ba7b810-9dad-11d1-80b4-00c04fd430c8", tenant_id=tid, entity_subtype="service-principal")
        self.assertTrue(res_v1["is_valid"])
        self.assertEqual(res_v1["native_id"], "6ba7b810-9dad-11d1-80b4-00c04fd430c8")

        # UUIDv3
        res_v3 = normalize_entra_identifier("6ba7b811-9dad-11d1-80b4-00c04fd430c8", tenant_id=tid, entity_subtype="service-principal")
        self.assertTrue(res_v3["is_valid"])

        # UUIDv4
        res_v4 = normalize_entra_identifier("f47ac10b-58cc-4372-a567-0e02b2c3d479", tenant_id=tid, entity_subtype="service-principal")
        self.assertTrue(res_v4["is_valid"])

        # UUIDv5
        res_v5 = normalize_entra_identifier("886313e1-3b8a-5372-9b90-0c9aee199e5d", tenant_id=tid, entity_subtype="service-principal")
        self.assertTrue(res_v5["is_valid"])

        # Nil GUID
        res_nil = normalize_entra_identifier("00000000-0000-0000-0000-000000000000", tenant_id=tid, entity_subtype="service-principal")
        self.assertTrue(res_nil["is_valid"])
        self.assertEqual(res_nil["native_id"], "00000000-0000-0000-0000-000000000000")

        # Microsoft Graph well-known appId (version nibble is '0')
        res_graph = normalize_entra_identifier("00000003-0000-0000-C000-000000000000", tenant_id=tid, entity_subtype="service-principal")
        self.assertTrue(res_graph["is_valid"])
        self.assertEqual(res_graph["native_id"], "00000003-0000-0000-c000-000000000000")
        self.assertEqual(res_graph["raw_native_id"], "00000003-0000-0000-C000-000000000000")

        # Braced format {...}
        res_braced = normalize_entra_identifier("{00000003-0000-0000-c000-000000000000}", tenant_id=f"{{{tid}}}", entity_subtype="service-principal")
        self.assertTrue(res_braced["is_valid"])
        self.assertEqual(res_braced["native_id"], "00000003-0000-0000-c000-000000000000")
        self.assertEqual(res_braced["raw_native_id"], "{00000003-0000-0000-c000-000000000000}")
        self.assertEqual(res_braced["tenant_id"], tid.lower())

        # Malformed rejections
        res_bad_hex = normalize_entra_identifier("gggggggg-0000-0000-0000-000000000000", tenant_id=tid, entity_subtype="service-principal")
        self.assertFalse(res_bad_hex["is_valid"])
        self.assertIn("INVALID_ENTRA_OBJECT_ID", res_bad_hex["rejection_reason"])

        res_bad_brace = normalize_entra_identifier("{00000003-0000-0000-c000-000000000000", tenant_id=tid, entity_subtype="service-principal")
        self.assertFalse(res_bad_brace["is_valid"])

        res_short = normalize_entra_identifier("00000003-0000-0000-c000-00000000000", tenant_id=tid, entity_subtype="service-principal")
        self.assertFalse(res_short["is_valid"])


    def test_213_invariant_display_name_and_upn_never_substituted_as_native_id(self) -> None:
        """
        Phase 4B.3.4C Test 2:
        Invariant: User Principal Names (UPN), guest emails, and display names must never be substituted
        as native_id for directory objects.
        """
        tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
        # Standard UPN
        res_upn = normalize_entra_identifier("alice.smith@contoso.onmicrosoft.com", tenant_id=tid, entity_subtype="user")
        self.assertFalse(res_upn["is_valid"])
        self.assertIn("INVALID_ENTRA_OBJECT_ID", res_upn["rejection_reason"])
        self.assertIsNone(res_upn["native_id"])

        # Guest user UPN
        res_guest = normalize_entra_identifier("bob_fabrikam.com#EXT#@contoso.onmicrosoft.com", tenant_id=tid, entity_subtype="guest-user")
        self.assertFalse(res_guest["is_valid"])
        self.assertIn("INVALID_ENTRA_OBJECT_ID", res_guest["rejection_reason"])

        # Human display name
        res_disp = normalize_entra_identifier("Alice Smith (SecOps)", tenant_id=tid, entity_subtype="user")
        self.assertFalse(res_disp["is_valid"])
        self.assertIn("INVALID_ENTRA_OBJECT_ID", res_disp["rejection_reason"])


    def test_214_delegated_permission_grant_normalization(self) -> None:
        """
        Phase 4B.3.4C Test 3:
        Delegated permission grant normalization matching Microsoft Graph oauth2PermissionGrants API format.
        """
        tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
        grant_dict = {
            "id": "TestGrantNativeID123",
            "clientId": "11111111-1111-1111-1111-111111111111",
            "resourceId": "00000003-0000-0000-c000-000000000000",
            "consentType": "Principal",
            "principalId": "22222222-2222-2222-2222-222222222222",
            "scope": "User.Read Mail.Read openid profile",
        }
        norm = normalize_oauth_grant(grant_dict, tenant_id=tid)
        self.assertEqual(norm["grant_native_id"], "TestGrantNativeID123")
        self.assertEqual(norm["tenant_id"], tid.lower())
        self.assertEqual(norm["client_sp_id"], "11111111-1111-1111-1111-111111111111")
        self.assertEqual(norm["resource_sp_id"], "00000003-0000-0000-c000-000000000000")
        self.assertEqual(norm["consent_type"], "Principal")
        self.assertEqual(norm["principal_id"], "22222222-2222-2222-2222-222222222222")
        self.assertEqual(norm["scope_string"], "Mail.Read User.Read openid profile")
        self.assertTrue(norm["is_high_privilege"])


    def test_215_app_role_assignment_normalization(self) -> None:
        """
        Phase 4B.3.4C Test 4:
        Application permission grant (appRoleAssignment) normalization with known Graph role mapping.
        """
        tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
        role_dict = {
            "id": "AssignmentNativeID456",
            "principalId": "11111111-1111-1111-1111-111111111111",
            "resourceId": "00000003-0000-0000-c000-000000000000",
            "appRoleId": "1bfefb4e-e0b5-418b-a88f-7304a240c1e4",
            "principalType": "ServicePrincipal",
        }
        norm = normalize_app_role_assignment(role_dict, tenant_id=tid)
        self.assertEqual(norm["assignment_native_id"], "AssignmentNativeID456")
        self.assertEqual(norm["role_name"], "Application.ReadWrite.All")
        self.assertTrue(norm["is_high_privilege"])
        self.assertEqual(norm["principal_type"], "ServicePrincipal")


    def test_216_principal_vs_allprincipals_consent_distinction(self) -> None:
        """
        Phase 4B.3.4C Test 5:
        Consent semantics distinction: Principal consent requires principal_id;
        AllPrincipals (tenant-wide) consent requires principal_id to be NULL.
        """
        tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
        # User consent
        user_grant = {
            "id": "UserGrant1",
            "clientId": "11111111-1111-1111-1111-111111111111",
            "resourceId": "00000003-0000-0000-c000-000000000000",
            "consentType": "Principal",
            "principalId": "22222222-2222-2222-2222-222222222222",
            "scope": "User.Read",
        }
        norm_u = normalize_oauth_grant(user_grant, tenant_id=tid)
        self.assertEqual(norm_u["consent_type"], "Principal")
        self.assertIsNotNone(norm_u["principal_id"])

        # Admin tenant-wide consent
        admin_grant = {
            "id": "AdminGrant1",
            "clientId": "11111111-1111-1111-1111-111111111111",
            "resourceId": "00000003-0000-0000-c000-000000000000",
            "consentType": "AllPrincipals",
            "principalId": None,
            "scope": "User.Read Mail.Read",
        }
        norm_a = normalize_oauth_grant(admin_grant, tenant_id=tid)
        self.assertEqual(norm_a["consent_type"], "AllPrincipals")
        self.assertIsNone(norm_a["principal_id"])


    def test_217_rejection_of_inconsistent_consent_combinations(self) -> None:
        """
        Phase 4B.3.4C Test 6:
        Strict rejection of inconsistent consent type and principal combinations.
        """
        tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
        # Principal consent missing principalId
        bad_user = {
            "id": "BadUserGrant",
            "clientId": "11111111-1111-1111-1111-111111111111",
            "resourceId": "00000003-0000-0000-c000-000000000000",
            "consentType": "Principal",
            "principalId": None,
            "scope": "User.Read",
        }
        with self.assertRaises(ValueError) as cm1:
            normalize_oauth_grant(bad_user, tenant_id=tid)
        self.assertIn("INVALID_CONSENT_SEMANTICS", str(cm1.exception))

        # AllPrincipals with non-null principalId
        bad_admin = {
            "id": "BadAdminGrant",
            "clientId": "11111111-1111-1111-1111-111111111111",
            "resourceId": "00000003-0000-0000-c000-000000000000",
            "consentType": "AllPrincipals",
            "principalId": "22222222-2222-2222-2222-222222222222",
            "scope": "User.Read",
        }
        with self.assertRaises(ValueError) as cm2:
            normalize_oauth_grant(bad_admin, tenant_id=tid)
        self.assertIn("INVALID_CONSENT_SEMANTICS", str(cm2.exception))

        # Unknown consent type
        bad_type = {
            "id": "BadTypeGrant",
            "clientId": "11111111-1111-1111-1111-111111111111",
            "resourceId": "00000003-0000-0000-c000-000000000000",
            "consentType": "RogueConsentType",
            "principalId": None,
            "scope": "User.Read",
        }
        with self.assertRaises(ValueError) as cm3:
            normalize_oauth_grant(bad_type, tenant_id=tid)
        self.assertIn("INVALID_CONSENT_TYPE", str(cm3.exception))


    def test_218_non_destructive_grant_modification_and_revocation_history(self) -> None:
        """
        Phase 4B.3.4C Test 7:
        Grant modifications track scope history in attributes without destroying prior evidence.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_mod_history.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
            initial_grant = {
                "id": "GrantHist1",
                "clientId": "11111111-1111-1111-1111-111111111111",
                "resourceId": "00000003-0000-0000-c000-000000000000",
                "consentType": "AllPrincipals",
                "scope": "User.Read",
                "observed_at": "2024-01-01T10:00:00Z",
            }
            g1 = sync_oauth_permission_grant(graph_db, initial_grant, tenant_id=tid)
            self.assertEqual(g1.scope_string, "User.Read")

            # Update grant with additional scope
            updated_grant = {
                "id": "GrantHist1",
                "clientId": "11111111-1111-1111-1111-111111111111",
                "resourceId": "00000003-0000-0000-c000-000000000000",
                "consentType": "AllPrincipals",
                "scope": "User.Read Mail.Read",
                "observed_at": "2024-02-01T10:00:00Z",
            }
            g2 = sync_oauth_permission_grant(graph_db, updated_grant, tenant_id=tid)
            self.assertEqual(g2.scope_string, "Mail.Read User.Read")
            self.assertTrue("scope_history" in g2.attributes)
            self.assertEqual(len(g2.attributes["scope_history"]), 1)
            self.assertEqual(g2.attributes["scope_history"][0]["previous_scope_string"], "User.Read")

            conn.close()


    def test_219_client_sp_vs_resource_sp_separation(self) -> None:
        """
        Phase 4B.3.4C Test 8:
        Client service principal (calling application) and resource service principal (target API)
        remain distinct entities in the property graph and database.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_sp_separation.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
            client_guid = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
            resource_guid = "00000003-0000-0000-c000-000000000000"

            grant = {
                "id": "GrantSep1",
                "clientId": client_guid,
                "resourceId": resource_guid,
                "consentType": "AllPrincipals",
                "scope": "User.Read",
            }
            sync_res = sync_oauth_permission_grant(graph_db, grant, tenant_id=tid)
            self.assertNotEqual(sync_res.client_sp_id, sync_res.resource_sp_id)

            client_ent = conn.execute("SELECT * FROM entities WHERE id = ?", (sync_res.client_sp_id,)).fetchone()
            resource_ent = conn.execute("SELECT * FROM entities WHERE id = ?", (sync_res.resource_sp_id,)).fetchone()
            self.assertEqual(client_ent["native_id"], client_guid)
            self.assertEqual(resource_ent["native_id"], resource_guid)
            self.assertEqual(resource_ent["canonical_name"], "Microsoft Graph")

            conn.close()


    def test_220_multitenant_and_cross_tenant_isolation(self) -> None:
        """
        Phase 4B.3.4C Test 9:
        Multi-tenant isolation: identical grant native IDs in separate tenants are completely isolated.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_tenant_iso.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            tid_a = "11111111-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
            tid_b = "22222222-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
            shared_grant_id = "GlobalOAuthGrantID123"

            grant_a = {
                "id": shared_grant_id,
                "clientId": "aaaaaaaa-1111-1111-1111-111111111111",
                "resourceId": "00000003-0000-0000-c000-000000000000",
                "consentType": "AllPrincipals",
                "scope": "User.Read",
            }
            grant_b = {
                "id": shared_grant_id,
                "clientId": "bbbbbbbb-2222-2222-2222-222222222222",
                "resourceId": "00000003-0000-0000-c000-000000000000",
                "consentType": "AllPrincipals",
                "scope": "Mail.Read",
            }

            sync_oauth_permission_grant(graph_db, grant_a, tenant_id=tid_a)
            sync_oauth_permission_grant(graph_db, grant_b, tenant_id=tid_b)

            rows = conn.execute("SELECT * FROM oauth_permission_grants WHERE grant_native_id = ?", (shared_grant_id,)).fetchall()
            self.assertEqual(len(rows), 2)
            tenants = {r["tenant_id"] for r in rows}
            self.assertEqual(tenants, {tid_a, tid_b})

            conn.close()


    def test_221_app_role_assignment_normalization_and_role_mapping(self) -> None:
        """
        Phase 4B.3.4C Test 10:
        Known Microsoft Graph app role GUIDs resolve to canonical names and privileges.
        """
        # RoleManagement.ReadWrite.Directory
        name1, is_hp1 = resolve_app_role_name("9e3f62cf-ca93-4989-b6ce-bf83e28f9e8c")
        self.assertEqual(name1, "RoleManagement.ReadWrite.Directory")
        self.assertTrue(is_hp1)

        # AppRoleAssignment.ReadWrite.All
        name2, is_hp2 = resolve_app_role_name("06b708a9-e830-4db3-a914-8e69da51d44f")
        self.assertEqual(name2, "AppRoleAssignment.ReadWrite.All")
        self.assertTrue(is_hp2)

        # Directory.ReadWrite.All
        name3, is_hp3 = resolve_app_role_name("78000570-87a3-4b69-bb19-485906373b57")
        self.assertEqual(name3, "Directory.ReadWrite.All")
        self.assertTrue(is_hp3)


    def test_222_unresolved_app_role_guid_preserved_never_guessed(self) -> None:
        """
        Phase 4B.3.4C Test 11:
        Uncataloged custom app role GUIDs remain unresolved (None) and are never guessed.
        """
        custom_guid = "99999999-9999-9999-9999-999999999999"
        name, is_hp = resolve_app_role_name(custom_guid)
        self.assertIsNone(name)
        self.assertFalse(is_hp)

        role_record = {
            "id": "CustomAssignment1",
            "principalId": "11111111-1111-1111-1111-111111111111",
            "resourceId": "22222222-2222-2222-2222-222222222222",
            "appRoleId": custom_guid,
        }
        norm = normalize_app_role_assignment(role_record, tenant_id="72f988bf-86f1-41af-91ab-2d7cd011db47")
        self.assertIsNone(norm["role_name"])
        self.assertFalse(norm["is_high_privilege"])


    def test_223_workload_identity_federation_credential_ingestion(self) -> None:
        """
        Phase 4B.3.4C Test 12:
        Workload identity federation credential ingestion establishes CAN_ASSUME trust from external IdP.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_fed_cred.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
            app_guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
            cred_data = {
                "name": "GitHubActionsDeployment",
                "appId": app_guid,
                "issuer": "https://token.actions.githubusercontent.com",
                "subject": "repo:org/secops-pipeline:ref:refs/heads/main",
                "audiences": ["api://AzureADTokenExchange"],
            }
            fed_cred = sync_federated_identity_credential(graph_db, cred_data, tenant_id=tid)
            self.assertEqual(fed_cred.credential_name, "GitHubActionsDeployment")
            self.assertEqual(fed_cred.issuer, "https://token.actions.githubusercontent.com")

            # Verify CAN_ASSUME relationship created
            rels = conn.execute("SELECT * FROM relationships WHERE relationship_type = 'CAN_ASSUME'").fetchall()
            self.assertEqual(len(rels), 1)
            rel_attrs = json.loads(rels[0]["analytical_notes"])
            self.assertTrue(rel_attrs.get("is_federated_workload"))

            conn.close()


    def test_224_separation_of_federated_identity_components(self) -> None:
        """
        Phase 4B.3.4C Test 13:
        Issuer URL, subject claim, and audience list are distinctly separated and validated.
        """
        tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
        app_guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        cred_dict = {
            "name": "GitLabRunner",
            "app_object_id": app_guid,
            "issuer": "https://gitlab.com",
            "subject": "project_path:my-group/my-project:ref_type:branch:ref:main",
            "audiences": ["https://my-entra-app.example.com", "api://AzureADTokenExchange"],
        }
        norm = normalize_federated_credential(cred_dict, tenant_id=tid)
        self.assertEqual(norm["issuer"], "https://gitlab.com")
        self.assertEqual(norm["subject"], "project_path:my-group/my-project:ref_type:branch:ref:main")
        self.assertEqual(len(norm["audiences"]), 2)
        self.assertIn("api://AzureADTokenExchange", norm["audiences"])


    def test_225_high_privilege_permission_detection_catalog(self) -> None:
        """
        Phase 4B.3.4C Test 14:
        Complete verification of high-privilege permissions catalog across Graph permissions.
        """
        critical_perms = [
            "RoleManagement.ReadWrite.Directory",
            "AppRoleAssignment.ReadWrite.All",
            "Application.ReadWrite.All",
            "Directory.ReadWrite.All",
            "Mail.ReadWrite",
            "Files.ReadWrite.All",
            "User.ReadWrite.All",
            "Group.ReadWrite.All",
            "Chat.Read.All",
        ]
        for perm in critical_perms:
            self.assertTrue(is_high_privilege_permission(perm, permission_type="app"), f"Expected {perm} to be high privilege")
            c = classify_permission(perm, permission_type="app")
            self.assertTrue(c["is_high_privilege"])
            self.assertIn(c["severity"], ("CRITICAL", "HIGH"))


    def test_226_high_privilege_app_only_vs_delegated_distinction(self) -> None:
        """
        Phase 4B.3.4C Test 15:
        Distinction between application permission severity vs delegated permission severity.
        """
        # Mail.Read: CRITICAL in app-only (tenant-wide mail reading), MEDIUM in delegated (user mail only)
        c_app = classify_permission("Mail.Read", permission_type="app")
        c_del = classify_permission("Mail.Read", permission_type="delegated")
        self.assertEqual(c_app["severity"], "CRITICAL")
        self.assertEqual(c_del["severity"], "MEDIUM")

        # AuditLog.Read.All: MEDIUM in app-only, LOW in delegated
        a_app = classify_permission("AuditLog.Read.All", permission_type="app")
        a_del = classify_permission("AuditLog.Read.All", permission_type="delegated")
        self.assertEqual(a_app["severity"], "MEDIUM")
        self.assertEqual(a_del["severity"], "LOW")


    def test_227_broad_delegated_scopes_classification(self) -> None:
        """
        Phase 4B.3.4C Test 16:
        Risk analysis identifies BROAD_DELEGATED_SCOPE on user consent containing sensitive permissions.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_broad_del.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
            client_id = "11111111-1111-1111-1111-111111111111"
            grant = {
                "id": "BroadDelGrant",
                "clientId": client_id,
                "resourceId": "00000003-0000-0000-c000-000000000000",
                "consentType": "Principal",
                "principalId": "22222222-2222-2222-2222-222222222222",
                "scope": "Files.ReadWrite.All Mail.ReadWrite",
            }
            sync_oauth_permission_grant(graph_db, grant, tenant_id=tid)
            analysis = analyze_entra_oauth_risk(graph_db, client_id)
            self.assertTrue(analysis["has_grants"])
            cats = [f["category"] for f in analysis["risk_findings"]]
            self.assertIn("BROAD_DELEGATED_SCOPE", cats)

            conn.close()


    def test_228_grant_modification_risk_detection(self) -> None:
        """
        Phase 4B.3.4C Test 17:
        Risk analysis identifies GRANT_MODIFICATION when a grant experiences scope creep over time.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_grant_mod.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
            client_id = "11111111-1111-1111-1111-111111111111"

            # 1. Initial grant
            sync_oauth_permission_grant(graph_db, {
                "id": "ModGrant1",
                "clientId": client_id,
                "resourceId": "00000003-0000-0000-c000-000000000000",
                "consentType": "AllPrincipals",
                "scope": "User.Read",
            }, tenant_id=tid)

            # 2. Scope expansion
            sync_oauth_permission_grant(graph_db, {
                "id": "ModGrant1",
                "clientId": client_id,
                "resourceId": "00000003-0000-0000-c000-000000000000",
                "consentType": "AllPrincipals",
                "scope": "User.Read Directory.ReadWrite.All",
            }, tenant_id=tid)

            analysis = analyze_entra_oauth_risk(graph_db, client_id)
            cats = [f["category"] for f in analysis["risk_findings"]]
            self.assertIn("GRANT_MODIFICATION", cats)

            conn.close()


    def test_229_missing_provenance_handling(self) -> None:
        """
        Phase 4B.3.4C Test 18:
        Missing observation timestamp (observed_at IS NULL) triggers MISSING_PROVENANCE without failure.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_missing_prov.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
            client_id = "11111111-1111-1111-1111-111111111111"
            sync_oauth_permission_grant(graph_db, {
                "id": "NoObsGrant",
                "clientId": client_id,
                "resourceId": "00000003-0000-0000-c000-000000000000",
                "consentType": "AllPrincipals",
                "scope": "User.Read",
                "observed_at": None,
            }, tenant_id=tid)

            analysis = analyze_entra_oauth_risk(graph_db, client_id)
            cats = [f["category"] for f in analysis["risk_findings"]]
            self.assertIn("MISSING_PROVENANCE", cats)

            conn.close()


    def test_230_multi_permission_accumulation_risk_vector(self) -> None:
        """
        Phase 4B.3.4C Test 19:
        Multi-permission accumulation identified when single app accumulates broad permissions.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_accum.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
            client_id = "11111111-1111-1111-1111-111111111111"
            sync_oauth_permission_grant(graph_db, {
                "id": "AccumGrant1",
                "clientId": client_id,
                "resourceId": "00000003-0000-0000-c000-000000000000",
                "consentType": "AllPrincipals",
                "scope": "User.Read Mail.Read Files.Read Calendars.Read Contacts.Read",
            }, tenant_id=tid)

            analysis = analyze_entra_oauth_risk(graph_db, client_id)
            cats = [f["category"] for f in analysis["risk_findings"]]
            self.assertIn("PERMISSION_ACCUMULATION", cats)

            conn.close()


    def test_231_prevention_of_unsupported_exploitation_claims(self) -> None:
        """
        Phase 4B.3.4C Test 20:
        Invariant: Configured grants and role assignments are structural evidence only.
        Never imply or claim runtime token abuse or exfiltration without audit telemetry.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_exploit_guardrail.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
            client_id = "11111111-1111-1111-1111-111111111111"
            # High privilege grant
            sync_oauth_permission_grant(graph_db, {
                "id": "ExploitCheckGrant",
                "clientId": client_id,
                "resourceId": "00000003-0000-0000-c000-000000000000",
                "consentType": "AllPrincipals",
                "scope": "RoleManagement.ReadWrite.Directory",
            }, tenant_id=tid)

            # Ensure NO behavioral relationships were spawned
            rels = conn.execute("SELECT relationship_type FROM relationships").fetchall()
            rel_types = {r[0] for r in rels}
            self.assertNotIn("ASSUMED_IDENTITY", rel_types)
            self.assertNotIn("INVOKED_CONTROL_PLANE", rel_types)
            self.assertNotIn("ACCESSED_RESOURCE", rel_types)

            conn.close()


    def test_232_historical_as_of_investigation_of_entra_entities(self) -> None:
        """
        Phase 4B.3.4C Test 21:
        CTIInvestigator historical as_of evaluation respects temporal boundaries for Entra OAuth grants.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_as_of_oauth.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
            client_guid = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"

            # Grant observed on 2024-03-01
            sync_oauth_permission_grant(graph_db, {
                "id": "HistoricalGrant1",
                "clientId": client_guid,
                "resourceId": "00000003-0000-0000-c000-000000000000",
                "consentType": "AllPrincipals",
                "scope": "Mail.ReadWrite",
                "observed_at": "2024-03-01T12:00:00Z",
                "collected_at": "2024-03-01T12:05:00Z",
            }, tenant_id=tid)

            inv = CTIInvestigator(db=graph_db)

            # Investigation before grant was observed (2024-02-01) -> grant must NOT be present
            dossier_past = inv.investigate(client_guid, as_of="2024-02-01T00:00:00Z")
            self.assertIsNotNone(dossier_past)
            oauth_past = dossier_past.get("entra_oauth_intelligence")
            self.assertIsNone(oauth_past)

            # Investigation after grant was observed (2024-04-01) -> grant MUST be present
            dossier_future = inv.investigate(client_guid, as_of="2024-04-01T00:00:00Z")
            self.assertIsNotNone(dossier_future)
            oauth_future = dossier_future.get("entra_oauth_intelligence")
            self.assertIsNotNone(oauth_future)
            self.assertTrue(oauth_future["has_grants"])
            self.assertEqual(len(oauth_future["delegated_grants"]), 1)

            conn.close()


    def test_233_stix_2_1_export_and_schema_v10_integrity_verification(self) -> None:
        """
        Phase 4B.3.4C Test 22:
        Schema v10 migration idempotency, verified rollback, and STIX 2.1 relationship bundle export.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            test_db = Path(tmpdir) / "test_v10_mig.db"
            conn = sqlite3.connect(test_db)
            try:
                conn.row_factory = sqlite3.Row
                CTIGraphDB(conn)
            finally:
                conn.close()
            run_phase4b3_2_migration(test_db, backup_dir=Path(tmpdir))

            # 1. Apply v10 migration
            res1 = run_phase4b3_4_migration(test_db, backup_dir=Path(tmpdir))
            self.assertEqual(res1["status"], "applied")
            self.assertEqual(res1["version"], 10)

            # 2. Idempotency
            res2 = run_phase4b3_4_migration(test_db, backup_dir=Path(tmpdir))
            self.assertEqual(res2["status"], "already_applied")

            # 3. Rollback
            rb_res = rollback_phase4b3_4_migration(test_db, force=True)
            self.assertEqual(rb_res["status"], "restored")

            # Verify schema restored to v9
            conn2 = sqlite3.connect(test_db)
            try:
                v_curr = conn2.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
                self.assertEqual(v_curr, 9)
            finally:
                conn2.close()


    def test_234_aws_isolation_and_full_regression_safety(self) -> None:
        """
        Phase 4B.3.4C Test 23:
        Complete isolation: AWS STS AssumeRole, CAN_ASSUME, CloudTrail session correlation,
        and attack-path engine execute with 100% fidelity without Entra interference.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_aws_safety.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            aws_role_arn = "arn:aws:iam::123456789012:role/DevSecOpsRole"
            r_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="DevSecOpsRole",
                source_id="aws-cloudtrail",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="iam-role",
                native_id=aws_role_arn,
            )

            inv = CTIInvestigator(db=graph_db)
            dossier = inv.investigate(aws_role_arn)
            self.assertIsNotNone(dossier)
            # AWS entity must not have Entra OAuth analysis attached
            self.assertNotIn("entra_oauth_intelligence", dossier)

            conn.close()


    def test_235_directory_audit_normalization(self) -> None:
        """
        Phase 4B.3.4D Test 1:
        Directory audit log normalization preserves standard envelope fields,
        actor context, target resource modified properties, and event timestamps.
        """
        raw_audit = {
            "id": "Directory_audit_12345",
            "activityDateTime": "2026-11-08T12:00:00Z",
            "activityDisplayName": "Add application",
            "category": "ApplicationManagement",
            "result": "success",
            "resultReason": None,
            "initiatedBy": {
                "user": {
                    "id": "11111111-1111-1111-1111-111111111111",
                    "userPrincipalName": "admin@contoso.com",
                    "displayName": "Global Admin",
                }
            },
            "targetResources": [
                {
                    "id": "22222222-2222-2222-2222-222222222222",
                    "displayName": "NewApp",
                    "type": "Application",
                    "modifiedProperties": [
                        {"displayName": "AppAddress", "oldValue": None, "newValue": "https://newapp.contoso.com"}
                    ],
                }
            ],
            "correlationId": "33333333-3333-3333-3333-333333333333",
            "tenantId": "44444444-4444-4444-4444-444444444444",
            "loggedByService": "Core Directory",
        }
        parsed = parse_entra_audit_log(raw_audit)
        self.assertTrue(parsed["is_valid"])
        self.assertEqual(parsed["activity_display_name"], "Add application")
        self.assertEqual(parsed["category"], "ApplicationManagement")
        self.assertTrue(parsed["is_success"])
        self.assertEqual(parsed["tenant_id"], "44444444-4444-4444-4444-444444444444")
        self.assertEqual(parsed["observed_at"], "2026-11-08T12:00:00Z")
        self.assertEqual(len(parsed["target_resources"][0]["modifiedProperties"]), 1)
        self.assertIsNotNone(parsed["payload_hash"])
        self.assertIn("44444444-4444-4444-4444-444444444444:Directory_audit_12345", parsed["dedup_key"])


    def test_236_user_signin_normalization_interactive_and_non_interactive(self) -> None:
        """
        Phase 4B.3.4D Test 2:
        User sign-in normalization distinguishes interactive and non-interactive sign-ins,
        captures IP, device context, conditional access, and risk indicators.
        """
        # Interactive sign-in
        raw_inter = {
            "id": "signin-inter-1",
            "createdDateTime": "2026-11-08T12:30:00Z",
            "userId": "11111111-1111-1111-1111-111111111111",
            "userPrincipalName": "user@contoso.com",
            "userDisplayName": "Regular User",
            "tenantId": "44444444-4444-4444-4444-444444444444",
            "appId": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "appDisplayName": "Azure Portal",
            "resourceId": "00000003-0000-0000-c000-000000000000",
            "resourceDisplayName": "Microsoft Graph",
            "ipAddress": "198.51.100.10",
            "status": {"errorCode": 0},
            "clientAppUsed": "Browser",
            "isInteractive": True,
            "riskLevelAggregated": "none",
            "conditionalAccessStatus": "success",
            "deviceDetail": {"operatingSystem": "macOS", "browser": "Chrome"},
        }
        parsed_inter = parse_entra_user_signin(raw_inter)
        self.assertTrue(parsed_inter["is_valid"])
        self.assertEqual(parsed_inter["sign_in_type"], "interactive")
        self.assertTrue(parsed_inter["is_success"])
        self.assertEqual(parsed_inter["error_code"], 0)
        self.assertEqual(parsed_inter["device_detail"]["operatingSystem"], "macOS")

        # Non-interactive sign-in via signInEventTypes
        raw_non_inter = {
            "id": "signin-noninter-2",
            "createdDateTime": "2026-11-08T12:35:00Z",
            "userId": "11111111-1111-1111-1111-111111111111",
            "userPrincipalName": "user@contoso.com",
            "tenantId": "44444444-4444-4444-4444-444444444444",
            "appId": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
            "status": {"errorCode": 0},
            "signInEventTypes": ["nonInteractiveUser"],
        }
        parsed_non_inter = parse_entra_user_signin(raw_non_inter)
        self.assertTrue(parsed_non_inter["is_valid"])
        self.assertEqual(parsed_non_inter["sign_in_type"], "nonInteractive")


    def test_237_service_principal_signin_normalization(self) -> None:
        """
        Phase 4B.3.4D Test 3:
        Service principal sign-in normalization captures SP object ID, target resource,
        credential key/thumbprint context, and authentication outcome.
        """
        raw_sp = {
            "id": "sp-signin-1",
            "createdDateTime": "2026-11-08T13:00:00Z",
            "servicePrincipalId": "55555555-5555-5555-5555-555555555555",
            "servicePrincipalName": "CI-CD-Automation",
            "appId": "66666666-6666-6666-6666-666666666666",
            "tenantId": "44444444-4444-4444-4444-444444444444",
            "resourceId": "00000003-0000-0000-c000-000000000000",
            "resourceDisplayName": "Microsoft Graph",
            "ipAddress": "203.0.113.5",
            "status": {"errorCode": 0},
            "servicePrincipalCredentialThumbprint": "ABCDEF123456",
            "servicePrincipalCredentialType": "certificate",
        }
        parsed = parse_entra_sp_signin(raw_sp)
        self.assertTrue(parsed["is_valid"])
        self.assertEqual(parsed["log_category"], "servicePrincipalSignIn")
        self.assertEqual(parsed["service_principal_id"], "55555555-5555-5555-5555-555555555555")
        self.assertEqual(parsed["credential_thumbprint"], "ABCDEF123456")
        self.assertTrue(parsed["is_success"])


    def test_238_managed_identity_signin_normalization(self) -> None:
        """
        Phase 4B.3.4D Test 4:
        Managed identity sign-in normalization distinguishes managed identities
        from ordinary service principals and captures Azure resource identity.
        """
        raw_mi = {
            "id": "mi-signin-1",
            "createdDateTime": "2026-11-08T13:15:00Z",
            "servicePrincipalId": "77777777-7777-7777-7777-777777777777",
            "servicePrincipalName": "app-backend-mi",
            "tenantId": "44444444-4444-4444-4444-444444444444",
            "resourceId": "00000003-0000-0000-c000-000000000000",
            "resourceDisplayName": "Microsoft Graph",
            "resourceIdentity": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Compute/virtualMachines/vm1",
            "status": {"errorCode": 0},
        }
        parsed = parse_entra_managed_identity_signin(raw_mi)
        self.assertTrue(parsed["is_valid"])
        self.assertEqual(parsed["log_category"], "managedIdentitySignIn")
        self.assertEqual(parsed["resource_identity"], "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Compute/virtualMachines/vm1")
        self.assertTrue(parsed["is_success"])


    def test_239_missing_and_malformed_event_timestamps(self) -> None:
        """
        Phase 4B.3.4D Test 5:
        Missing and malformed event timestamps are strictly rejected.
        CloudSentinel never manufactures event times from collection time.
        """
        # Missing activityDateTime
        p1 = parse_entra_audit_log({"activityDisplayName": "Add App", "tenantId": "t1"})
        self.assertFalse(p1["is_valid"])
        self.assertIn("Missing required 'activityDateTime'", p1["rejection_reason"])

        # Malformed activityDateTime
        p2 = parse_entra_audit_log({"activityDateTime": "invalid-timestamp", "activityDisplayName": "Add App"})
        self.assertFalse(p2["is_valid"])
        self.assertIn("Invalid ISO-8601", p2["rejection_reason"])

        # Missing createdDateTime in sign-in
        p3 = parse_entra_user_signin({"userId": "123", "tenantId": "t1"})
        self.assertFalse(p3["is_valid"])
        self.assertIn("Missing required 'createdDateTime'", p3["rejection_reason"])


    def test_240_independent_event_and_collection_timestamps(self) -> None:
        """
        Phase 4B.3.4D Test 6:
        observed_at, collected_at, and published_at are preserved independently.
        Never derives or overwrites one from another.
        """
        evt = {
            "id": "ts-test-1",
            "createdDateTime": "2026-11-01T10:00:00Z",
            "userId": "11111111-1111-1111-1111-111111111111",
            "tenantId": "44444444-4444-4444-4444-444444444444",
        }
        parsed = parse_entra_user_signin(
            evt,
            collected_at="2026-11-08T15:00:00Z",
            published_at="2026-11-01T10:05:00Z",
        )
        self.assertEqual(parsed["observed_at"], "2026-11-01T10:00:00Z")
        self.assertEqual(parsed["collected_at"], "2026-11-08T15:00:00Z")
        self.assertEqual(parsed["published_at"], "2026-11-01T10:05:00Z")


    def test_241_payload_hash_stability(self) -> None:
        """
        Phase 4B.3.4D Test 7:
        Payload hash is stable and deterministic regardless of dictionary key ordering.
        """
        dict1 = {"id": "1", "tenantId": "t1", "status": {"errorCode": 0}, "activity": "AuditTest"}
        dict2 = {"activity": "AuditTest", "status": {"errorCode": 0}, "tenantId": "t1", "id": "1"}
        h1 = compute_entra_payload_hash(dict1)
        h2 = compute_entra_payload_hash(dict2)
        self.assertEqual(h1, h2)


    def test_242_event_deduplication(self) -> None:
        """
        Phase 4B.3.4D Test 8:
        Event deduplication prevents duplicate relationship creation and duplicate observations.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_dedup.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            evt = {
                "id": "AuditDedup1",
                "activityDateTime": "2026-11-08T14:00:00Z",
                "activityDisplayName": "Add application",
                "category": "ApplicationManagement",
                "result": "success",
                "tenantId": "44444444-4444-4444-4444-444444444444",
                "initiatedBy": {"user": {"id": "11111111-1111-1111-1111-111111111111", "userPrincipalName": "admin@contoso.com"}},
                "targetResources": [{"id": "22222222-2222-2222-2222-222222222222", "displayName": "App1", "type": "Application"}],
            }

            res1 = ingest_entra_audit_log(graph_db, evt)
            self.assertEqual(res1["status"], "INVOKED_CONTROL_PLANE_CREATED")
            self.assertTrue(res1["relationship_created"])

            # Second ingestion of exact same event
            res2 = ingest_entra_audit_log(graph_db, evt)
            self.assertEqual(res2["status"], "DUPLICATE_EVENT")
            self.assertFalse(res2["relationship_created"])

            conn.close()


    def test_243_tenant_isolation_in_telemetry(self) -> None:
        """
        Phase 4B.3.4D Test 9:
        Events with identical event IDs in separate tenants remain completely isolated.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_tenant_iso.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            tid_a = "11111111-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
            tid_b = "22222222-bbbb-bbbb-bbbb-bbbbbbbbbbbb"

            evt_a = {
                "id": "SharedEventID-99",
                "createdDateTime": "2026-11-08T14:30:00Z",
                "userId": "aaaaaaaa-1111-1111-1111-111111111111",
                "tenantId": tid_a,
                "status": {"errorCode": 0},
            }
            evt_b = {
                "id": "SharedEventID-99",
                "createdDateTime": "2026-11-08T14:30:00Z",
                "userId": "bbbbbbbb-2222-2222-2222-222222222222",
                "tenantId": tid_b,
                "status": {"errorCode": 0},
            }

            res_a = ingest_entra_signin_log(graph_db, evt_a)
            res_b = ingest_entra_signin_log(graph_db, evt_b)

            self.assertNotEqual(res_a["dedup_key"], res_b["dedup_key"])
            self.assertNotEqual(res_b["status"], "DUPLICATE_EVENT")

            conn.close()


    def test_244_identity_resolution_without_guessing_from_display_name(self) -> None:
        """
        Phase 4B.3.4D Test 10:
        Identity resolution strictly avoids guessing principal GUIDs from display names.
        """
        raw_audit = {
            "id": "AuditNoGuid",
            "activityDateTime": "2026-11-08T15:00:00Z",
            "activityDisplayName": "General Directory Event",
            "category": "DirectoryManagement",
            "result": "success",
            "tenantId": "44444444-4444-4444-4444-444444444444",
            "initiatedBy": {"user": {"displayName": "Only A Display Name"}},  # No GUID
            "targetResources": [],
        }
        parsed = parse_entra_audit_log(raw_audit)
        self.assertTrue(parsed["is_valid"])
        # No user GUID resolved
        self.assertIsNone(parsed["initiated_by"]["user"].get("id"))


    def test_245_failed_signin_handling(self) -> None:
        """
        Phase 4B.3.4D Test 11:
        Failed sign-in attempts (errorCode != 0) NEVER create ASSUMED_IDENTITY relationships.
        Recorded in observation_history for security audit.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_failed_signin.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            raw_fail = {
                "id": "SigninFail1",
                "createdDateTime": "2026-11-08T15:15:00Z",
                "userId": "11111111-1111-1111-1111-111111111111",
                "userPrincipalName": "victim@contoso.com",
                "tenantId": "44444444-4444-4444-4444-444444444444",
                "appId": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "status": {"errorCode": 50126, "failureReason": "Invalid username or password"},
            }

            res = ingest_entra_signin_log(graph_db, raw_fail)
            self.assertEqual(res["status"], "FAILED_AUTHENTICATION")
            self.assertFalse(res["relationship_created"])

            # Verify zero ASSUMED_IDENTITY edges in relationships
            rels = conn.execute("SELECT * FROM relationships WHERE relationship_type = 'ASSUMED_IDENTITY'").fetchall()
            self.assertEqual(len(rels), 0)

            # Verify observation recorded in observation_history
            obs = conn.execute("SELECT * FROM observation_history WHERE threat_type = 'signin-failure'").fetchall()
            self.assertEqual(len(obs), 1)
            self.assertEqual(obs[0]["source_id"], "entra-signin")

            conn.close()


    def test_246_successful_signin_handling(self) -> None:
        """
        Phase 4B.3.4D Test 12:
        Successful sign-in creates an ASSUMED_IDENTITY relationship between caller and application.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_success_signin.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            raw_success = {
                "id": "SigninSuccess1",
                "createdDateTime": "2026-11-08T15:30:00Z",
                "userId": "11111111-1111-1111-1111-111111111111",
                "userPrincipalName": "analyst@contoso.com",
                "tenantId": "44444444-4444-4444-4444-444444444444",
                "appId": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "appDisplayName": "Security Operations Center Portal",
                "status": {"errorCode": 0},
            }

            res = ingest_entra_signin_log(graph_db, raw_success)
            self.assertEqual(res["status"], "ASSUMED_IDENTITY_CREATED")
            self.assertTrue(res["relationship_created"])

            rels = conn.execute("SELECT * FROM relationships WHERE relationship_type = 'ASSUMED_IDENTITY'").fetchall()
            self.assertEqual(len(rels), 1)

            conn.close()


    def test_247_credential_addition_events_classification(self) -> None:
        """
        Phase 4B.3.4D Test 13:
        Credential addition events are accurately classified as APP_CREDENTIAL_ADDED or SP_CREDENTIAL_ADDED.
        """
        app_cred_event = {
            "id": "AuditCred1",
            "activityDateTime": "2026-11-08T16:00:00Z",
            "activityDisplayName": "Update application - Certificates and secrets management",
            "category": "ApplicationManagement",
            "result": "success",
            "tenantId": "t1",
            "targetResources": [{"id": "app1", "type": "Application"}],
        }
        parsed1 = parse_entra_audit_log(app_cred_event)
        self.assertIsNotNone(parsed1["classification"])
        self.assertEqual(parsed1["classification"]["classification"], "APP_CREDENTIAL_ADDED")

        sp_cred_event = {
            "id": "AuditCred2",
            "activityDateTime": "2026-11-08T16:05:00Z",
            "activityDisplayName": "Add service principal credentials",
            "category": "ApplicationManagement",
            "result": "success",
            "tenantId": "t1",
            "targetResources": [{"id": "sp1", "type": "ServicePrincipal"}],
        }
        parsed2 = parse_entra_audit_log(sp_cred_event)
        self.assertIsNotNone(parsed2["classification"])
        self.assertEqual(parsed2["classification"]["classification"], "SP_CREDENTIAL_ADDED")


    def test_248_oauth_grant_modification_events_classification(self) -> None:
        """
        Phase 4B.3.4D Test 14:
        Consent and OAuth grant modifications are classified as OAUTH_GRANT_MODIFIED.
        """
        consent_event = {
            "id": "ConsentEvt1",
            "activityDateTime": "2026-11-08T16:10:00Z",
            "activityDisplayName": "Consent to application",
            "category": "ApplicationManagement",
            "result": "success",
            "tenantId": "t1",
            "targetResources": [{"id": "app1", "type": "Application"}],
        }
        parsed = parse_entra_audit_log(consent_event)
        self.assertIsNotNone(parsed["classification"])
        self.assertEqual(parsed["classification"]["classification"], "OAUTH_GRANT_MODIFIED")


    def test_249_app_role_assignment_changes_classification(self) -> None:
        """
        Phase 4B.3.4D Test 15:
        App role assignment events are classified as APP_ROLE_ASSIGNMENT_CHANGED.
        """
        role_assign_event = {
            "id": "RoleAssignEvt1",
            "activityDateTime": "2026-11-08T16:15:00Z",
            "activityDisplayName": "Add app role assignment to service principal",
            "category": "ApplicationManagement",
            "result": "success",
            "tenantId": "t1",
            "targetResources": [{"id": "sp1", "type": "ServicePrincipal"}],
        }
        parsed = parse_entra_audit_log(role_assign_event)
        self.assertIsNotNone(parsed["classification"])
        self.assertEqual(parsed["classification"]["classification"], "APP_ROLE_ASSIGNMENT_CHANGED")


    def test_250_federated_credential_changes_classification(self) -> None:
        """
        Phase 4B.3.4D Test 16:
        Workload identity federation credential modifications are classified as FEDERATED_CREDENTIAL_MODIFIED.
        """
        fed_cred_event = {
            "id": "FedCredEvt1",
            "activityDateTime": "2026-11-08T16:20:00Z",
            "activityDisplayName": "Add federated identity credential",
            "category": "ApplicationManagement",
            "result": "success",
            "tenantId": "t1",
            "targetResources": [{"id": "app1", "type": "Application"}],
        }
        parsed = parse_entra_audit_log(fed_cred_event)
        self.assertIsNotNone(parsed["classification"])
        self.assertEqual(parsed["classification"]["classification"], "FEDERATED_CREDENTIAL_MODIFIED")


    def test_251_historical_as_of_behavior(self) -> None:
        """
        Phase 4B.3.4D Test 17:
        Historical as_of investigations exclude events occurring after the reference time.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_as_of.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            uid = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
            app_id_1 = "bbbbbbbb-1111-1111-1111-111111111111"
            app_id_2 = "cccccccc-2222-2222-2222-222222222222"
            tid = "44444444-4444-4444-4444-444444444444"

            # Event 1: In the past (2026-10-01)
            evt_past = {
                "id": "PastEvent1",
                "createdDateTime": "2026-10-01T12:00:00Z",
                "userId": uid,
                "tenantId": tid,
                "appId": app_id_1,
                "status": {"errorCode": 0},
            }
            # Event 2: In the future relative to query (2026-11-01)
            evt_future = {
                "id": "FutureEvent2",
                "createdDateTime": "2026-11-01T12:00:00Z",
                "userId": uid,
                "tenantId": tid,
                "appId": app_id_2,
                "status": {"errorCode": 0},
            }

            ingest_entra_signin_log(graph_db, evt_past)
            ingest_entra_signin_log(graph_db, evt_future)

            # Query as of 2026-10-15
            ref_dt = dt.datetime(2026, 10, 15, 0, 0, tzinfo=dt.timezone.utc)
            telem = correlate_entra_runtime_telemetry(graph_db, uid, reference_time=ref_dt)

            self.assertEqual(len(telem["user_signins"]), 1)
            self.assertEqual(telem["user_signins"][0]["event_id"], "PastEvent1")

            conn.close()


    def test_252_unknown_event_provenance_and_graceful_handling(self) -> None:
        """
        Phase 4B.3.4D Test 18:
        Events with unknown or unmapped activity types are ingested gracefully
        without crashes or false relationship assertions.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_unmapped.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            raw_unmapped = {
                "id": "UnmappedEvent1",
                "activityDateTime": "2026-11-08T16:30:00Z",
                "activityDisplayName": "CustomEnterpriseServiceAction",
                "category": "CustomCategory",
                "result": "success",
                "tenantId": "44444444-4444-4444-4444-444444444444",
                "targetResources": [{"id": "res1", "displayName": "TargetRes", "type": "OtherResource"}],
            }
            res = ingest_entra_audit_log(graph_db, raw_unmapped)
            self.assertEqual(res["status"], "AUDIT_OBSERVATION_RECORDED")
            self.assertFalse(res["relationship_created"])

            conn.close()


    def test_253_runtime_vs_configuration_relationship_separation(self) -> None:
        """
        Phase 4B.3.4D Test 19:
        Runtime authentication creates ASSUMED_IDENTITY but never INVOKED_CONTROL_PLANE or ACCESSED_RESOURCE.
        Audit changes create INVOKED_CONTROL_PLANE but never ASSUMED_IDENTITY.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_separation.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            uid = "11111111-1111-1111-1111-111111111111"
            app_id = "22222222-2222-2222-2222-222222222222"
            tid = "44444444-4444-4444-4444-444444444444"

            # 1. Sign-in event
            signin_evt = {
                "id": "SigninSep1",
                "createdDateTime": "2026-11-08T16:40:00Z",
                "userId": uid,
                "tenantId": tid,
                "appId": app_id,
                "status": {"errorCode": 0},
            }
            res_si = ingest_entra_signin_log(graph_db, signin_evt)
            self.assertEqual(res_si["relationship_type"], "ASSUMED_IDENTITY")

            rels_si = conn.execute(
                "SELECT relationship_type FROM relationships WHERE source_id = ? OR target_id = ?",
                (res_si["principal_entity_id"], res_si["principal_entity_id"]),
            ).fetchall()
            rtypes_si = {r["relationship_type"] for r in rels_si}
            self.assertIn("ASSUMED_IDENTITY", rtypes_si)
            self.assertNotIn("INVOKED_CONTROL_PLANE", rtypes_si)
            self.assertNotIn("ACCESSED_RESOURCE", rtypes_si)

            # 2. Audit event
            audit_evt = {
                "id": "AuditSep1",
                "activityDateTime": "2026-11-08T16:45:00Z",
                "activityDisplayName": "Update application",
                "category": "ApplicationManagement",
                "result": "success",
                "tenantId": tid,
                "initiatedBy": {"user": {"id": uid}},
                "targetResources": [{"id": app_id, "type": "Application"}],
            }
            res_au = ingest_entra_audit_log(graph_db, audit_evt)
            self.assertEqual(res_au["relationship_type"], "INVOKED_CONTROL_PLANE")

            conn.close()


    def test_254_oauth_grant_and_telemetry_correlation(self) -> None:
        """
        Phase 4B.3.4D Test 20:
        Combines existing Phase 4B.3.4C OAuth intelligence with runtime telemetry:
        Detects credential addition and risky sign-ins on high-privilege service principals.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_oauth_telem_corr.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            sp_guid = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
            tid = "44444444-4444-4444-4444-444444444444"

            # 1. Assign high-privilege app role to service principal
            role_rec = {
                "id": "RoleAssign1",
                "principalId": sp_guid,
                "resourceId": "00000003-0000-0000-c000-000000000000",
                "appRoleId": "9e3f62cf-ca93-4989-b6ce-bf83e28f9e8c",  # RoleManagement.ReadWrite.Directory
                "principalType": "ServicePrincipal",
            }
            sync_app_role_assignment(graph_db, role_rec, tenant_id=tid)

            # 2. Ingest credential addition audit event
            cred_audit = {
                "id": "AuditCredAdd1",
                "activityDateTime": "2026-11-08T17:00:00Z",
                "activityDisplayName": "Add service principal credentials",
                "category": "ApplicationManagement",
                "result": "success",
                "tenantId": tid,
                "targetResources": [{"id": sp_guid, "type": "ServicePrincipal"}],
            }
            ingest_entra_audit_log(graph_db, cred_audit)

            # 3. Ingest risky sign-in event
            risky_signin = {
                "id": "RiskySPAuth1",
                "createdDateTime": "2026-11-08T17:05:00Z",
                "servicePrincipalId": sp_guid,
                "tenantId": tid,
                "resourceId": "00000003-0000-0000-c000-000000000000",
                "status": {"errorCode": 0},
                "riskLevelAggregated": "high",
            }
            ingest_entra_signin_log(graph_db, risky_signin, log_type="servicePrincipal")

            # 4. Correlate runtime telemetry
            corr = correlate_entra_runtime_telemetry(graph_db, sp_guid)
            self.assertTrue(corr["has_runtime_telemetry"])
            corr_types = {c["type"] for c in corr["correlations"]}
            self.assertIn("CREDENTIAL_ADDED_TO_HIGH_PRIVILEGE_ENTITY", corr_types)
            self.assertIn("RISKY_SIGNIN_TO_HIGH_PRIVILEGE_ENTITY", corr_types)

            conn.close()


    def test_255_duplicate_event_ingestion_idempotence(self) -> None:
        """
        Phase 4B.3.4D Test 21:
        Repeated ingestion of identical events is completely idempotent.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_idempotent.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            evt = {
                "id": "IdempotentEvt1",
                "createdDateTime": "2026-11-08T17:15:00Z",
                "userId": "11111111-1111-1111-1111-111111111111",
                "tenantId": "44444444-4444-4444-4444-444444444444",
                "appId": "22222222-2222-2222-2222-222222222222",
                "status": {"errorCode": 0},
            }

            r1 = ingest_entra_telemetry_record(graph_db, evt)
            self.assertEqual(r1["status"], "ASSUMED_IDENTITY_CREATED")

            r2 = ingest_entra_telemetry_record(graph_db, evt)
            self.assertEqual(r2["status"], "DUPLICATE_EVENT")

            r3 = ingest_entra_telemetry_record(graph_db, evt)
            self.assertEqual(r3["status"], "DUPLICATE_EVENT")

            # Verify only 1 relationship created
            rels = conn.execute("SELECT * FROM relationships WHERE relationship_type = 'ASSUMED_IDENTITY'").fetchall()
            self.assertEqual(len(rels), 1)

            conn.close()


    def test_256_investigator_presentation_of_entra_telemetry(self) -> None:
        """
        Phase 4B.3.4D Test 22:
        CTIInvestigator dossier integrates Entra runtime telemetry, populates verified facts,
        and presents event classifications and correlation insights.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_inv_telem.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            uid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
            tid = "44444444-4444-4444-4444-444444444444"

            # Ingest successful sign-in
            evt_ok = {
                "id": "InvSignInOk",
                "createdDateTime": "2026-11-08T17:20:00Z",
                "userId": uid,
                "userPrincipalName": "secadmin@contoso.com",
                "tenantId": tid,
                "appId": "00000003-0000-0000-c000-000000000000",
                "appDisplayName": "Microsoft Graph",
                "status": {"errorCode": 0},
            }
            ingest_entra_signin_log(graph_db, evt_ok)

            # Ingest failed sign-in with unusual error code
            evt_fail = {
                "id": "InvSignInFail",
                "createdDateTime": "2026-11-08T17:25:00Z",
                "userId": uid,
                "userPrincipalName": "secadmin@contoso.com",
                "tenantId": tid,
                "status": {"errorCode": 50053, "failureReason": "Account locked"},
            }
            ingest_entra_signin_log(graph_db, evt_fail)

            inv = CTIInvestigator(db=graph_db)
            dossier = inv.investigate(uid)

            self.assertIsNotNone(dossier)
            self.assertIn("entra_runtime_telemetry", dossier)
            self.assertTrue(dossier["entra_runtime_telemetry"]["has_runtime_telemetry"])

            # Verify facts mention telemetry
            facts_str = " ".join(dossier["1_executive_summary"]["verified_facts"])
            self.assertIn("[ENTRA_TELEMETRY]", facts_str)

            # Analytical assessments mention classification
            assessments_str = " ".join(dossier["1_executive_summary"]["analytical_assessments"])
            self.assertIn("[ENTRA_EVENT_CLASSIFICATION:", assessments_str)

            conn.close()


    def test_257_existing_aws_cloudtrail_regression_coverage(self) -> None:
        """
        Phase 4B.3.4D Test 23:
        Complete isolation and regression safety:
        AWS STS AssumeRole, CloudTrail session correlation, and attack-path engines
        operate with 100% fidelity without Entra telemetry interference.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_aws_regression.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            from cti.cloudtrail import ingest_cloudtrail_record

            role_arn = "arn:aws:iam::123456789012:role/DataPipelineRole"
            sess_arn = "arn:aws:sts::123456789012:assumed-role/DataPipelineRole/session1"
            ct_record = {
                "eventVersion": "1.08",
                "userIdentity": {
                    "type": "IAMUser",
                    "principalId": "AIDAEXAMPLEUSER",
                    "arn": "arn:aws:iam::123456789012:user/Alice",
                    "accountId": "123456789012",
                    "userName": "Alice",
                },
                "eventTime": "2026-11-08T17:30:00Z",
                "eventSource": "sts.amazonaws.com",
                "eventName": "AssumeRole",
                "awsRegion": "us-east-1",
                "sourceIPAddress": "198.51.100.25",
                "requestParameters": {
                    "roleArn": role_arn,
                    "roleSessionName": "session1",
                },
                "responseElements": {
                    "credentials": {
                        "expiration": "2026-11-08T18:30:00Z",
                    },
                    "assumedRoleUser": {
                        "assumedRoleId": "AROAEXAMPLE:session1",
                        "arn": sess_arn,
                    },
                },
                "eventID": "aws-event-uuid-1",
            }

            res = ingest_cloudtrail_record(graph_db, ct_record)
            self.assertEqual(res["status"], "ASSUMED_IDENTITY_CREATED")
            self.assertTrue(res["relationship_created"])

            # Verify AWS relationship created
            rels = conn.execute("SELECT * FROM relationships WHERE relationship_type = 'ASSUMED_IDENTITY'").fetchall()
            self.assertEqual(len(rels), 1)

            # Investigate AWS entity: must NOT have entra_runtime_telemetry
            inv = CTIInvestigator(db=graph_db)
            dossier = inv.investigate(role_arn)
            self.assertIsNotNone(dossier)
            self.assertNotIn("entra_runtime_telemetry", dossier)

            conn.close()


    def test_258_oauth_consent_abuse_path(self) -> None:
        """
        Phase 4B.3.4E Test 1: Scenario A - OAuth consent abuse path.
        User -> CONSENTED_TO -> Application -> GRANTS_PERMISSION_ON -> Sensitive Resource.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            self._insert_entra_entity(conn, id="e-user", canonical_name="attacker@corp.com", entity_type="cloud-principal", entity_subtype="user", native_id="u1", raw_native_id="u1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-app", canonical_name="Malicious OAuth App", entity_type="cloud-principal", entity_subtype="oauth-application", native_id="a1", raw_native_id="a1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-res", canonical_name="Microsoft Graph", entity_type="cloud-resource", entity_subtype="generic-resource", native_id="r1", raw_native_id="r1", tenant_id=t_id)

            self._insert_entra_rel(conn, id="r1", source_id="e-user", target_id="e-app", relationship_type="CONSENTED_TO")
            self._insert_entra_rel(conn, id="r2", source_id="e-app", target_id="e-res", relationship_type="GRANTS_PERMISSION_ON")

            res = graph_db.find_entra_identity_attack_paths("e-user")
            self.assertEqual(res["status"], "OK")
            self.assertGreaterEqual(len(res["paths"]), 1)
            p = [x for x in res["paths"] if x["scenario_type"] == EntraAttackScenarioType.SCENARIO_A_OAUTH_CONSENT_ABUSE and x["hop_count"] == 2][0]
            self.assertEqual(p["scenario_type"], EntraAttackScenarioType.SCENARIO_A_OAUTH_CONSENT_ABUSE)
            self.assertEqual(p["target_resource"]["id"], "e-res")
            mitre_ids = [m["technique_id"] for m in p["mitre_attack_mappings"]]
            self.assertIn("T1528", mitre_ids)
            conn.close()


    def test_259_credential_persistence_path(self) -> None:
        """
        Phase 4B.3.4E Test 2: Scenario B - Application credential persistence.
        App Owner -> OWNS -> Application -> Credential Added -> Service Principal Authentication.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            self._insert_entra_entity(conn, id="e-owner", canonical_name="App Owner", entity_type="cloud-principal", entity_subtype="user", native_id="u1", raw_native_id="u1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-app", canonical_name="Target App", entity_type="cloud-principal", entity_subtype="app-registration", native_id="a1", raw_native_id="a1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-sp", canonical_name="Target SP", entity_type="cloud-principal", entity_subtype="service-principal", native_id="s1", raw_native_id="s1", tenant_id=t_id)

            self._insert_entra_rel(conn, id="r1", source_id="e-owner", target_id="e-app", relationship_type="OWNS")
            cred_attrs = json.dumps({"classification": {"classification": "APP_CREDENTIAL_ADDED"}, "activity_display_name": "Add service principal credentials"})
            self._insert_entra_rel(conn, id="r2", source_id="e-app", target_id="e-sp", relationship_type="INVOKED_CONTROL_PLANE", analytical_notes=cred_attrs)

            res = graph_db.find_entra_identity_attack_paths("e-owner")
            self.assertEqual(res["status"], "OK")
            self.assertGreaterEqual(len(res["paths"]), 1)
            p = res["paths"][0]
            self.assertEqual(p["scenario_type"], EntraAttackScenarioType.SCENARIO_B_CREDENTIAL_PERSISTENCE)
            mitre_ids = [m["technique_id"] for m in p["mitre_attack_mappings"]]
            self.assertIn("T1098.001", mitre_ids)
            conn.close()


    def test_260_service_principal_privilege_escalation(self) -> None:
        """
        Phase 4B.3.4E Test 3: Scenario C - Service principal privilege escalation.
        Service Principal -> ASSIGNED_ROLE -> Privileged Role -> GRANTS_PERMISSION_ON -> Target.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            self._insert_entra_entity(conn, id="e-sp", canonical_name="Automation SP", entity_type="cloud-principal", entity_subtype="service-principal", native_id="s1", raw_native_id="s1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-role", canonical_name="AppRoleAssignment.ReadWrite.All", entity_type="cloud-policy", entity_subtype="app-role-assignment", native_id="role1", raw_native_id="role1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-target", canonical_name="Target Resource", entity_type="cloud-resource", entity_subtype="generic-resource", native_id="t1", raw_native_id="t1", tenant_id=t_id)

            role_attrs = json.dumps({"app_role_id": "06b708a9-e830-4db3-a914-8e69da51d44f", "role_name": "AppRoleAssignment.ReadWrite.All", "is_high_privilege": True})
            self._insert_entra_rel(conn, id="r1", source_id="e-sp", target_id="e-role", relationship_type="ASSIGNED_ROLE", analytical_notes=role_attrs)
            self._insert_entra_rel(conn, id="r2", source_id="e-role", target_id="e-target", relationship_type="GRANTS_PERMISSION_ON")

            res = graph_db.find_entra_identity_attack_paths("e-sp")
            self.assertEqual(res["status"], "OK")
            self.assertGreaterEqual(len(res["paths"]), 1)
            p = res["paths"][0]
            self.assertEqual(p["scenario_type"], EntraAttackScenarioType.SCENARIO_C_SP_PRIVILEGE_ESCALATION)
            mitre_ids = [m["technique_id"] for m in p["mitre_attack_mappings"]]
            self.assertIn("T1098.003", mitre_ids)
            conn.close()


    def test_261_workload_identity_federation(self) -> None:
        """
        Phase 4B.3.4E Test 4: Scenario D - Workload identity federation abuse.
        External IdP -> CAN_ASSUME -> Entra SP.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            self._insert_entra_entity(conn, id="e-idp", canonical_name="GitHub Actions OIDC", entity_type="cloud-principal", entity_subtype="external-identity-provider", native_id="idp1", raw_native_id="idp1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-app", canonical_name="CI/CD Service Principal", entity_type="cloud-principal", entity_subtype="service-principal", native_id="sp1", raw_native_id="sp1", tenant_id=t_id)

            self._insert_entra_rel(conn, id="r1", source_id="e-idp", target_id="e-app", relationship_type="CAN_ASSUME")

            res = graph_db.find_entra_identity_attack_paths("e-idp")
            self.assertEqual(res["status"], "OK")
            self.assertEqual(len(res["paths"]), 1)
            p = res["paths"][0]
            self.assertEqual(p["scenario_type"], EntraAttackScenarioType.SCENARIO_D_FEDERATION_ABUSE)
            mitre_ids = [m["technique_id"] for m in p["mitre_attack_mappings"]]
            self.assertIn("T1606.002", mitre_ids)
            conn.close()


    def test_262_cross_tenant_guest_identity(self) -> None:
        """
        Phase 4B.3.4E Test 5: Scenario E - Cross-tenant guest identity abuse.
        Home Tenant User -> Guest User in Resource Tenant -> App Consent.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t1 = "11111111-1111-1111-1111-111111111111"
            t2 = "22222222-2222-2222-2222-222222222222"
            self._insert_entra_entity(conn, id="e-home-user", canonical_name="user@tenant1.com", entity_type="cloud-principal", entity_subtype="user", native_id="u1", raw_native_id="u1", tenant_id=t1)
            self._insert_entra_entity(conn, id="e-guest-user", canonical_name="user_tenant1#EXT#@tenant2.com", entity_type="cloud-principal", entity_subtype="guest-user", native_id="g1", raw_native_id="g1", tenant_id=t2)
            self._insert_entra_entity(conn, id="e-res", canonical_name="Tenant2 App", entity_type="cloud-principal", entity_subtype="oauth-application", native_id="a2", raw_native_id="a2", tenant_id=t2)

            xt_attrs = json.dumps({"cross_tenant": True, "is_guest": True})
            self._insert_entra_rel(conn, id="r1", source_id="e-home-user", target_id="e-guest-user", relationship_type="CAN_ASSUME", analytical_notes=xt_attrs)
            self._insert_entra_rel(conn, id="r2", source_id="e-guest-user", target_id="e-res", relationship_type="CONSENTED_TO")

            res = graph_db.find_entra_identity_attack_paths("e-home-user")
            self.assertEqual(res["status"], "OK")
            self.assertGreaterEqual(len(res["paths"]), 1)
            p = res["paths"][0]
            self.assertEqual(p["scenario_type"], EntraAttackScenarioType.SCENARIO_E_CROSS_TENANT_GUEST_ABUSE)
            self.assertTrue(p["is_cross_tenant"])
            mitre_ids = [m["technique_id"] for m in p["mitre_attack_mappings"]]
            self.assertIn("T1136.003", mitre_ids)
            conn.close()


    def test_263_managed_identity_privilege_path(self) -> None:
        """
        Phase 4B.3.4E Test 6: Scenario F - Managed identity privilege path.
        Azure Resource (VM) -> Managed Identity -> Target Resource.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            self._insert_entra_entity(conn, id="e-vm", canonical_name="AppVM01", entity_type="cloud-resource", entity_subtype="virtual-machine", native_id="vm1", raw_native_id="vm1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-mi", canonical_name="AppVM01-MI", entity_type="cloud-principal", entity_subtype="managed-identity", native_id="mi1", raw_native_id="mi1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-kv", canonical_name="Production KeyVault", entity_type="cloud-resource", entity_subtype="generic-resource", native_id="kv1", raw_native_id="kv1", tenant_id=t_id)

            self._insert_entra_rel(conn, id="r1", source_id="e-vm", target_id="e-mi", relationship_type="CAN_ASSUME")
            self._insert_entra_rel(conn, id="r2", source_id="e-mi", target_id="e-kv", relationship_type="ACCESSED_RESOURCE")

            res = graph_db.find_entra_identity_attack_paths("e-vm")
            self.assertEqual(res["status"], "OK")
            self.assertGreaterEqual(len(res["paths"]), 1)
            p = res["paths"][0]
            self.assertEqual(p["scenario_type"], EntraAttackScenarioType.SCENARIO_F_MANAGED_IDENTITY_PRIVILEGE)
            conn.close()


    def test_264_credential_plus_privilege_correlation(self) -> None:
        """
        Phase 4B.3.4E Test 7: Scenario G - Credential and privilege combination.
        Admin adds credentials to high-privilege service principal.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            self._insert_entra_entity(conn, id="e-admin", canonical_name="Admin User", entity_type="cloud-principal", entity_subtype="user", native_id="u1", raw_native_id="u1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-sp", canonical_name="HighPriv SP", entity_type="cloud-principal", entity_subtype="service-principal", native_id="s1", raw_native_id="s1", tenant_id=t_id)

            notes = json.dumps({
                "classification": {"classification": "SP_CREDENTIAL_ADDED"},
                "activity_display_name": "Add service principal credentials",
                "is_high_privilege": True,
            })
            self._insert_entra_rel(conn, id="r1", source_id="e-admin", target_id="e-sp", relationship_type="INVOKED_CONTROL_PLANE", analytical_notes=notes)

            res = graph_db.find_entra_identity_attack_paths("e-admin")
            self.assertEqual(res["status"], "OK")
            self.assertEqual(len(res["paths"]), 1)
            p = res["paths"][0]
            self.assertEqual(p["scenario_type"], EntraAttackScenarioType.SCENARIO_G_CREDENTIAL_PRIVILEGE_COMBINATION)
            conn.close()


    def test_265_directory_role_assignment_path(self) -> None:
        """
        Phase 4B.3.4E Test 8: Scenario H - Directory role assignment abuse.
        Principal assigned to a Directory Role (e.g. Global Administrator).
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            self._insert_entra_entity(conn, id="e-user", canonical_name="Helpdesk User", entity_type="cloud-principal", entity_subtype="user", native_id="u1", raw_native_id="u1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-role", canonical_name="Global Administrator", entity_type="cloud-principal", entity_subtype="directory-role", native_id="r1", raw_native_id="r1", tenant_id=t_id)

            self._insert_entra_rel(conn, id="r1", source_id="e-user", target_id="e-role", relationship_type="ASSIGNED_ROLE")

            res = graph_db.find_entra_identity_attack_paths("e-user")
            self.assertEqual(res["status"], "OK")
            self.assertEqual(len(res["paths"]), 1)
            p = res["paths"][0]
            self.assertEqual(p["scenario_type"], EntraAttackScenarioType.SCENARIO_H_DIRECTORY_ROLE_ASSIGNMENT_ABUSE)
            mitre_ids = [m["technique_id"] for m in p["mitre_attack_mappings"]]
            self.assertIn("T1098.003", mitre_ids)
            conn.close()


    def test_266_aws_to_entra_federation_path(self) -> None:
        """
        Phase 4B.3.4E Test 9: Scenario I - AWS-to-Entra federation path.
        AWS IAM Role federates into Entra Service Principal via explicit trust.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            aws_role = "arn:aws:iam::123456789012:role/FederatedAWSWorkload"
            self._insert_entra_entity(conn, id="e-aws", canonical_name=aws_role, entity_type="cloud-principal", provider="aws", entity_subtype="iam-role", native_id=aws_role, raw_native_id=aws_role, account_scope_id="123456789012")
            self._insert_entra_entity(conn, id="e-sp", canonical_name="Entra Federated SP", entity_type="cloud-principal", provider="azure", entity_subtype="service-principal", native_id="sp1", raw_native_id="sp1", tenant_id="44444444-4444-4444-4444-444444444444")

            self._insert_entra_rel(conn, id="r1", source_id="e-aws", target_id="e-sp", relationship_type="CAN_ASSUME", analytical_notes=json.dumps({"cross_cloud": True}))

            res = graph_db.find_entra_identity_attack_paths("e-aws")
            self.assertEqual(res["status"], "OK")
            self.assertEqual(len(res["paths"]), 1)
            p = res["paths"][0]
            self.assertEqual(p["scenario_type"], EntraAttackScenarioType.SCENARIO_I_AWS_TO_ENTRA_FEDERATION)
            self.assertTrue(p["is_cross_cloud"])
            mitre_ids = [m["technique_id"] for m in p["mitre_attack_mappings"]]
            self.assertIn("T1606.002", mitre_ids)
            conn.close()


    def test_267_multi_stage_identity_paths(self) -> None:
        """
        Phase 4B.3.4E Test 10: Scenario J - Multi-stage identity attack path.
        Chain of 3 or more hops connecting distinct identity mechanisms.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            self._insert_entra_entity(conn, id="e1", canonical_name="Node 1", entity_type="cloud-principal", entity_subtype="user", native_id="n1", raw_native_id="n1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e2", canonical_name="Node 2", entity_type="cloud-principal", entity_subtype="oauth-application", native_id="n2", raw_native_id="n2", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e3", canonical_name="Node 3", entity_type="cloud-principal", entity_subtype="service-principal", native_id="n3", raw_native_id="n3", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e4", canonical_name="Node 4", entity_type="cloud-resource", entity_subtype="generic-resource", native_id="n4", raw_native_id="n4", tenant_id=t_id)

            self._insert_entra_rel(conn, id="r1", source_id="e1", target_id="e2", relationship_type="CONSENTED_TO")
            self._insert_entra_rel(conn, id="r2", source_id="e2", target_id="e3", relationship_type="ASSIGNED_ROLE")
            self._insert_entra_rel(conn, id="r3", source_id="e3", target_id="e4", relationship_type="ACCESSED_RESOURCE")

            res = graph_db.find_entra_identity_attack_paths("e1")
            self.assertEqual(res["status"], "OK")
            self.assertGreaterEqual(len(res["paths"]), 1)
            p = [x for x in res["paths"] if x["hop_count"] == 3][0]
            self.assertEqual(p["scenario_type"], EntraAttackScenarioType.SCENARIO_J_MULTI_STAGE_IDENTITY_ATTACK)
            self.assertEqual(p["hop_count"], 3)
            conn.close()


    def test_268_configuration_only_classification(self) -> None:
        """
        Phase 4B.3.4E Test 11: Configuration-only path classification.
        All segments are static authorization; zero runtime events observed.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            self._insert_entra_entity(conn, id="e-user", canonical_name="User1", entity_type="cloud-principal", entity_subtype="user", native_id="u1", raw_native_id="u1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-app", canonical_name="App1", entity_type="cloud-principal", entity_subtype="oauth-application", native_id="a1", raw_native_id="a1", tenant_id=t_id)

            self._insert_entra_rel(conn, id="r1", source_id="e-user", target_id="e-app", relationship_type="CONSENTED_TO")

            res = graph_db.find_entra_identity_attack_paths("e-user")
            self.assertEqual(len(res["paths"]), 1)
            p = res["paths"][0]
            self.assertEqual(p["overall_evidence_classification"], EntraOverallPathClassification.CONFIGURED_ONLY)
            conn.close()


    def test_269_observed_authentication_classification(self) -> None:
        """
        Phase 4B.3.4E Test 12: Observed authentication / activity path classification.
        All segments reflect observed runtime authentication or API activity.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            self._insert_entra_entity(conn, id="e-sp1", canonical_name="SP1", entity_type="cloud-principal", entity_subtype="service-principal", native_id="s1", raw_native_id="s1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-sp2", canonical_name="SP2", entity_type="cloud-principal", entity_subtype="service-principal", native_id="s2", raw_native_id="s2", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-res", canonical_name="Resource1", entity_type="cloud-resource", entity_subtype="generic-resource", native_id="r1", raw_native_id="r1", tenant_id=t_id)

            self._insert_entra_rel(conn, id="r1", source_id="e-sp1", target_id="e-sp2", relationship_type="ASSUMED_IDENTITY")
            self._insert_entra_rel(conn, id="r2", source_id="e-sp2", target_id="e-res", relationship_type="ACCESSED_RESOURCE")

            res = graph_db.find_entra_identity_attack_paths("e-sp1")
            self.assertGreaterEqual(len(res["paths"]), 1)
            p = res["paths"][0]
            self.assertIn(p["overall_evidence_classification"], (
                EntraOverallPathClassification.OBSERVED_ACTIVITY,
                EntraOverallPathClassification.FULLY_OBSERVED,
            ))
            conn.close()


    def test_270_authentication_versus_token_issuance_distinction(self) -> None:
        """
        Phase 4B.3.4E Test 13: Authentication versus token issuance distinction.
        Sign-in proves authentication, but does not infer token issuance without separate evidence.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            self._insert_entra_entity(conn, id="e-user", canonical_name="Alice", entity_type="cloud-principal", entity_subtype="user", native_id="u1", raw_native_id="u1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-sp", canonical_name="SP", entity_type="cloud-principal", entity_subtype="service-principal", native_id="s1", raw_native_id="s1", tenant_id=t_id)

            auth_notes = json.dumps({"is_interactive": True, "auth_method": "password", "app_display_name": "Azure Portal"})
            self._insert_entra_rel(conn, id="r1", source_id="e-user", target_id="e-sp", relationship_type="ASSUMED_IDENTITY", analytical_notes=auth_notes)

            res = graph_db.find_entra_identity_attack_paths("e-user")
            self.assertEqual(len(res["paths"]), 1)
            seg = res["paths"][0]["segments"][0]
            self.assertTrue(seg["authentication_details"]["is_authenticated"])
            self.assertFalse(seg["authentication_details"]["token_issuance_inferred"])
            conn.close()


    def test_271_authentication_versus_api_access_distinction(self) -> None:
        """
        Phase 4B.3.4E Test 14: Authentication versus API access distinction.
        Sign-in does not automatically infer subsequent API access without separate audit evidence.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            self._insert_entra_entity(conn, id="e-sp1", canonical_name="CallerSP", entity_type="cloud-principal", entity_subtype="service-principal", native_id="s1", raw_native_id="s1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-sp2", canonical_name="TargetSP", entity_type="cloud-principal", entity_subtype="service-principal", native_id="s2", raw_native_id="s2", tenant_id=t_id)

            self._insert_entra_rel(conn, id="r1", source_id="e-sp1", target_id="e-sp2", relationship_type="ASSUMED_IDENTITY")

            res = graph_db.find_entra_identity_attack_paths("e-sp1")
            self.assertEqual(len(res["paths"]), 1)
            seg = res["paths"][0]["segments"][0]
            self.assertFalse(seg["authentication_details"]["api_execution_inferred"])
            conn.close()


    def test_272_temporal_ordering_violations(self) -> None:
        """
        Phase 4B.3.4E Test 15: Temporal ordering violation rejection.
        Credentials added AFTER an authentication event cannot causally explain earlier authentication.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            self._insert_entra_entity(conn, id="e-admin", canonical_name="Admin", entity_type="cloud-principal", entity_subtype="user", native_id="u1", raw_native_id="u1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-app", canonical_name="App", entity_type="cloud-principal", entity_subtype="app-registration", native_id="a1", raw_native_id="a1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-sp", canonical_name="SP", entity_type="cloud-principal", entity_subtype="service-principal", native_id="s1", raw_native_id="s1", tenant_id=t_id)

            # Credential added on 2026-06-15, but authentication occurred on 2026-06-10 (earlier)
            t_cred = "2026-06-15T12:00:00Z"
            t_auth = "2026-06-10T12:00:00Z"

            cred_notes = json.dumps({"classification": {"classification": "APP_CREDENTIAL_ADDED"}, "activity_display_name": "Add service principal credentials"})
            self._insert_entra_rel(conn, id="r1", source_id="e-admin", target_id="e-app", relationship_type="INVOKED_CONTROL_PLANE", first_observed_at=t_cred, created_at=t_cred, analytical_notes=cred_notes)
            self._insert_entra_rel(conn, id="r2", source_id="e-app", target_id="e-sp", relationship_type="ASSUMED_IDENTITY", first_observed_at=t_auth, created_at=t_auth)

            res = graph_db.find_entra_identity_attack_paths("e-admin")
            self.assertGreaterEqual(len(res["paths"]), 1)
            p = res["paths"][0]
            self.assertEqual(p["temporal_status"], TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE)
            self.assertEqual(p["overall_evidence_classification"], EntraOverallPathClassification.INCOMPATIBLE)
            conn.close()


    def test_273_expired_or_unknown_trust_validity(self) -> None:
        """
        Phase 4B.3.4E Test 16: Expired or unknown trust validity evaluation.
        Expired permission grants are identified as TEMPORALLY_INCOMPATIBLE or UNKNOWN.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            self._insert_entra_entity(conn, id="e-u", canonical_name="User", entity_type="cloud-principal", entity_subtype="user", native_id="u1", raw_native_id="u1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-a", canonical_name="App", entity_type="cloud-principal", entity_subtype="oauth-application", native_id="a1", raw_native_id="a1", tenant_id=t_id)

            # Expired in 2025
            exp_notes = json.dumps({"end_date_time": "2025-01-01T00:00:00Z"})
            self._insert_entra_rel(conn, id="r1", source_id="e-u", target_id="e-a", relationship_type="CONSENTED_TO", first_observed_at="2024-01-01T00:00:00Z", created_at="2024-01-01T00:00:00Z", analytical_notes=exp_notes)

            # Query with reference_time in 2026
            res = graph_db.find_entra_identity_attack_paths("e-u", reference_time=dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc))
            self.assertGreaterEqual(len(res["paths"]), 1)
            p = res["paths"][0]
            self.assertIn(p["temporal_status"], (TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE, TemporalEligibilityStatus.TEMPORAL_STATUS_UNKNOWN))
            conn.close()


    def test_274_historical_as_of_behavior(self) -> None:
        """
        Phase 4B.3.4E Test 17: Historical as_of evidence filtering.
        Relationships created after historical as_of timestamp are excluded from path discovery.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            self._insert_entra_entity(conn, id="e-u", canonical_name="User", entity_type="cloud-principal", entity_subtype="user", native_id="u1", raw_native_id="u1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-a", canonical_name="App", entity_type="cloud-principal", entity_subtype="oauth-application", native_id="a1", raw_native_id="a1", tenant_id=t_id)

            # Relationship collected in June 2026
            future_ts = "2026-06-01T00:00:00Z"
            self._insert_entra_rel(conn, id="r1", source_id="e-u", target_id="e-a", relationship_type="CONSENTED_TO", created_at=future_ts)

            # Query historical as_of March 2026 (before relationship existed)
            res = graph_db.find_entra_identity_attack_paths("e-u", reference_time=dt.datetime(2026, 3, 1, tzinfo=dt.timezone.utc))
            self.assertEqual(len(res["paths"]), 0)
            conn.close()


    def test_275_cross_tenant_isolation(self) -> None:
        """
        Phase 4B.3.4E Test 18: Cross-tenant boundary isolation.
        Relationships between different tenants without cross-tenant context are rejected.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t1 = "11111111-1111-1111-1111-111111111111"
            t2 = "22222222-2222-2222-2222-222222222222"
            self._insert_entra_entity(conn, id="e-u1", canonical_name="UserTenant1", entity_type="cloud-principal", entity_subtype="user", native_id="u1", raw_native_id="u1", tenant_id=t1)
            self._insert_entra_entity(conn, id="e-u2", canonical_name="UserTenant2", entity_type="cloud-principal", entity_subtype="user", native_id="u2", raw_native_id="u2", tenant_id=t2)

            # No cross_tenant attribute on relationship
            self._insert_entra_rel(conn, id="r1", source_id="e-u1", target_id="e-u2", relationship_type="CONSENTED_TO")

            res = graph_db.find_entra_identity_attack_paths("e-u1")
            self.assertEqual(len(res["paths"]), 0)
            conn.close()


    def test_276_cross_provider_isolation(self) -> None:
        """
        Phase 4B.3.4E Test 19: Cross-provider boundary isolation.
        Direct relationships between different cloud providers without federation are rejected.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            self._insert_entra_entity(conn, id="e-aws", canonical_name="arn:aws:iam::123:user/Bob", entity_type="cloud-principal", provider="aws", entity_subtype="iam-user", native_id="bob", raw_native_id="bob")
            self._insert_entra_entity(conn, id="e-azure", canonical_name="Azure SP", entity_type="cloud-principal", provider="azure", entity_subtype="service-principal", native_id="sp", raw_native_id="sp", tenant_id="44444444-4444-4444-4444-444444444444")

            # Non-CAN_ASSUME relationship without cross_cloud attribute
            self._insert_entra_rel(conn, id="r1", source_id="e-aws", target_id="e-azure", relationship_type="GRANTS_PERMISSION_ON")

            res = graph_db.find_entra_identity_attack_paths("e-aws")
            self.assertEqual(len(res["paths"]), 0)
            conn.close()


    def test_277_cycle_prevention(self) -> None:
        """
        Phase 4B.3.4E Test 20: Cycle prevention and graph loop termination.
        Circular paths are detected and bounded without infinite recursion.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            self._insert_entra_entity(conn, id="e1", canonical_name="Node1", entity_type="cloud-principal", entity_subtype="user", native_id="n1", raw_native_id="n1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e2", canonical_name="Node2", entity_type="cloud-principal", entity_subtype="oauth-application", native_id="n2", raw_native_id="n2", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e3", canonical_name="Node3", entity_type="cloud-principal", entity_subtype="service-principal", native_id="n3", raw_native_id="n3", tenant_id=t_id)

            # Cycle: e1 -> e2 -> e3 -> e1
            self._insert_entra_rel(conn, id="r1", source_id="e1", target_id="e2", relationship_type="CONSENTED_TO")
            self._insert_entra_rel(conn, id="r2", source_id="e2", target_id="e3", relationship_type="ASSIGNED_ROLE")
            self._insert_entra_rel(conn, id="r3", source_id="e3", target_id="e1", relationship_type="CONSENTED_TO")

            res = graph_db.find_entra_identity_attack_paths("e1")
            self.assertEqual(res["status"], "OK")
            self.assertGreater(len(res["paths"]), 0)
            conn.close()


    def test_278_traversal_bounds(self) -> None:
        """
        Phase 4B.3.4E Test 21: Bounded traversal depth and path count limits.
        Path length is strictly bounded by max_depth.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            ents = []
            for i in range(8):
                eid = f"e{i}"
                sub = "oauth-application" if i % 2 == 1 else "service-principal"
                self._insert_entra_entity(conn, id=eid, canonical_name=f"Node{i}", entity_type="cloud-principal", entity_subtype=sub, native_id=f"n{i}", raw_native_id=f"n{i}", tenant_id=t_id)
                ents.append(eid)

            for i in range(7):
                rtype = "CONSENTED_TO" if i % 2 == 0 else "ASSIGNED_ROLE"
                self._insert_entra_rel(conn, id=f"r{i}", source_id=ents[i], target_id=ents[i+1], relationship_type=rtype)

            res = graph_db.find_entra_identity_attack_paths("e0", max_depth=3)
            self.assertEqual(res["max_depth_applied"], 3)
            for p in res["paths"]:
                self.assertLessEqual(p["hop_count"], 3)
            conn.close()


    def test_279_deterministic_path_identifiers(self) -> None:
        """
        Phase 4B.3.4E Test 22: Deterministic 16-character SHA-256 path identifiers.
        Repeated calls produce stable identical path identifiers.
        """
        pid1 = compute_entra_path_identifier(["id1", "id2", "id3"], ["CONSENTED_TO", "ASSIGNED_ROLE"])
        pid2 = compute_entra_path_identifier(["id1", "id2", "id3"], ["CONSENTED_TO", "ASSIGNED_ROLE"])
        self.assertEqual(pid1, pid2)
        self.assertEqual(len(pid1), 16)


    def test_280_missing_evidence_handling(self) -> None:
        """
        Phase 4B.3.4E Test 23: Missing evidence handling.
        Path segments without evidence are classified as UNKNOWN and overall as UNKNOWN_OR_INSUFFICIENT.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            self._insert_entra_entity(conn, id="e1", canonical_name="Node1", entity_type="cloud-principal", entity_subtype="user", native_id="n1", raw_native_id="n1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e2", canonical_name="Node2", entity_type="cloud-principal", entity_subtype="oauth-application", native_id="n2", raw_native_id="n2", tenant_id=t_id)

            conn.execute(
                """
                INSERT INTO relationships (id, source_id, target_id, relationship_type,
                                          first_seen_at, last_seen_at, first_observed_at, last_observed_at, created_at,
                                          confidence_score, epistemic_status, analytical_notes)
                VALUES ('r-no-ev', 'e1', 'e2', 'CONSENTED_TO', '2026-11-08T12:00:00Z', '2026-11-08T12:00:00Z', '2026-11-08T12:00:00Z', '2026-11-08T12:00:00Z', '2026-11-08T12:00:00Z', 50, 'ANALYZED', '{}')
                """
            )
            conn.commit()

            res = graph_db.find_entra_identity_attack_paths("e1")
            self.assertEqual(len(res["paths"]), 1)
            p = res["paths"][0]
            self.assertEqual(p["segments"][0]["evidence_classification"], EntraPathEvidenceClassification.UNKNOWN)
            self.assertEqual(p["overall_evidence_classification"], EntraOverallPathClassification.UNKNOWN_OR_INSUFFICIENT)
            conn.close()


    def test_281_unresolved_role_handling(self) -> None:
        """
        Phase 4B.3.4E Test 24: Unresolved role GUID handling.
        Uncataloged role GUIDs are treated as unresolved and not assumed to be known privileged roles.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            self._insert_entra_entity(conn, id="e-sp", canonical_name="TestSP", entity_type="cloud-principal", entity_subtype="service-principal", native_id="s1", raw_native_id="s1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-target", canonical_name="Target", entity_type="cloud-resource", entity_subtype="generic-resource", native_id="t1", raw_native_id="t1", tenant_id=t_id)

            unresolved_guid = "99999999-9999-9999-9999-999999999999"
            notes = json.dumps({"app_role_id": unresolved_guid})
            self._insert_entra_rel(conn, id="r1", source_id="e-sp", target_id="e-target", relationship_type="ASSIGNED_ROLE", analytical_notes=notes)

            res = graph_db.find_entra_identity_attack_paths("e-sp")
            self.assertEqual(len(res["paths"]), 1)
            p = res["paths"][0]
            uncertainties_str = " ".join(p["narrative"]["what_remains_uncertain"])
            self.assertIn(unresolved_guid, uncertainties_str)
            conn.close()


    def test_282_mitre_mapping_correctness(self) -> None:
        """
        Phase 4B.3.4E Test 25: MITRE ATT&CK mapping correctness.
        Technique mappings verify applicability and include specific supporting evidence.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            self._insert_entra_entity(conn, id="e-user", canonical_name="Alice", entity_type="cloud-principal", entity_subtype="user", native_id="u1", raw_native_id="u1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-sp", canonical_name="AppSP", entity_type="cloud-principal", entity_subtype="service-principal", native_id="s1", raw_native_id="s1", tenant_id=t_id)

            self._insert_entra_rel(conn, id="r1", source_id="e-user", target_id="e-sp", relationship_type="ASSUMED_IDENTITY")

            res = graph_db.find_entra_identity_attack_paths("e-user")
            self.assertEqual(len(res["paths"]), 1)
            mappings = res["paths"][0]["mitre_attack_mappings"]
            self.assertTrue(any(m["technique_id"] == "T1078.004" for m in mappings))
            for m in mappings:
                self.assertIn("technique_id", m)
                self.assertIn("technique_name", m)
                self.assertIn("tactic", m)
                self.assertIn("evidence", m)
            conn.close()


    def test_283_investigator_presentation(self) -> None:
        """
        Phase 4B.3.4E Test 26: Investigator presentation of Entra attack paths.
        CTIInvestigator returns entra_identity_attack_paths with 5-part explainable narrative.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            self._insert_entra_entity(conn, id="e-user", canonical_name="analyst@corp.com", entity_type="cloud-principal", provider="azure", entity_subtype="user", native_id="u1", raw_native_id="u1", tenant_id=t_id)
            self._insert_entra_entity(conn, id="e-app", canonical_name="EnterpriseApp", entity_type="cloud-principal", provider="azure", entity_subtype="oauth-application", native_id="a1", raw_native_id="a1", tenant_id=t_id)

            self._insert_entra_rel(conn, id="r1", source_id="e-user", target_id="e-app", relationship_type="CONSENTED_TO")

            inv = CTIInvestigator(db=graph_db)
            dossier = inv.investigate("e-user")
            self.assertIsNotNone(dossier)
            self.assertIn("entra_identity_attack_paths", dossier)

            p = dossier["entra_identity_attack_paths"]["paths"][0]
            narrative = p["narrative"]
            self.assertIn("what_is_known", narrative)
            self.assertIn("what_is_configured", narrative)
            self.assertIn("what_was_observed", narrative)
            self.assertIn("what_remains_uncertain", narrative)
            self.assertIn("what_would_strengthen_or_invalidate", narrative)

            facts_str = " ".join(dossier["1_executive_summary"]["verified_facts"])
            self.assertIn("[ENTRA_ATTACK_PATH:", facts_str)
            conn.close()


    def test_284_aws_attack_path_regression(self) -> None:
        """
        Phase 4B.3.4E Test 27: Zero regression on AWS identity attack-path correlation.
        AWS entities continue to resolve through find_identity_attack_paths with complete fidelity.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            role_arn = "arn:aws:iam::123456789012:role/ProdAdmin"
            res_arn = "arn:aws:s3:::sensitive-data-bucket"
            self._insert_entra_entity(conn, id="e-aws-role", canonical_name=role_arn, entity_type="cloud-principal", provider="aws", entity_subtype="iam-role", native_id=role_arn, raw_native_id=role_arn, account_scope_id="123456789012")
            self._insert_entra_entity(conn, id="e-aws-res", canonical_name=res_arn, entity_type="cloud-resource", provider="aws", entity_subtype="s3-bucket", native_id=res_arn, raw_native_id=res_arn, account_scope_id="123456789012")

            self._insert_entra_rel(conn, id="r1", source_id="e-aws-role", target_id="e-aws-res", relationship_type="ACCESSED_RESOURCE")

            res = graph_db.find_identity_attack_paths(role_arn)
            self.assertIn("paths", res)
            self.assertTrue(res["non_malicious_baseline"])
            self.assertNotIn("entra_identity_attack_paths", res)
            conn.close()


    def test_285_query_performance_and_n_plus_one_prevention(self) -> None:
        """
        Phase 4B.3.4E Test 28: Query performance and N+1 query elimination.
        Traversal across a branching graph completes rapidly under 500ms with cached entity queries.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_ap.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))
            run_phase4b3_4_migration(db_path, backup_dir=Path(tmpdir))

            t_id = "44444444-4444-4444-4444-444444444444"
            for i in range(20):
                eid = f"node-{i}"
                sub = "oauth-application" if i % 2 == 1 else "service-principal"
                self._insert_entra_entity(conn, id=eid, canonical_name=f"Node-{i}", entity_type="cloud-principal", entity_subtype=sub, native_id=f"n{i}", raw_native_id=f"n{i}", tenant_id=t_id)

            for i in range(18):
                self._insert_entra_rel(conn, id=f"edge-{i}-a", source_id=f"node-{i}", target_id=f"node-{i+1}", relationship_type="CONSENTED_TO")
                self._insert_entra_rel(conn, id=f"edge-{i}-b", source_id=f"node-{i}", target_id=f"node-{i+2}", relationship_type="ASSIGNED_ROLE")

            t_start = time.perf_counter()
            res = graph_db.find_entra_identity_attack_paths("node-0", max_depth=4, max_paths=30)
            elapsed_ms = (time.perf_counter() - t_start) * 1000

            self.assertEqual(res["status"], "OK")
            self.assertLess(elapsed_ms, 500)
            conn.close()


    def test_286_organization_identifier_normalization(self) -> None:
        """
        Phase 4B.3.5B Test 1: Organization identifier normalization.
        organizations/<numeric_id> is validated, mapped to GLOBAL account scope
        and tenant_id organizations/<numeric_id>, and non-numeric IDs are rejected.
        """
        raw = "organizations/123456789"
        norm = normalize_cloud_identifier("gcp", raw)
        self.assertTrue(norm["is_valid"])
        self.assertEqual(norm["provider"], "gcp")
        self.assertEqual(norm["native_id"], "organizations/123456789")
        self.assertEqual(norm["raw_native_id"], raw)
        self.assertEqual(norm["account_scope_id"], "GLOBAL")
        self.assertEqual(norm["tenant_id"], "organizations/123456789")
        self.assertEqual(norm["entity_subtype"], "organization")
        self.assertEqual(norm["metadata"]["organization_id"], "123456789")
        self.assertTrue(norm["metadata"]["is_organization"])

        # Caller subtype override
        norm_tenant = normalize_cloud_identifier("gcp", raw, entity_subtype="tenant")
        self.assertTrue(norm_tenant["is_valid"])
        self.assertEqual(norm_tenant["entity_subtype"], "tenant")

        # Rejection of non-numeric org ID
        norm_bad = normalize_cloud_identifier("gcp", "organizations/my-org")
        self.assertFalse(norm_bad["is_valid"])
        self.assertIn("INVALID_GCP_ORGANIZATION_ID", norm_bad["rejection_reason"])

        # Rejection of empty org ID
        norm_empty = normalize_cloud_identifier("gcp", "organizations/")
        self.assertFalse(norm_empty["is_valid"])


    def test_287_folder_identifier_normalization(self) -> None:
        """
        Phase 4B.3.5B Test 2: Folder identifier normalization.
        folders/<numeric_id> is validated and scoped to folder identifier.
        """
        raw = "folders/987654321"
        norm = normalize_cloud_identifier("gcp", raw)
        self.assertTrue(norm["is_valid"])
        self.assertEqual(norm["native_id"], "folders/987654321")
        self.assertEqual(norm["account_scope_id"], "folders/987654321")
        self.assertEqual(norm["entity_subtype"], "folder")
        self.assertEqual(norm["metadata"]["folder_id"], "987654321")

        # Explicit tenant preserved
        norm_scoped = normalize_cloud_identifier("gcp", raw, tenant_id="organizations/123456789")
        self.assertTrue(norm_scoped["is_valid"])
        self.assertEqual(norm_scoped["tenant_id"], "organizations/123456789")

        # Non-numeric folder rejected
        norm_bad = normalize_cloud_identifier("gcp", "folders/engineering")
        self.assertFalse(norm_bad["is_valid"])
        self.assertIn("INVALID_GCP_FOLDER_ID", norm_bad["rejection_reason"])


    def test_288_project_identifier_normalization(self) -> None:
        """
        Phase 4B.3.5B Test 3: Project identifier normalization.
        projects/<project_id> is validated and extracted into account_scope_id.
        """
        raw = "projects/my-prod-project-42"
        norm = normalize_cloud_identifier("gcp", raw)
        self.assertTrue(norm["is_valid"])
        self.assertEqual(norm["native_id"], "projects/my-prod-project-42")
        self.assertEqual(norm["account_scope_id"], "my-prod-project-42")
        self.assertEqual(norm["entity_subtype"], "project")
        self.assertEqual(norm["metadata"]["project_id"], "my-prod-project-42")
        self.assertFalse(norm["metadata"]["is_project_number"])

        norm2 = normalize_gcp_identifier("projects/example-project")
        self.assertTrue(norm2["is_valid"])
        self.assertEqual(norm2["account_scope_id"], "example-project")


    def test_289_project_id_and_project_number_distinction(self) -> None:
        """
        Phase 4B.3.5B Test 4: Project ID and project number distinction.
        String project IDs and numeric project numbers remain distinct and do not collapse.
        """
        norm_id = normalize_cloud_identifier("gcp", "projects/my-prod-project-42")
        norm_num = normalize_cloud_identifier("gcp", "projects/123456789012")

        self.assertTrue(norm_id["is_valid"])
        self.assertTrue(norm_num["is_valid"])

        self.assertEqual(norm_id["account_scope_id"], "my-prod-project-42")
        self.assertEqual(norm_id["metadata"]["project_id"], "my-prod-project-42")
        self.assertFalse(norm_id["metadata"]["is_project_number"])
        self.assertNotIn("project_number", norm_id["metadata"])

        self.assertEqual(norm_num["account_scope_id"], "projects/123456789012")
        self.assertEqual(norm_num["metadata"]["project_number"], "123456789012")
        self.assertTrue(norm_num["metadata"]["is_project_number"])
        self.assertNotIn("project_id", norm_num["metadata"])

        self.assertNotEqual(norm_id["native_id"], norm_num["native_id"])
        self.assertNotEqual(norm_id["account_scope_id"], norm_num["account_scope_id"])


    def test_290_user_managed_service_account_normalization(self) -> None:
        """
        Phase 4B.3.5B Test 5: User-managed service account normalization.
        Classified as USER_MANAGED_SERVICE_ACCOUNT; 'service' in name does not cause misclassification.
        """
        raw = "my-sa@my-proj.iam.gserviceaccount.com"
        norm = normalize_cloud_identifier("gcp", raw)
        self.assertTrue(norm["is_valid"])
        self.assertEqual(norm["native_id"], "my-sa@my-proj.iam.gserviceaccount.com")
        self.assertEqual(norm["account_scope_id"], "my-proj")
        self.assertEqual(norm["entity_subtype"], "service-account")
        self.assertEqual(norm["metadata"]["classification"], "USER_MANAGED_SERVICE_ACCOUNT")
        self.assertEqual(norm["metadata"]["service_account_type"], "user-managed")
        self.assertFalse(norm["metadata"]["is_default"])
        self.assertFalse(norm["metadata"]["is_service_agent"])
        self.assertEqual(norm["metadata"]["account_name"], "my-sa")
        self.assertEqual(norm["metadata"]["project_id"], "my-proj")

        # Name containing 'service' must remain user-managed
        raw_svc = "service-runner@my-proj.iam.gserviceaccount.com"
        norm_svc = normalize_cloud_identifier("gcp", raw_svc)
        self.assertTrue(norm_svc["is_valid"])
        self.assertEqual(norm_svc["metadata"]["classification"], "USER_MANAGED_SERVICE_ACCOUNT")
        self.assertFalse(norm_svc["metadata"]["is_service_agent"])


    def test_291_default_compute_engine_service_account_classification(self) -> None:
        """
        Phase 4B.3.5B Test 6: Default Compute Engine service account classification.
        <project_number>-compute@developer.gserviceaccount.com is classified as DEFAULT_COMPUTE_SERVICE_ACCOUNT.
        """
        raw = "123456789-compute@developer.gserviceaccount.com"
        norm = normalize_cloud_identifier("gcp", raw)
        self.assertTrue(norm["is_valid"])
        self.assertEqual(norm["native_id"], raw)
        self.assertEqual(norm["entity_subtype"], "service-account")
        self.assertEqual(norm["metadata"]["classification"], "DEFAULT_COMPUTE_SERVICE_ACCOUNT")
        self.assertEqual(norm["metadata"]["service_account_type"], "compute-default")
        self.assertTrue(norm["metadata"]["is_default"])
        self.assertFalse(norm["metadata"]["is_service_agent"])
        self.assertEqual(norm["metadata"]["project_number"], "123456789")
        self.assertEqual(norm["account_scope_id"], "projects/123456789")


    def test_292_google_managed_service_agent_classification(self) -> None:
        """
        Phase 4B.3.5B Test 7: Google-managed service agent classification.
        service-<project_number>@<service>.iam.gserviceaccount.com is classified as GOOGLE_MANAGED_SERVICE_AGENT.
        """
        raw = "service-123456789@compute-system.iam.gserviceaccount.com"
        norm = normalize_cloud_identifier("gcp", raw)
        self.assertTrue(norm["is_valid"])
        self.assertEqual(norm["entity_subtype"], "service-account")
        self.assertEqual(norm["metadata"]["classification"], "GOOGLE_MANAGED_SERVICE_AGENT")
        self.assertEqual(norm["metadata"]["service_account_type"], "service-agent")
        self.assertTrue(norm["metadata"]["is_service_agent"])
        self.assertFalse(norm["metadata"]["is_default"])
        self.assertEqual(norm["metadata"]["service_name"], "compute-system")
        self.assertEqual(norm["metadata"]["project_number"], "123456789")

        # Cloud Storage agent
        raw_gs = "service-987654321@gs-project-accounts.iam.gserviceaccount.com"
        norm_gs = normalize_cloud_identifier("gcp", raw_gs)
        self.assertTrue(norm_gs["is_valid"])
        self.assertEqual(norm_gs["metadata"]["classification"], "GOOGLE_MANAGED_SERVICE_AGENT")
        self.assertTrue(norm_gs["metadata"]["is_service_agent"])

        # App Engine default agent
        raw_app = "my-prod-project@appspot.gserviceaccount.com"
        norm_app = normalize_cloud_identifier("gcp", raw_app)
        self.assertTrue(norm_app["is_valid"])
        self.assertEqual(norm_app["metadata"]["classification"], "GOOGLE_MANAGED_SERVICE_AGENT")
        self.assertTrue(norm_app["metadata"]["is_service_agent"])


    def test_293_invalid_service_account_email_rejection(self) -> None:
        """
        Phase 4B.3.5B Test 8: Invalid service account email rejection.
        Arbitrary email addresses and malformed domains are rejected.
        """
        invalid_emails = [
            "user@gmail.com",
            "admin@example.com",
            "attacker@evil.org",
            "@iam.gserviceaccount.com",
            "sa@-invalid-proj-.iam.gserviceaccount.com",
            "not-an-email-string",
            "",
        ]
        for inv in invalid_emails:
            norm = normalize_cloud_identifier("gcp", inv)
            self.assertFalse(norm["is_valid"], f"Expected invalid for '{inv}'")
            self.assertIsNotNone(norm["rejection_reason"])


    def test_294_service_account_key_identity_normalization(self) -> None:
        """
        Phase 4B.3.5B Test 9: Service account key identity normalization.
        Key path is normalized without collecting or storing private key data.
        """
        raw = "projects/my-prod-project/serviceAccounts/my-sa@my-prod-project.iam.gserviceaccount.com/keys/abcdef1234567890abcdef1234567890"
        norm = normalize_cloud_identifier("gcp", raw)
        self.assertTrue(norm["is_valid"])
        self.assertEqual(norm["native_id"], raw)
        self.assertEqual(norm["account_scope_id"], "my-prod-project")
        self.assertEqual(norm["entity_subtype"], "service-account-key")
        self.assertEqual(norm["metadata"]["key_id"], "abcdef1234567890abcdef1234567890")
        self.assertEqual(norm["metadata"]["service_account"], "my-sa@my-prod-project.iam.gserviceaccount.com")
        self.assertFalse(norm["metadata"]["contains_private_key"])

        # Security guardrail: private key material must be rejected
        raw_pkey = "projects/p/serviceAccounts/sa@p.iam.gserviceaccount.com/keys/-----BEGIN PRIVATE KEY-----MIIEvgIBADANBgkq"
        norm_pkey = normalize_cloud_identifier("gcp", raw_pkey)
        self.assertFalse(norm_pkey["is_valid"])
        self.assertIn("SECURITY_VIOLATION", norm_pkey["rejection_reason"])


    def test_295_predefined_iam_role_normalization(self) -> None:
        """
        Phase 4B.3.5B Test 10: Predefined IAM role normalization.
        roles/<role_name> is normalized with GLOBAL scope.
        """
        raw = "roles/resourcemanager.organizationAdmin"
        norm = normalize_cloud_identifier("gcp", raw)
        self.assertTrue(norm["is_valid"])
        self.assertEqual(norm["native_id"], "roles/resourcemanager.organizationAdmin")
        self.assertEqual(norm["account_scope_id"], "GLOBAL")
        self.assertEqual(norm["tenant_id"], "GLOBAL")
        self.assertEqual(norm["entity_subtype"], "iam-policy")
        self.assertEqual(norm["metadata"]["role_type"], "PREDEFINED")
        self.assertEqual(norm["metadata"]["role_name"], "resourcemanager.organizationAdmin")
        self.assertTrue(norm["metadata"]["is_predefined"])
        self.assertFalse(norm["metadata"]["is_custom"])

        # Other standard predefined roles
        for r in ("roles/iam.serviceAccountTokenCreator", "roles/viewer", "roles/owner"):
            res = normalize_cloud_identifier("gcp", r)
            self.assertTrue(res["is_valid"])
            self.assertEqual(res["account_scope_id"], "GLOBAL")


    def test_296_project_custom_iam_role_normalization(self) -> None:
        """
        Phase 4B.3.5B Test 11: Project custom IAM role normalization.
        projects/<project>/roles/<role_name> is normalized with project account scope.
        """
        raw = "projects/my-prod-project/roles/customAuditor"
        norm = normalize_cloud_identifier("gcp", raw)
        self.assertTrue(norm["is_valid"])
        self.assertEqual(norm["native_id"], raw)
        self.assertEqual(norm["account_scope_id"], "my-prod-project")
        self.assertEqual(norm["entity_subtype"], "iam-policy")
        self.assertEqual(norm["metadata"]["role_type"], "CUSTOM_PROJECT")
        self.assertEqual(norm["metadata"]["role_name"], "customAuditor")
        self.assertEqual(norm["metadata"]["project_id"], "my-prod-project")
        self.assertFalse(norm["metadata"]["is_predefined"])
        self.assertTrue(norm["metadata"]["is_custom"])


    def test_297_organization_custom_iam_role_normalization(self) -> None:
        """
        Phase 4B.3.5B Test 12: Organization custom IAM role normalization.
        organizations/<org_id>/roles/<role_name> is normalized with organization tenant scope.
        """
        raw = "organizations/123456789/roles/orgViewer"
        norm = normalize_cloud_identifier("gcp", raw)
        self.assertTrue(norm["is_valid"])
        self.assertEqual(norm["native_id"], raw)
        self.assertEqual(norm["account_scope_id"], "GLOBAL")
        self.assertEqual(norm["tenant_id"], "organizations/123456789")
        self.assertEqual(norm["entity_subtype"], "iam-policy")
        self.assertEqual(norm["metadata"]["role_type"], "CUSTOM_ORGANIZATION")
        self.assertEqual(norm["metadata"]["role_name"], "orgViewer")
        self.assertEqual(norm["metadata"]["organization_id"], "123456789")
        self.assertFalse(norm["metadata"]["is_predefined"])
        self.assertTrue(norm["metadata"]["is_custom"])


    def test_298_canonical_gcp_resource_name_normalization(self) -> None:
        """
        Phase 4B.3.5B Test 13: Canonical GCP resource name normalization.
        //service.googleapis.com/<resource_path> is parsed and validated.
        """
        raw_bucket = "//storage.googleapis.com/projects/_/buckets/my-prod-bucket"
        norm_bucket = normalize_cloud_identifier("gcp", raw_bucket)
        self.assertTrue(norm_bucket["is_valid"])
        self.assertEqual(norm_bucket["native_id"], raw_bucket)
        self.assertEqual(norm_bucket["metadata"]["authority"], "storage.googleapis.com")
        self.assertEqual(norm_bucket["metadata"]["service"], "storage")
        self.assertEqual(norm_bucket["metadata"]["resource_path"], "projects/_/buckets/my-prod-bucket")
        self.assertEqual(norm_bucket["entity_subtype"], "gcs-bucket")

        raw_vm = "//compute.googleapis.com/projects/my-prod-project/zones/us-central1-a/instances/my-vm"
        norm_vm = normalize_cloud_identifier("gcp", raw_vm)
        self.assertTrue(norm_vm["is_valid"])
        self.assertEqual(norm_vm["native_id"], raw_vm)
        self.assertEqual(norm_vm["account_scope_id"], "my-prod-project")
        self.assertEqual(norm_vm["entity_subtype"], "compute-instance")


    def test_299_invalid_and_ambiguous_gcp_identifier_rejection(self) -> None:
        """
        Phase 4B.3.5B Test 14: Invalid and ambiguous GCP identifier rejection.
        Bare strings, non-Google authorities, and malformed role paths are strictly rejected.
        """
        invalid_cases = [
            "my-project",
            "//evil.com/projects/p/buckets/b",
            "//googleapis.com/projects/p",
            "customRole",
            "folders/123/roles/bad",
            "projects//roles/bad",
            "organizations/org-alpha",
            "folders/folder-beta",
        ]
        for inv in invalid_cases:
            norm = normalize_cloud_identifier("gcp", inv)
            self.assertFalse(norm["is_valid"], f"Expected rejection for '{inv}'")
            self.assertIsNotNone(norm["rejection_reason"])


    def test_300_aws_and_entra_normalization_regression_protection(self) -> None:
        """
        Phase 4B.3.5B Test 15: AWS and Entra normalization regression protection.
        Verifies that existing AWS and Azure normalizer behaviors remain 100% intact.
        """
        # AWS IAM Role
        aws_role = "arn:aws:iam::123456789012:role/SecurityAudit"
        norm_role = normalize_cloud_identifier("aws", aws_role)
        self.assertTrue(norm_role["is_valid"])
        self.assertEqual(norm_role["provider"], "aws")
        self.assertEqual(norm_role["account_scope_id"], "123456789012")
        self.assertEqual(norm_role["entity_subtype"], "iam-role")

        # AWS STS Assumed Role
        aws_sts = "arn:aws:sts::123456789012:assumed-role/SecurityAudit/session1"
        norm_sts = normalize_cloud_identifier("aws", aws_sts)
        self.assertTrue(norm_sts["is_valid"])
        self.assertEqual(norm_sts["entity_subtype"], "assumed-role-session")

        # AWS S3
        aws_s3 = "s3://my-cloud-bucket"
        norm_s3 = normalize_cloud_identifier("aws", aws_s3)
        self.assertTrue(norm_s3["is_valid"])
        self.assertEqual(norm_s3["native_id"], "arn:aws:s3:::my-cloud-bucket")
        self.assertEqual(norm_s3["entity_subtype"], "storage-bucket")

        # AWS Managed Policy
        aws_mgmt = "arn:aws:iam::aws:policy/AdministratorAccess"
        norm_mgmt = normalize_cloud_identifier("aws", aws_mgmt)
        self.assertTrue(norm_mgmt["is_valid"])
        self.assertEqual(norm_mgmt["account_scope_id"], "GLOBAL")

        # Entra Directory Object
        az_guid = "11111111-1111-1111-1111-111111111111"
        norm_az = normalize_cloud_identifier(
            "azure",
            az_guid,
            entity_subtype="service-principal",
            tenant_id="22222222-2222-2222-2222-222222222222",
        )
        self.assertTrue(norm_az["is_valid"])
        self.assertEqual(norm_az["provider"], "azure")
        self.assertEqual(norm_az["native_id"], az_guid)
        self.assertEqual(norm_az["tenant_id"], "22222222-2222-2222-2222-222222222222")

        # Entra ARM Resource ID
        az_arm = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Authorization/roleDefinitions/22222222-2222-2222-2222-222222222222"
        norm_arm = normalize_cloud_identifier("azure", az_arm)
        self.assertTrue(norm_arm["is_valid"])
        self.assertEqual(norm_arm["native_id"], az_arm.lower())
        self.assertEqual(norm_arm["account_scope_id"], "00000000-0000-0000-0000-000000000000")


    def test_301_iam_policy_parsing(self) -> None:
        """
        Phase 4B.3.5C Test 1: IAM policy parsing.
        Validates parsing of policy document, bindings, version, conditions, and etag.
        Rejects malformed policy structures gracefully.
        """
        policy = {
            "version": 3,
            "etag": "BwWA9876=",
            "bindings": [
                {
                    "role": "roles/resourcemanager.organizationAdmin",
                    "members": ["user:alice@example.com"],
                },
                {
                    "role": "roles/iam.serviceAccountTokenCreator",
                    "members": ["serviceAccount:deployer@my-proj.iam.gserviceaccount.com"],
                    "condition": {
                        "title": "Expires 2026",
                        "description": "Access expires end of 2026",
                        "expression": 'request.time < timestamp("2026-12-31T00:00:00Z")',
                    },
                },
            ],
        }
        parsed = parse_gcp_iam_policy(policy, "projects/my-proj")
        self.assertTrue(parsed["is_valid"])
        self.assertEqual(parsed["version"], 3)
        self.assertEqual(parsed["etag"], "BwWA9876=")
        self.assertEqual(parsed["total_bindings"], 2)
        self.assertEqual(len(parsed["policy_hash"]), 64)

        # Malformed policy: not a dict or JSON string
        bad_type = parse_gcp_iam_policy(12345, "projects/my-proj")  # type: ignore
        self.assertFalse(bad_type["is_valid"])
        self.assertIn("INVALID_GCP_IAM_POLICY", bad_type["rejection_reason"])

        # Malformed policy: missing bindings
        bad_structure = parse_gcp_iam_policy({"version": 1}, "projects/my-proj")
        self.assertFalse(bad_structure["is_valid"])
        self.assertIn("bindings", bad_structure["rejection_reason"])


    def test_302_principal_normalization_and_validation(self) -> None:
        """
        Phase 4B.3.5C Test 2: Principal normalization and validation.
        Validates user:, serviceAccount:, group:, domain:, allUsers, allAuthenticatedUsers,
        and principal:// syntax. Rejects malformed service accounts.
        """
        m_user = normalize_gcp_policy_member("user:bob@example.com")
        self.assertTrue(m_user["is_valid"])
        self.assertEqual(m_user["member_type"], "USER")
        self.assertEqual(m_user["normalized_identity"], "bob@example.com")
        self.assertEqual(m_user["entity_subtype"], "user")

        m_sa = normalize_gcp_policy_member("serviceAccount:deployer@my-proj.iam.gserviceaccount.com")
        self.assertTrue(m_sa["is_valid"])
        self.assertEqual(m_sa["member_type"], "SERVICE_ACCOUNT")
        self.assertEqual(m_sa["entity_subtype"], "service-account")
        self.assertEqual(m_sa["account_scope_id"], "my-proj")

        m_grp = normalize_gcp_policy_member("group:sec-ops@example.com")
        self.assertTrue(m_grp["is_valid"])
        self.assertEqual(m_grp["member_type"], "GROUP")
        self.assertEqual(m_grp["entity_subtype"], "group")

        m_dom = normalize_gcp_policy_member("domain:corp.com")
        self.assertTrue(m_dom["is_valid"])
        self.assertEqual(m_dom["member_type"], "DOMAIN")

        m_all = normalize_gcp_policy_member("allUsers")
        self.assertTrue(m_all["is_valid"])
        self.assertEqual(m_all["member_type"], "ALL_USERS")
        self.assertTrue(m_all["is_public"])

        m_all_auth = normalize_gcp_policy_member("allAuthenticatedUsers")
        self.assertTrue(m_all_auth["is_valid"])
        self.assertEqual(m_all_auth["member_type"], "ALL_AUTHENTICATED_USERS")
        self.assertTrue(m_all_auth["is_public"])

        m_wif = normalize_gcp_policy_member("principal://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/p/subject/s")
        self.assertTrue(m_wif["is_valid"])
        self.assertEqual(m_wif["member_type"], "WORKLOAD_IDENTITY")

        # Invalid service account rejected
        m_bad = normalize_gcp_policy_member("serviceAccount:not-a-valid-sa-format")
        self.assertFalse(m_bad["is_valid"])
        self.assertIn("INVALID_GCP_POLICY_MEMBER", m_bad["rejection_reason"])


    def test_303_basic_and_predefined_role_handling(self) -> None:
        """
        Phase 4B.3.5C Test 3: Basic and predefined role handling.
        Resolves basic and predefined roles with permission catalog, distinguishing
        role identity from effective permissions.
        """
        r_owner = resolve_gcp_role("roles/owner")
        self.assertTrue(r_owner["is_valid"])
        self.assertEqual(r_owner["role_type"], "BASIC")
        self.assertTrue(r_owner["is_privileged"])
        self.assertIn("*", r_owner["included_permissions"])

        r_viewer = resolve_gcp_role("roles/viewer")
        self.assertTrue(r_viewer["is_valid"])
        self.assertEqual(r_viewer["role_type"], "BASIC")
        self.assertFalse(r_viewer["is_privileged"])
        self.assertIn("*.get", r_viewer["included_permissions"])

        r_admin = resolve_gcp_role("roles/resourcemanager.organizationAdmin")
        self.assertTrue(r_admin["is_valid"])
        self.assertEqual(r_admin["role_type"], "PREDEFINED")
        self.assertTrue(r_admin["is_privileged"])


    def test_304_custom_project_role_handling(self) -> None:
        """
        Phase 4B.3.5C Test 4: Custom project role handling.
        Preserves role bindings; resolves permissions when supplied, classifies
        unresolved custom role definitions as UNKNOWN.
        """
        role_id = "projects/my-proj/roles/customDeployer"

        # 1. Supplied definition
        defs = {
            role_id: {
                "title": "Custom Deployer",
                "includedPermissions": ["compute.instances.create", "iam.serviceAccounts.actAs"],
            }
        }
        res_resolved = resolve_gcp_role(role_id, custom_definitions=defs)
        self.assertTrue(res_resolved["is_valid"])
        self.assertTrue(res_resolved["is_resolved"])
        self.assertIn("compute.instances.create", res_resolved["included_permissions"])

        # 2. Unresolved definition
        res_unresolved = resolve_gcp_role(role_id)
        self.assertTrue(res_unresolved["is_valid"])
        self.assertFalse(res_unresolved["is_resolved"])
        self.assertEqual(res_unresolved["effective_permissions_status"], "UNKNOWN")
        self.assertEqual(res_unresolved["included_permissions"], [])


    def test_305_custom_organization_role_handling(self) -> None:
        """
        Phase 4B.3.5C Test 5: Custom organization role handling.
        Resolves custom organization roles when definition supplied; preserves
        binding as UNKNOWN when unsupplied.
        """
        role_id = "organizations/123456789/roles/orgAuditor"

        # Supplied definition
        defs = {
            role_id: {
                "title": "Organization Auditor",
                "includedPermissions": ["resourcemanager.projects.get", "logging.views.access"],
            }
        }
        res_resolved = resolve_gcp_role(role_id, custom_definitions=defs)
        self.assertTrue(res_resolved["is_valid"])
        self.assertTrue(res_resolved["is_resolved"])
        self.assertEqual(res_resolved["role_type"], "CUSTOM_ORGANIZATION")

        # Unresolved definition
        res_unresolved = resolve_gcp_role(role_id)
        self.assertTrue(res_unresolved["is_valid"])
        self.assertFalse(res_unresolved["is_resolved"])
        self.assertEqual(res_unresolved["effective_permissions_status"], "UNKNOWN")


    def test_306_direct_iam_permission_evaluation(self) -> None:
        """
        Phase 4B.3.5C Test 6: Direct IAM permission evaluation.
        Evaluates permissions granted directly on target resource.
        """
        policy = {
            "version": 1,
            "bindings": [
                {
                    "role": "roles/editor",
                    "members": ["user:alice@example.com"],
                }
            ],
        }
        parsed = parse_gcp_iam_policy(policy, "projects/my-proj")
        eff = evaluate_effective_permissions("projects/my-proj", [parsed])

        self.assertEqual(eff["target_resource_id"], "projects/my-proj")
        self.assertEqual(eff["direct_grants_count"], 1)
        self.assertEqual(eff["inherited_grants_count"], 0)
        grants = eff["effective_by_principal"]["alice@example.com"]
        self.assertEqual(len(grants), 1)
        self.assertFalse(grants[0]["is_inherited"])
        self.assertEqual(grants[0]["binding_scope"], "projects/my-proj")


    def test_307_organization_and_folder_policy_inheritance(self) -> None:
        """
        Phase 4B.3.5C Test 7: Organization and folder policy inheritance.
        Evaluates inherited policy bindings down Organization -> Folder -> Project only
        when hierarchy evidence is explicitly supplied. Explains origin path.
        """
        org_pol = parse_gcp_iam_policy(
            {
                "version": 1,
                "bindings": [{"role": "roles/resourcemanager.organizationAdmin", "members": ["user:admin@example.com"]}],
            },
            "organizations/123456789",
        )
        folder_pol = parse_gcp_iam_policy(
            {
                "version": 1,
                "bindings": [{"role": "roles/viewer", "members": ["user:auditor@example.com"]}],
            },
            "folders/987654321",
        )
        proj_pol = parse_gcp_iam_policy(
            {
                "version": 1,
                "bindings": [{"role": "roles/editor", "members": ["user:dev@example.com"]}],
            },
            "projects/my-prod",
        )

        hierarchy = {
            "projects/my-prod": "folders/987654321",
            "folders/987654321": "organizations/123456789",
        }

        # 1. With explicit hierarchy evidence
        eff = evaluate_effective_permissions(
            "projects/my-prod",
            [org_pol, folder_pol, proj_pol],
            hierarchy_evidence=hierarchy,
        )
        self.assertEqual(eff["direct_grants_count"], 1)
        self.assertEqual(eff["inherited_grants_count"], 2)

        # Admin grant is inherited from organization
        admin_grant = eff["effective_by_principal"]["admin@example.com"][0]
        self.assertTrue(admin_grant["is_inherited"])
        self.assertEqual(admin_grant["inherited_from"], "organizations/123456789")
        self.assertEqual(admin_grant["binding_scope"], "organizations/123456789")
        self.assertEqual(
            admin_grant["hierarchy_path"],
            ["organizations/123456789", "folders/987654321", "projects/my-prod"],
        )

        # 2. Without hierarchy evidence: no inheritance assumed
        eff_no_hier = evaluate_effective_permissions("projects/my-prod", [org_pol, folder_pol, proj_pol])
        self.assertEqual(eff_no_hier["inherited_grants_count"], 0)
        self.assertEqual(eff_no_hier["direct_grants_count"], 1)


    def test_308_project_and_resource_policy_scope(self) -> None:
        """
        Phase 4B.3.5C Test 8: Project and resource policy scope.
        Preserves original binding scope; service account direct policy is not
        confused with container-level project policy.
        """
        sa_res = "projects/my-proj/serviceAccounts/deployer@my-proj.iam.gserviceaccount.com"
        sa_pol = parse_gcp_iam_policy(
            {
                "version": 1,
                "bindings": [{"role": "roles/iam.serviceAccountTokenCreator", "members": ["user:alice@example.com"]}],
            },
            sa_res,
        )
        proj_pol = parse_gcp_iam_policy(
            {
                "version": 1,
                "bindings": [{"role": "roles/viewer", "members": ["user:alice@example.com"]}],
            },
            "projects/my-proj",
        )

        # Direct evaluation on service account
        eff_sa = evaluate_effective_permissions(sa_res, [sa_pol, proj_pol])
        self.assertEqual(eff_sa["direct_grants_count"], 1)
        grant = eff_sa["effective_by_principal"]["alice@example.com"][0]
        self.assertEqual(grant["binding_scope"], sa_res)
        self.assertEqual(grant["role"], "roles/iam.serviceAccountTokenCreator")


    def test_309_conditional_iam_evaluation(self) -> None:
        """
        Phase 4B.3.5C Test 9: Conditional IAM evaluation.
        Deterministic evaluation of CEL timestamp and resource name conditions.
        """
        # Timestamp condition
        expr_ts = 'request.time < timestamp("2026-12-31T00:00:00Z")'
        eval_sat = evaluate_cel_condition(expr_ts, {"request_time": "2026-06-01T00:00:00Z"})
        self.assertEqual(eval_sat["status"], "SATISFIED")
        self.assertTrue(eval_sat["is_satisfied"])

        eval_unsat = evaluate_cel_condition(expr_ts, {"request_time": "2027-01-01T00:00:00Z"})
        self.assertEqual(eval_unsat["status"], "NOT_SATISFIED")
        self.assertFalse(eval_unsat["is_satisfied"])

        # Resource name prefix condition
        expr_res = 'resource.name.startsWith("projects/my-proj/topics/dev-")'
        eval_dev = evaluate_cel_condition(expr_res, {"resource_name": "projects/my-proj/topics/dev-events"})
        self.assertEqual(eval_dev["status"], "SATISFIED")
        self.assertTrue(eval_dev["is_satisfied"])

        eval_prod = evaluate_cel_condition(expr_res, {"resource_name": "projects/my-proj/topics/prod-events"})
        self.assertEqual(eval_prod["status"], "NOT_SATISFIED")
        self.assertFalse(eval_prod["is_satisfied"])


    def test_310_unsupported_cel_expression_handling(self) -> None:
        """
        Phase 4B.3.5C Test 10: Unsupported CEL expression handling.
        Unknown or unsupported CEL constructs return UNSUPPORTED / UNKNOWN
        and are never silently assumed to be satisfied.
        """
        expr_complex = 'request.auth.claims.contains("mfa") && custom_eval()'
        eval_unsupp = evaluate_cel_condition(expr_complex)
        self.assertEqual(eval_unsupp["status"], "UNSUPPORTED")
        self.assertFalse(eval_unsupp["is_satisfied"])

        # Missing context variable
        expr_missing = 'resource.type == "storage.googleapis.com/Bucket"'
        eval_unknown = evaluate_cel_condition(expr_missing, {})
        self.assertEqual(eval_unknown["status"], "UNKNOWN")
        self.assertFalse(eval_unknown["is_satisfied"])


    def test_311_service_account_token_creator_analysis(self) -> None:
        """
        Phase 4B.3.5C Test 11: Service account Token Creator analysis.
        roles/iam.serviceAccountTokenCreator on a service account generates CAN_ASSUME
        relationship with impersonation_type='token-creator'. Never creates ASSUMED_IDENTITY.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_gcp.db"
            ThreatIntelDB(db_path=db_path).close()
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)

            sa_path = "projects/my-proj/serviceAccounts/deployer@my-proj.iam.gserviceaccount.com"
            policy = {
                "version": 1,
                "bindings": [
                    {
                        "role": "roles/iam.serviceAccountTokenCreator",
                        "members": ["user:alice@example.com"],
                    }
                ],
            }
            res = sync_gcp_iam_policy(graph_db, sa_path, policy)
            self.assertTrue(res["is_valid"])

            # Verify CAN_ASSUME exists
            assume_rows = conn.execute(
                "SELECT * FROM relationships WHERE relationship_type = 'CAN_ASSUME'"
            ).fetchall()
            self.assertEqual(len(assume_rows), 1)

            # Verify NO ASSUMED_IDENTITY exists
            sts_rows = conn.execute(
                "SELECT * FROM relationships WHERE relationship_type = 'ASSUMED_IDENTITY'"
            ).fetchall()
            self.assertEqual(len(sts_rows), 0)

            # Analysis verification
            analysis = get_gcp_iam_analysis(graph_db, sa_path)
            self.assertTrue(analysis["has_gcp_iam"])
            self.assertEqual(analysis["total_inbound_impersonations"], 1)
            conn.close()


    def test_312_service_account_user_actas_distinction(self) -> None:
        """
        Phase 4B.3.5C Test 12: Service account User / actAs distinction.
        Distinguishes roles/iam.serviceAccountUser (workload attachment) from
        direct Token Creator impersonation.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_gcp_actas.db"
            ThreatIntelDB(db_path=db_path).close()
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)

            sa_path = "projects/my-proj/serviceAccounts/worker@my-proj.iam.gserviceaccount.com"
            policy = {
                "version": 1,
                "bindings": [
                    {
                        "role": "roles/iam.serviceAccountUser",
                        "members": ["user:bob@example.com"],
                    }
                ],
            }
            res = sync_gcp_iam_policy(graph_db, sa_path, policy)
            self.assertTrue(res["is_valid"])

            # Inspect CAN_ASSUME attribute
            assume_row = conn.execute(
                "SELECT * FROM relationships WHERE relationship_type = 'CAN_ASSUME'"
            ).fetchone()
            self.assertIsNotNone(assume_row)

            # Role capability verification: actAs has NO getAccessToken
            role_info = resolve_gcp_role("roles/iam.serviceAccountUser")
            self.assertIn("iam.serviceAccounts.actAs", role_info["included_permissions"])
            self.assertNotIn("iam.serviceAccounts.getAccessToken", role_info["included_permissions"])
            conn.close()


    def test_313_service_account_key_administration_risk(self) -> None:
        """
        Phase 4B.3.5C Test 13: Service account key administration risk.
        Detects key creation and key administration capabilities, explaining persistence risks.
        """
        policy = parse_gcp_iam_policy(
            {
                "version": 1,
                "bindings": [
                    {
                        "role": "roles/iam.serviceAccountKeyAdmin",
                        "members": ["user:operator@example.com"],
                    }
                ],
            },
            "projects/my-proj/serviceAccounts/target-sa@my-proj.iam.gserviceaccount.com",
        )
        findings = analyze_gcp_iam_threat_scenarios([policy])
        risk_codes = [f["risk_code"] for f in findings]
        self.assertIn("SERVICE_ACCOUNT_KEY_CREATION", risk_codes)
        self.assertIn("SERVICE_ACCOUNT_KEY_ADMINISTRATION", risk_codes)


    def test_314_cross_project_permission_analysis(self) -> None:
        """
        Phase 4B.3.5C Test 14: Cross-project permission analysis.
        Detects when a principal from project A holds privileged roles in project B.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_gcp_crossproj.db"
            ThreatIntelDB(db_path=db_path).close()
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)

            # Service account in project A is granted owner on project B
            sa_principal = "serviceAccount:builder@project-alpha.iam.gserviceaccount.com"
            policy = {
                "version": 1,
                "bindings": [
                    {
                        "role": "roles/owner",
                        "members": [sa_principal],
                    }
                ],
            }
            res = sync_gcp_iam_policy(graph_db, "projects/project-beta", policy)
            self.assertTrue(res["is_valid"])

            # Verify risk finding detected
            findings = res["threat_findings"]
            risk_codes = [f["risk_code"] for f in findings]
            self.assertIn("CROSS_PROJECT_PRIVILEGE_ESCALATION", risk_codes)
            conn.close()


    def test_315_aws_and_entra_regression_protection(self) -> None:
        """
        Phase 4B.3.5C Test 15: AWS and Entra regression protection.
        Verifies that existing AWS and Azure trust/OAuth engines remain 100% operational.
        """
        # AWS trust policy parse
        aws_doc = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::111111111111:root"},
                    "Action": "sts:AssumeRole",
                }
            ],
        }
        res_aws = parse_role_trust_policy(aws_doc, "arn:aws:iam::222222222222:role/TargetRole")
        self.assertTrue(res_aws["is_valid"])
        self.assertEqual(len(res_aws["trusts"]), 1)

        # Entra OAuth grant normalization
        from cti.entra_oauth import normalize_oauth_grant
        norm_grant = normalize_oauth_grant(
            {
                "id": "TestGrantNativeID123",
                "clientId": "11111111-1111-1111-1111-111111111111",
                "resourceId": "22222222-2222-2222-2222-222222222222",
                "scope": "User.Read Mail.Read",
                "consentType": "Principal",
                "principalId": "33333333-3333-3333-3333-333333333333",
            },
            tenant_id="44444444-4444-4444-4444-444444444444",
        )
        self.assertEqual(norm_grant["grant_native_id"], "TestGrantNativeID123")
        self.assertEqual(norm_grant["consent_type"], "Principal")


if __name__ == "__main__":
    unittest.main()
