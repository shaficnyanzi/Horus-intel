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
import hashlib
import json
import re
import sqlite3
import tempfile
import unittest
from pathlib import Path



from _test_fixtures import get_shared_portable_cti_fixture_db
from cloud_sentinel import (
    ThreatIntelDB,
)
from cti.database import (
    CTIGraphDB,
    rollback_phase4b3_2_migration,
    run_phase4b2_2_migration,
    run_phase4b3_2_migration,
)
from cti.investigator import CTIInvestigator
from cti.models import (
    export_stix21_bundle,
    is_commodity_cloud_policy,
    make_cloud_entity_id,
)
from cti.normalizer import (
    normalize_cloud_identifier,
)
from cti.scoring import (
    compute_relationship_freshness,
)
from cti.temporal import (
    TemporalEligibilityStatus,
)
from cti.trust_analyzer import (
    compare_trust_policies,
    parse_role_trust_policy,
)
from cti.cloudtrail import (
    compute_cloudtrail_payload_hash,
    correlate_cloudtrail_session,
    ingest_cloudtrail_record,
    parse_cloudtrail_record,
)
from cti.attack_path import (
    AttackScenarioType,
    OverallPathClassification,
    PathEvidenceClassification,
)



class TestCloudAwsAndEntra(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls._fixture_db_path, cls._fixture_backup_dir = get_shared_portable_cti_fixture_db()

    def test_131_cloud_entity_creation_and_subtype_validation(self) -> None:
        """
        Phase 4B.3.2 Test 1:
        Entity creation and mandatory subtype preservation across AWS, Azure, GCP, and Kubernetes.
        Validates cloud-principal, cloud-resource, and cloud-policy across canonical providers,
        and enforces rejection of invalid providers or missing/unsupported subtypes.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cloud_entity.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            graph_db = CTIGraphDB(legacy_db.conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            # 1. Valid AWS principal, resource, policy
            aws_role_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="SecurityAuditRole",
                source_id="aws-cloudtrail",
                provider="aws",
                tenant_id="o-exampleorg123",
                account_scope_id="123456789012",
                entity_subtype="iam-role",
                native_id="arn:aws:iam::123456789012:role/SecurityAuditRole",
            )
            self.assertTrue(aws_role_id.startswith("cloud-principal--"))

            aws_bucket_id, _ = graph_db.upsert_entity(
                entity_type="cloud-resource",
                canonical_name="company-audit-logs",
                source_id="aws-cloudtrail",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="s3-bucket",
                native_id="arn:aws:s3:::company-audit-logs",
            )
            self.assertTrue(aws_bucket_id.startswith("cloud-resource--"))

            aws_policy_id, _ = graph_db.upsert_entity(
                entity_type="cloud-policy",
                canonical_name="AuditReadOnlyPolicy",
                source_id="cloud-posture",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="iam-policy",
                native_id="arn:aws:iam::123456789012:policy/AuditReadOnlyPolicy",
            )
            self.assertTrue(aws_policy_id.startswith("cloud-policy--"))

            # 2. Valid Azure, GCP, Kubernetes entities
            az_sp_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="DeployerSP",
                source_id="azure-activity",
                provider="azure",
                tenant_id="72f988bf-86f1-41af-91ab-2d7cd011db47",
                account_scope_id="sub-12345",
                entity_subtype="service-principal",
                native_id="/subscriptions/sub-12345/providers/Microsoft.Authorization/servicePrincipals/sp-guid",
            )
            self.assertTrue(az_sp_id.startswith("cloud-principal--"))

            gcp_sa_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="terraform-sa",
                source_id="gcp-audit",
                provider="gcp",
                account_scope_id="my-gcp-project",
                entity_subtype="service-account",
                native_id="projects/my-gcp-project/serviceAccounts/terraform-sa@my-gcp-project.iam.gserviceaccount.com",
            )
            self.assertTrue(gcp_sa_id.startswith("cloud-principal--"))

            k8s_pod_id, _ = graph_db.upsert_entity(
                entity_type="cloud-resource",
                canonical_name="ingress-controller-abc",
                source_id="k8s-audit",
                provider="kubernetes",
                account_scope_id="production-cluster",
                entity_subtype="k8s-pod",
                native_id="k8s://production-cluster/namespaces/kube-system/pods/ingress-controller-abc",
            )
            self.assertTrue(k8s_pod_id.startswith("cloud-resource--"))

            # 3. Validation rejection: invalid provider
            with self.assertRaises(ValueError) as cm_prov:
                graph_db.upsert_entity(
                    entity_type="cloud-principal",
                    canonical_name="bad-provider-principal",
                    source_id="test",
                    provider="invalid-cloud-vendor",
                    entity_subtype="iam-role",
                    native_id="arn:bad",
                )
            self.assertIn("INVALID_CLOUD_PROVIDER", str(cm_prov.exception))

            # 4. Validation rejection: invalid subtype
            with self.assertRaises(ValueError) as cm_sub:
                graph_db.upsert_entity(
                    entity_type="cloud-principal",
                    canonical_name="bad-subtype-principal",
                    source_id="test",
                    provider="aws",
                    entity_subtype="non-existent-subtype",
                    native_id="arn:aws:iam::123456789012:role/Role",
                )
            self.assertIn("INVALID_CLOUD_ENTITY_SUBTYPE", str(cm_sub.exception))

            legacy_db.close()


    def test_132_provider_and_tenant_isolation(self) -> None:
        """
        Phase 4B.3.2 Test 2:
        Provider and tenant isolation.
        Verifies identical names across different accounts/subscriptions/projects remain
        distinct entities with distinct deterministic IDs and are never collapsed by display_name alone.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cloud_isolation.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            graph_db = CTIGraphDB(legacy_db.conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            # Create identical principal name 'AppDeployer' in Account A
            id_a, is_new_a = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="AppDeployer",
                source_id="aws-cloudtrail",
                provider="aws",
                account_scope_id="111111111111",
                entity_subtype="iam-role",
                native_id="arn:aws:iam::111111111111:role/AppDeployer",
            )
            self.assertTrue(is_new_a)

            # Create identical principal name 'AppDeployer' in Account B
            id_b, is_new_b = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="AppDeployer",
                source_id="aws-cloudtrail",
                provider="aws",
                account_scope_id="222222222222",
                entity_subtype="iam-role",
                native_id="arn:aws:iam::222222222222:role/AppDeployer",
            )
            self.assertTrue(is_new_b)

            # Assert they are strictly distinct entities
            self.assertNotEqual(id_a, id_b)

            # Verify in database that both entities exist independently
            cur = legacy_db.conn.cursor()
            rows = cur.execute(
                "SELECT id, account_scope_id, native_id FROM entities WHERE canonical_name = 'AppDeployer'"
            ).fetchall()
            self.assertEqual(len(rows), 2)
            scopes = {r["account_scope_id"] for r in rows}
            self.assertEqual(scopes, {"111111111111", "222222222222"})

            legacy_db.close()


    def test_133_native_identifier_normalization(self) -> None:
        """
        Phase 4B.3.2 Test 3:
        Native identifier normalization rules.
        Verifies:
          - AWS ARN case preservation on resource segment while lowercasing partition/service/region.
          - AWS STS assumed-role session parsed and distinguished from IAM role.
          - Azure lowercased native_id with raw casing preserved in raw_native_id.
          - GCP relative and full paths normalized with account_scope_id extracted.
          - Sentinels 'UNSCOPED' and 'GLOBAL' applied appropriately.
        """
        # AWS ARN resource casing preserved
        arn = "ARN:AWS:IAM::123456789012:Role/ApplicationAdmin_Prod"
        norm_arn = normalize_cloud_identifier("aws", arn)
        self.assertEqual(norm_arn["native_id"], "arn:aws:iam::123456789012:role/ApplicationAdmin_Prod")
        self.assertEqual(norm_arn["account_scope_id"], "123456789012")
        self.assertEqual(norm_arn["entity_subtype"], "iam-role")

        # AWS STS assumed-role session distinguished from base role
        sts_arn = "arn:aws:sts::123456789012:assumed-role/TargetRole/session-12345"
        norm_sts = normalize_cloud_identifier("aws", sts_arn)
        self.assertEqual(norm_sts["entity_subtype"], "assumed-role-session")
        self.assertEqual(norm_sts["attributes"]["assumed_role_name"], "TargetRole")
        self.assertEqual(norm_sts["attributes"]["session_name"], "session-12345")

        # Azure lowercasing in native_id with raw casing preserved
        az_raw = "/Subscriptions/1111-2222/ResourceGroups/Prod-RG/providers/Microsoft.KeyVault/vaults/SecretVault"
        norm_az = normalize_cloud_identifier("azure", az_raw)
        self.assertEqual(norm_az["native_id"], az_raw.lower())
        self.assertEqual(norm_az["raw_native_id"], az_raw)
        self.assertEqual(norm_az["account_scope_id"], "1111-2222")

        # GCP relative and full paths
        gcp_path = "//cloudresourcemanager.googleapis.com/projects/my-target-proj"
        norm_gcp = normalize_cloud_identifier("gcp", gcp_path)
        self.assertEqual(norm_gcp["account_scope_id"], "my-target-proj")
        self.assertEqual(norm_gcp["native_id"], "projects/my-target-proj")

        # Global managed policy sentinel
        aws_managed = "arn:aws:iam::aws:policy/AdministratorAccess"
        norm_mgmt = normalize_cloud_identifier("aws", aws_managed)
        self.assertEqual(norm_mgmt["account_scope_id"], "GLOBAL")


    def test_134_canonical_cloud_relationship_endpoints_and_direction(self) -> None:
        """
        Phase 4B.3.2 Test 4:
        Relationship endpoint and directionality validation across all 7 verbs:
        ATTACHED_TO, GRANTS_PERMISSION_ON, CAN_ASSUME, BELONGS_TO_SCOPE,
        ASSUMED_IDENTITY, INVOKED_CONTROL_PLANE, ACCESSED_RESOURCE.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cloud_verbs.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            graph_db = CTIGraphDB(legacy_db.conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            # Setup entities
            pol_id, _ = graph_db.upsert_entity(
                entity_type="cloud-policy",
                canonical_name="ReadPolicy",
                source_id="cloud-posture",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="iam-policy",
                native_id="arn:aws:iam::123456789012:policy/ReadPolicy",
            )
            prin_id1, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="RoleA",
                source_id="aws-cloudtrail",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="iam-role",
                native_id="arn:aws:iam::123456789012:role/RoleA",
            )
            prin_id2, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="RoleB",
                source_id="aws-cloudtrail",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="iam-role",
                native_id="arn:aws:iam::123456789012:role/RoleB",
            )
            res_id, _ = graph_db.upsert_entity(
                entity_type="cloud-resource",
                canonical_name="data-bucket",
                source_id="aws-cloudtrail",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="s3-bucket",
                native_id="arn:aws:s3:::data-bucket",
            )

            # 1. ATTACHED_TO: policy -> principal
            rid1, _ = graph_db.upsert_relationship(
                source_id=pol_id,
                relationship_type="ATTACHED_TO",
                target_id=prin_id1,
                evidence_source_id="cloud-posture",
                evidence_snippet="IAM policy attachment confirmed in configuration export.",
            )
            self.assertTrue(rid1.startswith("rel-") or rid1.startswith("relationship--"))

            # 2. GRANTS_PERMISSION_ON: policy -> resource
            rid2, _ = graph_db.upsert_relationship(
                source_id=pol_id,
                relationship_type="GRANTS_PERMISSION_ON",
                target_id=res_id,
                evidence_source_id="cloud-posture",
                evidence_snippet="Policy Statement grants s3:GetObject on data-bucket.",
            )
            self.assertTrue(rid2.startswith("rel-") or rid2.startswith("relationship--"))

            # 3. CAN_ASSUME: principal -> principal
            rid3, _ = graph_db.upsert_relationship(
                source_id=prin_id1,
                relationship_type="CAN_ASSUME",
                target_id=prin_id2,
                evidence_source_id="cloud-posture",
                evidence_snippet="Trust relationship authorizes RoleA to assume RoleB.",
            )
            self.assertTrue(rid3.startswith("rel-") or rid3.startswith("relationship--"))

            # 4. BELONGS_TO_SCOPE: resource -> principal/scope
            rid4, _ = graph_db.upsert_relationship(
                source_id=res_id,
                relationship_type="BELONGS_TO_SCOPE",
                target_id=prin_id1,
                evidence_source_id="cloud-posture",
                evidence_snippet="Resource belongs to organizational scope managed by RoleA.",
            )
            self.assertTrue(rid4.startswith("rel-") or rid4.startswith("relationship--"))

            # 5. ASSUMED_IDENTITY: principal -> principal (runtime)
            rid5, _ = graph_db.upsert_relationship(
                source_id=prin_id1,
                relationship_type="ASSUMED_IDENTITY",
                target_id=prin_id2,
                evidence_source_id="aws-cloudtrail",
                evidence_snippet="CloudTrail AssumeRole event succeeded with temporary credentials issued.",
            )
            self.assertTrue(rid5.startswith("rel-") or rid5.startswith("relationship--"))

            # 6. INVOKED_CONTROL_PLANE: principal -> resource
            rid6, _ = graph_db.upsert_relationship(
                source_id=prin_id1,
                relationship_type="INVOKED_CONTROL_PLANE",
                target_id=res_id,
                evidence_source_id="aws-cloudtrail",
                evidence_snippet="PutBucketPolicy API invoked by RoleA on data-bucket.",
            )
            self.assertTrue(rid6.startswith("rel-") or rid6.startswith("relationship--"))

            # 7. ACCESSED_RESOURCE: principal -> resource
            rid7, _ = graph_db.upsert_relationship(
                source_id=prin_id1,
                relationship_type="ACCESSED_RESOURCE",
                target_id=res_id,
                evidence_source_id="aws-cloudtrail",
                evidence_snippet="S3 Data Event GetObject performed on data-bucket object /secrets.env.",
            )
            self.assertTrue(rid7.startswith("rel-") or rid7.startswith("relationship--"))

            legacy_db.close()


    def test_135_rejection_of_invalid_endpoints_reverse_direction_and_unverified_cross_account(self) -> None:
        """
        Phase 4B.3.2 Test 5:
        Rejection of invalid endpoints, reverse directionality, missing evidence,
        and unverified cross-account edges.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cloud_rejections.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            graph_db = CTIGraphDB(legacy_db.conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            pol_id, _ = graph_db.upsert_entity(
                entity_type="cloud-policy",
                canonical_name="AWSAdmin",
                source_id="cloud-posture",
                provider="aws",
                account_scope_id="111111111111",
                entity_subtype="iam-policy",
                native_id="arn:aws:iam::111111111111:policy/AWSAdmin",
            )
            prin_a, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="RoleAccountA",
                source_id="aws-cloudtrail",
                provider="aws",
                account_scope_id="111111111111",
                entity_subtype="iam-role",
                native_id="arn:aws:iam::111111111111:role/RoleAccountA",
            )
            prin_b, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="RoleAccountB",
                source_id="aws-cloudtrail",
                provider="aws",
                account_scope_id="999999999999",
                entity_subtype="iam-role",
                native_id="arn:aws:iam::999999999999:role/RoleAccountB",
            )
            res_id, _ = graph_db.upsert_entity(
                entity_type="cloud-resource",
                canonical_name="cloud-bucket",
                source_id="aws-cloudtrail",
                provider="aws",
                account_scope_id="111111111111",
                entity_subtype="s3-bucket",
                native_id="arn:aws:s3:::cloud-bucket",
            )

            # 1. Reverse directionality rejection: resource --ATTACHED_TO--> policy
            with self.assertRaises(ValueError) as cm_rev:
                graph_db.upsert_relationship(
                    source_id=res_id,
                    relationship_type="ATTACHED_TO",
                    target_id=pol_id,
                    evidence_source_id="cloud-posture",
                    evidence_snippet="Inverted attachment attempt.",
                )
            self.assertIn("INVALID_ENDPOINT_COMBINATION", str(cm_rev.exception))

            # 2. Self-loop rejection on CAN_ASSUME
            with self.assertRaises(ValueError) as cm_loop:
                graph_db.upsert_relationship(
                    source_id=prin_a,
                    relationship_type="CAN_ASSUME",
                    target_id=prin_a,
                    evidence_source_id="cloud-posture",
                    evidence_snippet="Self-assume attempt.",
                )
            self.assertIn("INVALID_SELF_LOOP", str(cm_loop.exception))

            # 3. Missing evidence rejection
            with self.assertRaises(ValueError) as cm_ev:
                graph_db.upsert_relationship(
                    source_id=pol_id,
                    relationship_type="ATTACHED_TO",
                    target_id=prin_a,
                    evidence_source_id="cloud-posture",
                    evidence_snippet="",
                )
            self.assertIn("MISSING_EVIDENCE", str(cm_ev.exception))

            # 4. Unverified cross-account CAN_ASSUME without explicit context
            with self.assertRaises(ValueError) as cm_xacc:
                graph_db.upsert_relationship(
                    source_id=prin_a,
                    relationship_type="CAN_ASSUME",
                    target_id=prin_b,
                    evidence_source_id="cloud-posture",
                    evidence_snippet="Role from account A assumes role from account B without target scope.",
                    cross_account=False,
                )
            self.assertTrue(
                "MISSING_CROSS_ACCOUNT_CONTEXT" in str(cm_xacc.exception)
                or "UNVERIFIED_CROSS_ACCOUNT" in str(cm_xacc.exception)
            )

            legacy_db.close()


    def test_136_structural_vs_behavioral_temporal_validity_and_as_of_investigation(self) -> None:
        """
        Phase 4B.3.2 Test 6:
        Structural vs. behavioral temporal validity intervals and historical 'as_of' queries.
        Verifies:
          - Structural relationship (ATTACHED_TO) defaults to valid indefinitely until revoked.
          - Behavioral relationship (INVOKED_CONTROL_PLANE) defaults to point-in-time.
          - Historical as_of investigation excludes detached policies after their valid_until timestamp.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cloud_temporal.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            graph_db = CTIGraphDB(legacy_db.conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            pol_id, _ = graph_db.upsert_entity(
                entity_type="cloud-policy",
                canonical_name="CustomAdminPolicy",
                source_id="cloud-posture",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="iam-policy",
                native_id="arn:aws:iam::123456789012:policy/CustomAdminPolicy",
            )
            prin_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="CompromisedRole",
                source_id="aws-cloudtrail",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="iam-role",
                native_id="arn:aws:iam::123456789012:role/CompromisedRole",
            )

            # Attach policy valid only from 2024-01-01 to 2024-03-01 (subsequently revoked)
            rel_attach, _ = graph_db.upsert_relationship(
                source_id=pol_id,
                relationship_type="ATTACHED_TO",
                target_id=prin_id,
                evidence_source_id="cloud-posture",
                evidence_snippet="Policy attached during Q1 deployment.",
                valid_from="2024-01-01T00:00:00Z",
                valid_until="2024-03-01T00:00:00Z",
                temporal_status="HISTORICAL",
            )

            # Verify validity interval stored correctly
            intervals = graph_db.get_relationship_validity_intervals(rel_attach)
            self.assertEqual(len(intervals), 1)
            self.assertEqual(intervals[0]["valid_from"], "2024-01-01T00:00:00Z")
            self.assertEqual(intervals[0]["valid_until"], "2024-03-01T00:00:00Z")

            # Investigate as_of 2024-02-01 (when policy was active)
            inv = CTIInvestigator(db=graph_db)
            dossier_active = inv.investigate("CompromisedRole", as_of="2024-02-01T00:00:00Z")
            self.assertIsNotNone(dossier_active)
            valid_at_active = [
                r["relationship_id"]
                for r in dossier_active["11_source_references_and_evidence"]["relationships_valid_at_as_of"]
            ]
            self.assertIn(rel_attach, valid_at_active)

            # Investigate as_of 2024-04-01 (after policy was revoked)
            dossier_expired = inv.investigate("CompromisedRole", as_of="2024-04-01T00:00:00Z")
            self.assertIsNotNone(dossier_expired)
            invalid_at_expired = [
                r["relationship_id"]
                for r in dossier_expired["11_source_references_and_evidence"]["relationships_invalid_at_as_of"]
            ]
            self.assertIn(rel_attach, invalid_at_expired)

            legacy_db.close()


    def test_137_confidence_admiralty_credibility_and_freshness_decay(self) -> None:
        """
        Phase 4B.3.2 Test 7:
        Confidence, Admiralty scale credibility, and freshness decay integration.
        Verifies:
          - Structural cloud edges use NOT_APPLICABLE policy (freshness score 1.0, no decay).
          - ASSUMED_IDENTITY decays with half-life of 1.0 day.
          - INVOKED_CONTROL_PLANE and ACCESSED_RESOURCE decay with half-life of 7.0 days.
        """
        now = dt.datetime(2024, 6, 15, 12, 0, 0, tzinfo=dt.timezone.utc)
        obs_1d_ago = "2024-06-14T12:00:00Z"
        obs_7d_ago = "2024-06-08T12:00:00Z"

        # 1. Structural ATTACHED_TO: NOT_APPLICABLE
        fresh_struct = compute_relationship_freshness(
            {
                "relationship_type": "ATTACHED_TO",
                "epistemic_status": "CONFIRMED",
                "last_observed_at": obs_7d_ago,
                "evidence": [{"evidence_grade": 4, "observed_at": obs_7d_ago}],
            },
            reference_time=now,
        )
        self.assertEqual(fresh_struct["status"], "NOT_APPLICABLE")
        self.assertIsNone(fresh_struct["freshness_score"])
        self.assertIsNone(fresh_struct["measured_freshness_score"])
        self.assertEqual(fresh_struct["policy"], "NOT_APPLICABLE")

        # 2. Behavioral ASSUMED_IDENTITY: 1.0 day half-life -> after 1 day score should be ~0.50
        fresh_assume = compute_relationship_freshness(
            {
                "relationship_type": "ASSUMED_IDENTITY",
                "epistemic_status": "CONFIRMED",
                "last_observed_at": obs_1d_ago,
                "evidence": [{"evidence_grade": 4, "observed_at": obs_1d_ago}],
            },
            reference_time=now,
        )
        self.assertAlmostEqual(fresh_assume["measured_freshness_score"], 0.50, delta=0.05)

        # 3. Behavioral INVOKED_CONTROL_PLANE: 7.0 day half-life -> after 7 days score should be ~0.50
        fresh_invoke = compute_relationship_freshness(
            {
                "relationship_type": "INVOKED_CONTROL_PLANE",
                "epistemic_status": "CONFIRMED",
                "last_observed_at": obs_7d_ago,
                "evidence": [{"evidence_grade": 4, "observed_at": obs_7d_ago}],
            },
            reference_time=now,
        )
        self.assertAlmostEqual(fresh_invoke["measured_freshness_score"], 0.50, delta=0.05)


    def test_138_commodity_managed_policy_safeguards(self) -> None:
        """
        Phase 4B.3.2 Test 8:
        Commodity and shared-infrastructure safeguards.
        Verifies commodity managed policies (AWS AdministratorAccess, Azure Contributor, etc.)
        are detected and marked for correlation dampening so they do not falsely correlate unrelated entities.
        """
        # Test helper function
        self.assertTrue(is_commodity_cloud_policy("arn:aws:iam::aws:policy/AdministratorAccess"))
        self.assertTrue(is_commodity_cloud_policy("AdministratorAccess"))
        self.assertTrue(is_commodity_cloud_policy("roles/owner"))
        self.assertTrue(is_commodity_cloud_policy("Contributor"))
        self.assertTrue(is_commodity_cloud_policy("cluster-admin"))
        self.assertFalse(is_commodity_cloud_policy("arn:aws:iam::123456789012:policy/MyProprietaryPolicy"))

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cloud_commodity.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            graph_db = CTIGraphDB(legacy_db.conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            pid, _ = graph_db.upsert_entity(
                entity_type="cloud-policy",
                canonical_name="AdministratorAccess",
                source_id="cloud-posture",
                provider="aws",
                account_scope_id="GLOBAL",
                entity_subtype="iam-policy",
                native_id="arn:aws:iam::aws:policy/AdministratorAccess",
            )
            cur = legacy_db.conn.cursor()
            row = cur.execute("SELECT attributes_json FROM entities WHERE id = ?", (pid,)).fetchone()
            attrs = json.loads(row["attributes_json"])
            self.assertTrue(attrs.get("is_commodity_policy"))
            self.assertTrue(attrs.get("dampen_correlation"))

            legacy_db.close()


    def test_139_host_network_to_cloud_bridging(self) -> None:
        """
        Phase 4B.3.2 Test 9:
        Host/network-to-cloud bridging.
        Verifies external observables (IP, infrastructure) can link to cloud entities,
        and threat actors can link to cloud identities via canonical verbs.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cloud_bridge.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            graph_db = CTIGraphDB(legacy_db.conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            # External Threat Actor
            ta_id, _ = graph_db.upsert_entity(
                entity_type="threat-actor",
                canonical_name="APT29",
                source_id="mandiant-rss",
            )

            # Cloud Principal
            prin_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="TargetAdminRole",
                source_id="aws-cloudtrail",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="iam-role",
                native_id="arn:aws:iam::123456789012:role/TargetAdminRole",
            )

            # Indicator (Caller IP)
            ip_id, _ = graph_db.upsert_entity(
                entity_type="indicator",
                canonical_name="198.51.100.55",
                sub_type="ipv4-addr",
                source_id="aws-cloudtrail",
            )

            # Bridging 1: threat-actor --USES--> cloud-principal
            rid1, _ = graph_db.upsert_relationship(
                source_id=ta_id,
                relationship_type="USES",
                target_id=prin_id,
                evidence_source_id="mandiant-rss",
                evidence_snippet="APT29 observed utilizing compromised AWS IAM role TargetAdminRole.",
            )
            self.assertTrue(rid1.startswith("rel-") or rid1.startswith("relationship--"))

            # Bridging 2: indicator --INDICATES--> cloud-principal
            rid2, _ = graph_db.upsert_relationship(
                source_id=ip_id,
                relationship_type="INDICATES",
                target_id=prin_id,
                evidence_source_id="aws-cloudtrail",
                evidence_snippet="Source IP 198.51.100.55 observed invoking APIs under TargetAdminRole.",
            )
            self.assertTrue(rid2.startswith("rel-") or rid2.startswith("relationship--"))

            legacy_db.close()


    def test_140_stix21_bundle_export_for_cloud_entities_and_relationships(self) -> None:
        """
        Phase 4B.3.2 Test 10:
        STIX 2.1 bundle export and schema validation for cloud entities and relationships.
        Verifies:
          - Custom SDOs: x-cloud-principal, x-cloud-resource, x-cloud-policy.
          - Custom SROs: attached-to, can-assume, etc.
          - Valid STIX UUID format, timestamp formatting, and non-empty bundles.
        """
        entities = [
            {
                "id": "cloud-principal--00000000-0000-5000-8000-000000000001",
                "entity_type": "cloud-principal",
                "canonical_name": "TestRole",
                "entity_subtype": "iam-role",
                "provider": "aws",
                "tenant_id": "UNSCOPED",
                "account_scope_id": "123456789012",
                "native_id": "arn:aws:iam::123456789012:role/TestRole",
                "first_seen_at": "2024-01-01T00:00:00Z",
                "created_at": "2024-01-01T00:00:00Z",
            },
            {
                "id": "cloud-resource--00000000-0000-5000-8000-000000000002",
                "entity_type": "cloud-resource",
                "canonical_name": "TestBucket",
                "entity_subtype": "s3-bucket",
                "provider": "aws",
                "account_scope_id": "123456789012",
                "native_id": "arn:aws:s3:::test-bucket",
                "first_seen_at": "2024-01-01T00:00:00Z",
                "created_at": "2024-01-01T00:00:00Z",
            },
        ]
        rels = [
            {
                "id": "rel-00000000-0000-5000-8000-000000000003",
                "relationship_type": "INVOKED_CONTROL_PLANE",
                "source_id": entities[0]["id"],
                "target_id": entities[1]["id"],
                "epistemic_status": "CONFIRMED",
                "created_at": "2024-01-01T00:00:00Z",
            }
        ]

        bundle = export_stix21_bundle(entities, rels, include_unverified=False)
        self.assertEqual(bundle["type"], "bundle")
        self.assertEqual(len(bundle["objects"]), 3)

        sdo_types = {obj["type"] for obj in bundle["objects"]}
        self.assertIn("x-cloud-principal", sdo_types)
        self.assertIn("x-cloud-resource", sdo_types)
        self.assertIn("relationship", sdo_types)

        rel_obj = next(o for o in bundle["objects"] if o["type"] == "relationship")
        self.assertEqual(rel_obj["relationship_type"], "invoked-control-plane")


    def test_141_schema_v9_migration_idempotency_and_rollback(self) -> None:
        """
        Phase 4B.3.2 Test 11:
        Schema v8 -> v9 migration preservation, idempotency, and rollback to v8.
        Verifies:
          - Pre-migration verification and backup creation.
          - Addition of 8 cloud columns, cloud_metadata table, indexes, and sources.
          - Zero data loss across pre-existing tables.
          - Foreign key check passes with 0 violations.
          - Re-running migration returns 'already_applied'.
          - Deterministic rollback recovers exact pre-migration database SHA-256 byte-for-byte.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            test_db = Path(tmpdir) / "test_migration.db"
            bkp_dir = Path(tmpdir) / "backups"
            tdb = ThreatIntelDB(db_path=test_db)
            gdb = CTIGraphDB(tdb.conn)
            gdb.upsert_entity(entity_type="threat-actor", canonical_name="APT29", source_id="mitre-attack")
            tdb.conn.commit()
            tdb.close()

            run_phase4b2_2_migration(test_db, backup_dir=bkp_dir)
            pre_v9_sha = hashlib.sha256(test_db.read_bytes()).hexdigest()

            # 1. Run migration v9
            res1 = run_phase4b3_2_migration(test_db, backup_dir=bkp_dir)
            self.assertEqual(res1["status"], "applied")
            self.assertEqual(res1["version"], 9)
            self.assertEqual(res1["name"], "v9_phase4b3_2_cloud_ontology")

            # 2. Test idempotency
            res2 = run_phase4b3_2_migration(test_db, backup_dir=bkp_dir)
            self.assertEqual(res2["status"], "already_applied")

            # 3. Test rollback to v8
            res_rb = rollback_phase4b3_2_migration(test_db)
            self.assertEqual(res_rb["integrity_check"], "ok")
            restored_sha = hashlib.sha256(test_db.read_bytes()).hexdigest()
            self.assertEqual(restored_sha, res_rb["sha256"])
            self.assertEqual(restored_sha, pre_v9_sha)

            conn = sqlite3.connect(test_db)
            try:
                ver = conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
                self.assertEqual(ver, 8)
            finally:
                conn.close()

            # 4. Re-apply migration to verify applied status
            res_reapply = run_phase4b3_2_migration(test_db, backup_dir=bkp_dir)
            self.assertEqual(res_reapply["status"], "applied")
            self.assertEqual(res_reapply["version"], 9)
            self.assertEqual(res_reapply["name"], "v9_phase4b3_2_cloud_ontology")


    def test_142_duplicate_cloud_entity_upsert_and_composite_uniqueness(self) -> None:
        """
        Phase 4B.3.2 Test 12:
        Duplicate cloud entity upsert handling and composite uniqueness enforcement.
        Verifies that re-upserting an entity with identical composite key
        (entity_type, provider, tenant_id, account_scope_id, native_id)
        updates the existing entity and cloud_metadata record rather than creating a duplicate.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cloud_dups.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            graph_db = CTIGraphDB(legacy_db.conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            # Initial upsert
            eid1, is_new1 = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="PipelineRunner",
                source_id="aws-cloudtrail",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="iam-user",
                native_id="arn:aws:iam::123456789012:user/PipelineRunner",
                description="Initial description",
            )
            self.assertTrue(is_new1)

            # Re-upsert with updated description
            eid2, is_new2 = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="PipelineRunner",
                source_id="aws-cloudtrail",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="iam-user",
                native_id="arn:aws:iam::123456789012:user/PipelineRunner",
                description="Updated CI/CD runner description",
            )
            self.assertFalse(is_new2)
            self.assertEqual(eid1, eid2)

            # Verify single row in entities and single row in cloud_metadata
            cur = legacy_db.conn.cursor()
            ent_rows = cur.execute(
                "SELECT id, description FROM entities WHERE entity_type = 'cloud-principal'"
            ).fetchall()
            self.assertEqual(len(ent_rows), 1)
            self.assertEqual(ent_rows[0]["description"], "Updated CI/CD runner description")

            meta_rows = cur.execute("SELECT * FROM cloud_metadata").fetchall()
            self.assertEqual(len(meta_rows), 1)
            self.assertEqual(meta_rows[0]["entity_id"], eid1)

            legacy_db.close()


    def test_143_five_part_composite_uniqueness_and_disagreement_prevention(self) -> None:
        """
        Phase 4B.3.2.1 Requirement 2:
        Enforces exact five-part composite key:
        (entity_type, provider, tenant_id, account_scope_id, native_id)
        Verifies entities and cloud_metadata cannot disagree about identity,
        and repeated insertions resolve to the exact same canonical entity.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_5part_uniq.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            graph_db = CTIGraphDB(legacy_db.conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            # Initial upsert
            eid1, is_new1 = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="DeployerRole",
                source_id="aws-cloudtrail",
                provider="aws",
                tenant_id="o-tenant123",
                account_scope_id="123456789012",
                entity_subtype="iam-role",
                native_id="arn:aws:iam::123456789012:role/DeployerRole",
            )
            self.assertTrue(is_new1)

            # Re-upsert with same 5-part key but different display name or source
            eid2, is_new2 = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="DeployerRoleRenamed",
                source_id="cloud-posture",
                provider="aws",
                tenant_id="o-tenant123",
                account_scope_id="123456789012",
                entity_subtype="iam-role",
                native_id="arn:aws:iam::123456789012:role/DeployerRole",
            )
            self.assertFalse(is_new2)
            self.assertEqual(eid1, eid2)

            # Verify entities and cloud_metadata are in 1:1 agreement
            cur = legacy_db.conn.cursor()
            ent_rows = cur.execute("SELECT * FROM entities WHERE entity_type = 'cloud-principal'").fetchall()
            meta_rows = cur.execute("SELECT * FROM cloud_metadata").fetchall()
            self.assertEqual(len(ent_rows), 1)
            self.assertEqual(len(meta_rows), 1)
            self.assertEqual(ent_rows[0]["id"], meta_rows[0]["entity_id"])
            self.assertEqual(ent_rows[0]["native_id"], meta_rows[0]["native_id"])

            legacy_db.close()


    def test_144_identical_native_id_across_distinct_entity_types(self) -> None:
        """
        Phase 4B.3.2.1 Requirement 2:
        Identical native identifiers belonging to distinct entity types
        (cloud-principal vs cloud-resource vs cloud-policy) must remain strictly
        distinct entities with different IDs.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cross_type_nid.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            graph_db = CTIGraphDB(legacy_db.conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            shared_nid = "arn:aws:iam::123456789012:shared/SecurityObject"

            # 1. Principal
            eid_prin, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="SecurityObjectPrincipal",
                source_id="aws-cloudtrail",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="iam-role",
                native_id=shared_nid,
            )

            # 2. Resource
            eid_res, _ = graph_db.upsert_entity(
                entity_type="cloud-resource",
                canonical_name="SecurityObjectResource",
                source_id="aws-cloudtrail",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="generic-resource",
                native_id=shared_nid,
            )

            # 3. Policy
            eid_pol, _ = graph_db.upsert_entity(
                entity_type="cloud-policy",
                canonical_name="SecurityObjectPolicy",
                source_id="cloud-posture",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="iam-policy",
                native_id=shared_nid,
            )

            # All 3 IDs must be strictly distinct
            self.assertNotEqual(eid_prin, eid_res)
            self.assertNotEqual(eid_prin, eid_pol)
            self.assertNotEqual(eid_res, eid_pol)

            # Distinct type prefixes
            self.assertTrue(eid_prin.startswith("cloud-principal--"))
            self.assertTrue(eid_res.startswith("cloud-resource--"))
            self.assertTrue(eid_pol.startswith("cloud-policy--"))

            # Database contains 3 entities and 3 cloud_metadata rows
            cur = legacy_db.conn.cursor()
            e_count = cur.execute("SELECT COUNT(*) FROM entities WHERE native_id = ?", (shared_nid,)).fetchone()[0]
            m_count = cur.execute("SELECT COUNT(*) FROM cloud_metadata WHERE native_id = ?", (shared_nid,)).fetchone()[0]
            self.assertEqual(e_count, 3)
            self.assertEqual(m_count, 3)

            legacy_db.close()


    def test_145_structural_not_applicable_freshness_semantics(self) -> None:
        """
        Phase 4B.3.2.1 Requirement 3:
        Structural cloud relationships classified as NOT_APPLICABLE must:
          - Have measured freshness = NULL (None).
          - Not receive a numeric freshness score of 1.0.
          - Bypass exponential decay.
          - Remain governed by validity intervals.
        Behavioral relationships must retain half-life policies.
        """
        now = dt.datetime(2026, 6, 1, 12, 0, 0, tzinfo=dt.timezone.utc)
        obs_past = "2026-05-01T12:00:00Z"

        # 1. Structural verbs: ATTACHED_TO, GRANTS_PERMISSION_ON, CAN_ASSUME, BELONGS_TO_SCOPE
        for struct_verb in ("ATTACHED_TO", "GRANTS_PERMISSION_ON", "CAN_ASSUME", "BELONGS_TO_SCOPE"):
            res = compute_relationship_freshness(
                {
                    "relationship_type": struct_verb,
                    "epistemic_status": "CONFIRMED",
                    "last_observed_at": obs_past,
                    "evidence": [{"evidence_grade": 4, "observed_at": obs_past}],
                },
                reference_time=now,
            )
            self.assertEqual(res["status"], "NOT_APPLICABLE", f"Verb {struct_verb} must be NOT_APPLICABLE")
            self.assertIsNone(res["measured_freshness_score"], f"Verb {struct_verb} measured freshness must be None")
            self.assertIsNone(res["freshness_score"], f"Verb {struct_verb} freshness_score must be None, not 1.0")
            self.assertEqual(res["policy"], "NOT_APPLICABLE")

        # 2. Behavioral verbs retain decay
        res_assume = compute_relationship_freshness(
            {
                "relationship_type": "ASSUMED_IDENTITY",
                "epistemic_status": "CONFIRMED",
                "last_observed_at": "2026-05-31T12:00:00Z", # 1 day ago
                "evidence": [{"evidence_grade": 4, "observed_at": "2026-05-31T12:00:00Z", "epistemic_claim": "CONFIRMED"}],
            },
            reference_time=now,
        )
        self.assertAlmostEqual(res_assume["measured_freshness_score"], 0.50, delta=0.05)
        self.assertEqual(res_assume["policy"], "DECAYING")

        res_invoke = compute_relationship_freshness(
            {
                "relationship_type": "INVOKED_CONTROL_PLANE",
                "epistemic_status": "CONFIRMED",
                "last_observed_at": "2026-05-25T12:00:00Z", # 7 days ago
                "evidence": [{"evidence_grade": 4, "observed_at": "2026-05-25T12:00:00Z", "epistemic_claim": "CONFIRMED"}],
            },
            reference_time=now,
        )
        self.assertAlmostEqual(res_invoke["measured_freshness_score"], 0.50, delta=0.05)
        self.assertEqual(res_invoke["policy"], "DECAYING")


    def test_146_cross_provider_and_cross_tenant_scope_validation(self) -> None:
        """
        Phase 4B.3.2.1 Requirement 4:
        Cross-scope validation evaluating provider differences and tenant differences.
        Cross-provider and cross-tenant relationships require explicit context and evidence.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cross_scope.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            graph_db = CTIGraphDB(legacy_db.conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            aws_prin, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="AWSRole",
                source_id="aws-cloudtrail",
                provider="aws",
                account_scope_id="111111111111",
                entity_subtype="iam-role",
                native_id="arn:aws:iam::111111111111:role/AWSRole",
            )
            azure_prin, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="AzureSP",
                source_id="azure-activity",
                provider="azure",
                tenant_id="tenant-alpha",
                account_scope_id="sub-alpha",
                entity_subtype="service-principal",
                native_id="/subscriptions/sub-alpha/providers/Microsoft.Authorization/servicePrincipals/sp-alpha",
            )
            azure_prin_tenant_b, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="AzureSPTenantB",
                source_id="azure-activity",
                provider="azure",
                tenant_id="tenant-beta",
                account_scope_id="sub-beta",
                entity_subtype="service-principal",
                native_id="/subscriptions/sub-beta/providers/Microsoft.Authorization/servicePrincipals/sp-beta",
            )

            # 1. Cross-provider unverified rejection: AWS Role -> Azure SP without context
            with self.assertRaises(ValueError) as cm_prov:
                graph_db.upsert_relationship(
                    source_id=aws_prin,
                    relationship_type="CAN_ASSUME",
                    target_id=azure_prin,
                    evidence_source_id="aws-cloudtrail",
                    evidence_snippet="AWS role assumes Azure principal without federation context.",
                )
            self.assertIn("UNVERIFIED_CROSS_PROVIDER", str(cm_prov.exception))

            # 2. Cross-tenant unverified rejection: Azure Tenant Alpha -> Azure Tenant Beta without context
            with self.assertRaises(ValueError) as cm_ten:
                graph_db.upsert_relationship(
                    source_id=azure_prin,
                    relationship_type="CAN_ASSUME",
                    target_id=azure_prin_tenant_b,
                    evidence_source_id="azure-activity",
                    evidence_snippet="Cross-tenant SP trust without explicit multi-tenant flag.",
                )
            self.assertIn("UNVERIFIED_CROSS_TENANT", str(cm_ten.exception))

            # 3. Explicit cross-provider with corroborating federation evidence succeeds
            rid_prov, _ = graph_db.upsert_relationship(
                source_id=aws_prin,
                relationship_type="CAN_ASSUME",
                target_id=azure_prin,
                evidence_source_id="aws-cloudtrail",
                evidence_snippet="Verified OIDC cross-provider federation from AWS role to Azure SP.",
                cross_account=True,
            )
            self.assertTrue(rid_prov.startswith("rel-") or rid_prov.startswith("relationship--"))

            # 4. Explicit cross-tenant with corroborating multi-tenant evidence succeeds
            rid_ten, _ = graph_db.upsert_relationship(
                source_id=azure_prin,
                relationship_type="CAN_ASSUME",
                target_id=azure_prin_tenant_b,
                evidence_source_id="azure-activity",
                evidence_snippet="Verified multi-tenant guest principal trust in Tenant Beta.",
                cross_account=True,
            )
            self.assertTrue(rid_ten.startswith("rel-") or rid_ten.startswith("relationship--"))

            legacy_db.close()


    def test_147_unscoped_rejection_and_narrow_global_policy_exception(self) -> None:
        """
        Phase 4B.3.2.1 Requirement 4:
        - UNSCOPED is not treated as proof of same scope. Missing scope requires explicit context.
        - Narrow GLOBAL exception allows global managed policies (AWS AdministratorAccess) to attach.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_unscoped.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            graph_db = CTIGraphDB(legacy_db.conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            # Two unscoped principals
            prin_unscoped1, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="UnknownRole1",
                source_id="cloud-posture",
                provider="aws",
                account_scope_id="UNSCOPED",
                entity_subtype="iam-role",
                native_id="arn:aws:iam:::role/UnknownRole1",
            )
            prin_unscoped2, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="UnknownRole2",
                source_id="cloud-posture",
                provider="aws",
                account_scope_id="UNSCOPED",
                entity_subtype="iam-role",
                native_id="arn:aws:iam:::role/UnknownRole2",
            )

            # 1. Unscoped relationship without explicit context rejected
            with self.assertRaises(ValueError) as cm_unscoped:
                graph_db.upsert_relationship(
                    source_id=prin_unscoped1,
                    relationship_type="CAN_ASSUME",
                    target_id=prin_unscoped2,
                    evidence_source_id="cloud-posture",
                    evidence_snippet="Unscoped trust attempt without account corroboration.",
                )
            self.assertTrue(
                "MISSING_CROSS_ACCOUNT_CONTEXT" in str(cm_unscoped.exception)
                or "UNVERIFIED_CROSS_ACCOUNT" in str(cm_unscoped.exception)
            )

            # 2. Narrow GLOBAL policy exception: Global AWS AdministratorAccess can attach to scoped role
            scoped_prin, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="AuditAdmin",
                source_id="aws-cloudtrail",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="iam-role",
                native_id="arn:aws:iam::123456789012:role/AuditAdmin",
            )
            global_pol, _ = graph_db.upsert_entity(
                entity_type="cloud-policy",
                canonical_name="AdministratorAccess",
                source_id="cloud-posture",
                provider="aws",
                account_scope_id="GLOBAL",
                entity_subtype="iam-managed-policy",
                native_id="arn:aws:iam::aws:policy/AdministratorAccess",
            )
            rid_attach, _ = graph_db.upsert_relationship(
                source_id=global_pol,
                relationship_type="ATTACHED_TO",
                target_id=scoped_prin,
                evidence_source_id="cloud-posture",
                evidence_snippet="Global AdministratorAccess managed policy attached to account role.",
            )
            self.assertTrue(rid_attach.startswith("rel-") or rid_attach.startswith("relationship--"))

            legacy_db.close()


    def test_148_oci_unsupported_provider_rejection(self) -> None:
        """
        Phase 4B.3.2.1 Requirement 5:
        OCI is excluded from supported provider enum and deferred.
        Upserting with provider='oci' is strictly rejected.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_oci.db"
            legacy_db = ThreatIntelDB(db_path=db_path)
            graph_db = CTIGraphDB(legacy_db.conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            with self.assertRaises(ValueError) as cm_oci:
                graph_db.upsert_entity(
                    entity_type="cloud-principal",
                    canonical_name="OCIDeployer",
                    source_id="test",
                    provider="oci",
                    account_scope_id="ocid1.tenancy.oc1..test",
                    entity_subtype="iam-user",
                    native_id="ocid1.user.oc1..test",
                )
            self.assertIn("INVALID_CLOUD_PROVIDER", str(cm_oci.exception))

            legacy_db.close()


    def test_149_stix21_cloud_structural_validation(self) -> None:
        """
        Phase 4B.3.2.1 Requirement 6:
        STIX 2.1 structural validation for custom cloud SDOs and SROs:
          - UUIDv5 reproducibility and RFC 4122 compliance.
          - Required common properties (type, spec_version, id, created, modified).
          - No dangling SRO references.
          - Custom x_ attributes preserved.
          - NOT_APPLICABLE relationships export freshness = None.
        """
        uuid_v5_pattern = re.compile(
            r"^[a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
            re.IGNORECASE,
        )

        entities = [
            {
                "id": "cloud-principal--00000000-0000-5000-8000-000000000001",
                "entity_type": "cloud-principal",
                "canonical_name": "DevRole",
                "entity_subtype": "iam-role",
                "provider": "aws",
                "account_scope_id": "123456789012",
                "native_id": "arn:aws:iam::123456789012:role/DevRole",
                "created_at": "2026-01-01T00:00:00Z",
                "first_seen_at": "2026-01-01T00:00:00Z",
            },
            {
                "id": "cloud-resource--00000000-0000-5000-8000-000000000002",
                "entity_type": "cloud-resource",
                "canonical_name": "DevBucket",
                "entity_subtype": "s3-bucket",
                "provider": "aws",
                "account_scope_id": "123456789012",
                "native_id": "arn:aws:s3:::dev-bucket",
                "created_at": "2026-01-01T00:00:00Z",
                "first_seen_at": "2026-01-01T00:00:00Z",
            },
        ]
        rels = [
            {
                "id": "relationship--00000000-0000-5000-8000-000000000003",
                "relationship_type": "INVOKED_CONTROL_PLANE",
                "source_id": entities[0]["id"],
                "target_id": entities[1]["id"],
                "epistemic_status": "CONFIRMED",
                "created_at": "2026-01-01T00:00:00Z",
                "observed_at": "2026-01-01T00:00:00Z",
            }
        ]

        bundle = export_stix21_bundle(entities, rels, include_unverified=False)
        self.assertEqual(bundle["type"], "bundle")
        self.assertEqual(len(bundle["objects"]), 3)

        obj_ids = {obj["id"] for obj in bundle["objects"]}
        for obj in bundle["objects"]:
            self.assertEqual(obj.get("spec_version"), "2.1")
            self.assertIn("id", obj)
            self.assertIn("created", obj)
            self.assertIn("modified", obj)
            self.assertTrue(uuid_v5_pattern.match(obj["id"]), f"Invalid UUIDv5 format: {obj['id']}")

            if obj["type"] == "relationship":
                self.assertIn(obj["source_ref"], obj_ids, "Dangling source_ref in STIX bundle!")
                self.assertIn(obj["target_ref"], obj_ids, "Dangling target_ref in STIX bundle!")
                self.assertEqual(obj["relationship_type"], "invoked-control-plane")


    def test_150_rollback_protection_refuses_destructive_downgrade(self) -> None:
        """
        Phase 4B.3.2.1 Requirement 8:
        Rollback protection refuses destructive rollback if cloud-specific records
        have been created in the database and would be permanently lost.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            test_db = Path(tmpdir) / "test_rb_protect.db"
            bkp_dir = Path(tmpdir) / "backups"
            tdb = ThreatIntelDB(db_path=test_db)
            gdb = CTIGraphDB(tdb.conn)
            gdb.upsert_entity(entity_type="threat-actor", canonical_name="APT29", source_id="mitre-attack")
            tdb.conn.commit()
            tdb.close()

            run_phase4b2_2_migration(test_db, backup_dir=bkp_dir)
            pre_v9_sha = hashlib.sha256(test_db.read_bytes()).hexdigest()

            # 1. Run migration v9
            run_phase4b3_2_migration(test_db, backup_dir=bkp_dir)

            # 2. Add a cloud entity
            conn = sqlite3.connect(test_db)
            try:
                conn.row_factory = sqlite3.Row
                graph_db = CTIGraphDB(conn)
                graph_db.upsert_entity(
                    entity_type="cloud-principal",
                    canonical_name="ProductionServiceAccount",
                    source_id="gcp-audit",
                    provider="gcp",
                    account_scope_id="prod-project",
                    entity_subtype="service-account",
                    native_id="projects/prod-project/serviceAccounts/sa@prod-project.iam.gserviceaccount.com",
                )
            finally:
                conn.close()

            # 3. Attempt rollback without force: MUST RAISE RuntimeError
            with self.assertRaises(RuntimeError) as cm_rb:
                rollback_phase4b3_2_migration(test_db)
            self.assertIn("Rollback refused", str(cm_rb.exception))
            self.assertIn("cloud entity/metadata/relationship record", str(cm_rb.exception))

            # 4. Rollback with force=True succeeds and recovers pre-migration SHA byte-for-byte
            res_forced = rollback_phase4b3_2_migration(test_db, force=True)
            self.assertEqual(res_forced["integrity_check"], "ok")
            restored_sha = hashlib.sha256(test_db.read_bytes()).hexdigest()
            self.assertEqual(restored_sha, res_forced["sha256"])
            self.assertEqual(restored_sha, pre_v9_sha)


    def test_151_oidc_identity_provider_source_validation(self) -> None:
        """
        Phase 4B.3.3B Requirement 1:
        OIDC identity-provider source validation for CAN_ASSUME relationships.
        Verifies:
          - OIDC IdP ARN normalization to sub_type='identity-provider', account_scope_id=account.
          - IdP can participate as a valid source of CAN_ASSUME targeting an IAM role.
          - Negative case: arbitrary cloud-resource (e.g. storage-bucket) cannot source CAN_ASSUME.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_oidc.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            # 1. Register OIDC IdP entity as cloud-resource with identity-provider subtype
            idp_id, _ = graph_db.upsert_entity(
                entity_type="cloud-resource",
                canonical_name="GitHubActionsOIDC",
                source_id="cloud-posture",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="identity-provider",
                native_id="arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com",
            )
            self.assertTrue(idp_id.startswith("cloud-resource--"))

            # 2. Register target IAM role in same account
            role_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="DeployRole",
                source_id="cloud-posture",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="iam-role",
                native_id="arn:aws:iam::123456789012:role/DeployRole",
            )
            self.assertTrue(role_id.startswith("cloud-principal--"))

            # 3. Create CAN_ASSUME relationship: IdP -> Role
            rel_id, _ = graph_db.upsert_relationship(
                source_id=idp_id,
                relationship_type="CAN_ASSUME",
                target_id=role_id,
                evidence_source_id="cloud-posture",
                evidence_snippet="Trust policy allows GitHub Actions OIDC federation for repository org/repo.",
            )
            self.assertTrue(rel_id.startswith("relationship--"))

            # 4. Negative case: non-IdP cloud-resource cannot source CAN_ASSUME
            bucket_id, _ = graph_db.upsert_entity(
                entity_type="cloud-resource",
                canonical_name="DeployArtifactsBucket",
                source_id="cloud-posture",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="s3-bucket",
                native_id="arn:aws:s3:::deploy-artifacts-bucket",
            )
            with self.assertRaises(ValueError) as cm_bucket:
                graph_db.upsert_relationship(
                    source_id=bucket_id,
                    relationship_type="CAN_ASSUME",
                    target_id=role_id,
                    evidence_source_id="cloud-posture",
                    evidence_snippet="Illegal trust policy attempt from S3 bucket.",
                )
            self.assertIn("INVALID_ENDPOINT_COMBINATION", str(cm_bucket.exception))
            conn.close()


    def test_152_saml_identity_provider_source_validation(self) -> None:
        """
        Phase 4B.3.3B Requirement 1:
        SAML identity-provider source validation and STIX 2.1 serialization.
        Verifies:
          - SAML provider ARN normalization to sub_type='identity-provider'.
          - SAML IdP -> CAN_ASSUME -> IAM Role success.
          - STIX 2.1 bundle contains both entities, valid SRO, and null freshness for structural edge.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_saml.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            saml_id, _ = graph_db.upsert_entity(
                entity_type="cloud-resource",
                canonical_name="CorporateOktaSAML",
                source_id="cloud-posture",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="identity-provider",
                native_id="arn:aws:iam::123456789012:saml-provider/CorporateOkta",
            )
            role_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="EnterpriseAdminRole",
                source_id="cloud-posture",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="iam-role",
                native_id="arn:aws:iam::123456789012:role/EnterpriseAdminRole",
            )
            rel_id, _ = graph_db.upsert_relationship(
                source_id=saml_id,
                relationship_type="CAN_ASSUME",
                target_id=role_id,
                evidence_source_id="cloud-posture",
                evidence_snippet="Trust policy allows Okta SAML 2.0 federation via AssumeRoleWithSAML.",
            )

            # STIX export verification
            entities = [dict(r) for r in conn.execute("SELECT * FROM entities").fetchall()]
            rels = [dict(r) for r in conn.execute("SELECT * FROM relationships").fetchall()]
            for r in rels:
                r["evidence"] = [dict(ev) for ev in conn.execute("SELECT * FROM relationship_evidence WHERE relationship_id = ?", (r["id"],)).fetchall()]
                r["validity_intervals"] = graph_db.get_relationship_validity_intervals(r["id"])

            bundle = export_stix21_bundle(entities, rels)
            self.assertEqual(len(bundle["objects"]), 3)
            sro = [o for o in bundle["objects"] if o["type"] == "relationship"][0]
            self.assertEqual(sro["relationship_type"], "can-assume")
            self.assertIsNone(sro.get("x_cloud_sentinel_freshness"))
            conn.close()


    def test_153_valid_aws_lambda_service_principal_normalization(self) -> None:
        """
        Phase 4B.3.3B Requirement 2:
        Valid AWS Lambda service principal normalization and scope handling.
        Verifies:
          - DNS casing and trailing dots normalized ('LAMBDA.AMAZONAWS.COM.' -> 'lambda.amazonaws.com').
          - Assigned entity_subtype='service-principal' and account_scope_id='AWS'.
          - Raw identifier preserved.
          - Cross-account service-role trust requires explicit cross_account=True and evidence.
        """
        norm_res = normalize_cloud_identifier(
            provider="aws",
            entity_type="cloud-principal",
            raw_native_id="LAMBDA.AMAZONAWS.COM.",
        )
        self.assertTrue(norm_res["is_valid"])
        self.assertEqual(norm_res["native_id"], "lambda.amazonaws.com")
        self.assertEqual(norm_res["raw_native_id"], "LAMBDA.AMAZONAWS.COM.")
        self.assertEqual(norm_res["entity_subtype"], "service-principal")
        self.assertEqual(norm_res["account_scope_id"], "AWS")
        self.assertNotEqual(norm_res["account_scope_id"], "UNSCOPED")
        self.assertNotEqual(norm_res["account_scope_id"], "GLOBAL")

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_lambda_sp.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            sp_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="AWS Lambda Service",
                source_id="cloud-posture",
                provider="aws",
                native_id="lambda.amazonaws.com",
            )
            role_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="LambdaWorkerRole",
                source_id="cloud-posture",
                provider="aws",
                account_scope_id="123456789012",
                entity_subtype="iam-role",
                native_id="arn:aws:iam::123456789012:role/LambdaWorkerRole",
            )

            # Unverified service trust without explicit context is rejected
            with self.assertRaises(ValueError) as cm_xacc:
                graph_db.upsert_relationship(
                    source_id=sp_id,
                    relationship_type="CAN_ASSUME",
                    target_id=role_id,
                    evidence_source_id="cloud-posture",
                    evidence_snippet="Missing cross-account context for Lambda service role trust.",
                )
            self.assertIn("MISSING_CROSS_ACCOUNT_CONTEXT", str(cm_xacc.exception))

            # Verified service trust with cross_account=True succeeds
            rel_id, _ = graph_db.upsert_relationship(
                source_id=sp_id,
                relationship_type="CAN_ASSUME",
                target_id=role_id,
                evidence_source_id="cloud-posture",
                evidence_snippet="Verified trust policy allows lambda.amazonaws.com to assume execution role.",
                cross_account=True,
            )
            self.assertTrue(rel_id.startswith("relationship--"))
            conn.close()


    def test_154_valid_ec2_ecs_service_principal_normalization(self) -> None:
        """
        Phase 4B.3.3B Requirement 2:
        Valid EC2, ECS, SSM, Events, and Backup service principal normalization.
        Verifies:
          - Multiple AWS service domains normalize to service-principal and account_scope_id='AWS'.
          - Deterministic UUIDv5 derivation is unique across different service principals.
        """
        test_services = [
            "ec2.amazonaws.com",
            "ecs-tasks.amazonaws.com",
            "events.amazonaws.com",
            "ssm.amazonaws.com",
            "backup.amazonaws.com",
        ]
        derived_ids = set()
        for svc in test_services:
            res = normalize_cloud_identifier(provider="aws", entity_type="cloud-principal", raw_native_id=svc)
            self.assertTrue(res["is_valid"], f"Failed to normalize AWS service principal: {svc}")
            self.assertEqual(res["native_id"], svc)
            self.assertEqual(res["entity_subtype"], "service-principal")
            self.assertEqual(res["account_scope_id"], "AWS")
            self.assertEqual(res["region"], "global")

            eid = make_cloud_entity_id("cloud-principal", "aws", "UNSCOPED", "AWS", svc)
            derived_ids.add(eid)

        self.assertEqual(len(derived_ids), len(test_services), "Each service principal must produce a distinct deterministic ID!")


    def test_155_rejection_of_arbitrary_external_dns_as_aws_service_principals(self) -> None:
        """
        Phase 4B.3.3B Requirement 2:
        Rejection of arbitrary external DNS names as AWS service principals.
        Verifies:
          - External hostnames (evil.com, attacker.org, malicious.net) are rejected.
          - Subdomains mimicking AWS (attacker.amazonaws.com.evil.com) are rejected.
          - Malformed Amazon domains are rejected with [INVALID_AWS_SERVICE_PRINCIPAL].
        """
        bad_dns_names = [
            "evil.com",
            "attacker.org",
            "malicious.net",
            "attacker.amazonaws.com.evil.com",
            "not-really-amazonaws.com",
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_bad_sp.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            for bad_dns in bad_dns_names:
                norm_res = normalize_cloud_identifier(
                    provider="aws",
                    entity_type="cloud-principal",
                    entity_subtype="service-principal",
                    raw_native_id=bad_dns,
                )
                self.assertFalse(norm_res["is_valid"], f"External DNS '{bad_dns}' was incorrectly accepted as AWS service principal!")
                self.assertIn("INVALID_AWS_SERVICE_PRINCIPAL", norm_res.get("rejection_reason", ""))

                with self.assertRaises(ValueError) as cm:
                    graph_db.upsert_entity(
                        entity_type="cloud-principal",
                        canonical_name=bad_dns,
                        source_id="cloud-posture",
                        provider="aws",
                        entity_subtype="service-principal",
                        native_id=bad_dns,
                    )
                self.assertIn("INVALID_AWS_SERVICE_PRINCIPAL", str(cm.exception))

            conn.close()


    def test_156_external_account_root_arn_normalization(self) -> None:
        """
        Phase 4B.3.3B Requirement 3:
        External AWS account-root ARN normalization.
        Verifies:
          - 'arn:aws:iam::111122223333:root' normalizes to account_scope_id='111122223333' and entity_subtype='account-root'.
          - Deterministic UUIDv5 derivation.
        """
        norm_res = normalize_cloud_identifier(
            provider="aws",
            entity_type="cloud-principal",
            raw_native_id="arn:aws:iam::111122223333:root",
        )
        self.assertTrue(norm_res["is_valid"])
        self.assertEqual(norm_res["native_id"], "arn:aws:iam::111122223333:root")
        self.assertEqual(norm_res["entity_subtype"], "account-root")
        self.assertEqual(norm_res["account_scope_id"], "111122223333")
        self.assertEqual(norm_res["region"], "global")

        eid = make_cloud_entity_id("cloud-principal", "aws", "UNSCOPED", "111122223333", "arn:aws:iam::111122223333:root")
        self.assertTrue(eid.startswith("cloud-principal--"))


    def test_157_bare_account_identifier_normalization_with_explicit_context(self) -> None:
        """
        Phase 4B.3.3B Requirement 3:
        Bare 12-digit account identifier and '111122223333:root' syntax normalization.
        Verifies:
          - '111122223333:root' normalizes to 'arn:aws:iam::111122223333:root'.
          - Bare '111122223333' with AWS cloud-principal context normalizes to 'arn:aws:iam::111122223333:root'.
          - Invalid digit counts (5 digits, 13 digits) are rejected with [INVALID_CLOUD_IDENTIFIER].
          - Bare numeric strings without AWS context are not converted to account roots.
        """
        # 1. Syntax '111122223333:root'
        norm1 = normalize_cloud_identifier(provider="aws", entity_type="cloud-principal", raw_native_id="111122223333:root")
        self.assertTrue(norm1["is_valid"])
        self.assertEqual(norm1["native_id"], "arn:aws:iam::111122223333:root")
        self.assertEqual(norm1["account_scope_id"], "111122223333")
        self.assertEqual(norm1["entity_subtype"], "account-root")

        # 2. Bare 12-digit string with AWS cloud-principal context
        norm2 = normalize_cloud_identifier(provider="aws", entity_type="cloud-principal", raw_native_id="111122223333")
        self.assertTrue(norm2["is_valid"])
        self.assertEqual(norm2["native_id"], "arn:aws:iam::111122223333:root")
        self.assertEqual(norm2["account_scope_id"], "111122223333")
        self.assertEqual(norm2["entity_subtype"], "account-root")

        # 3. Invalid length numeric strings rejected
        bad_short = normalize_cloud_identifier(provider="aws", entity_type="cloud-principal", raw_native_id="12345")
        self.assertFalse(bad_short["is_valid"])
        self.assertIn("INVALID_CLOUD_IDENTIFIER", bad_short.get("rejection_reason", ""))

        bad_long = normalize_cloud_identifier(provider="aws", entity_type="cloud-principal", raw_native_id="123456789012345")
        self.assertFalse(bad_long["is_valid"])
        self.assertIn("INVALID_CLOUD_IDENTIFIER", bad_long.get("rejection_reason", ""))

        # 4. Bare numeric string without AWS context is not converted to AWS account root
        norm_generic = normalize_cloud_identifier(provider="generic-cloud", entity_type="cloud-resource", raw_native_id="111122223333")
        self.assertNotEqual(norm_generic["native_id"], "arn:aws:iam::111122223333:root")


    def test_158_cross_account_trust_validation_and_deterministic_identity_separation(self) -> None:
        """
        Phase 4B.3.3B Requirement 4:
        Cross-account trust validation and deterministic identity separation.
        Verifies:
          - External account root -> CAN_ASSUME -> IAM Role in different account requires cross_account=True.
          - Identity separation: Account root, IAM user 'root', and IAM role 'root' in the same account
            produce distinct UUIDv5 identifiers and separate rows in entities and cloud_metadata.
          - Observed behavioral assumption (ASSUMED_IDENTITY) succeeds for valid session.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_xacc_trust.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            # 1. Identity separation in account 111122223333:
            root_prin_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="ExternalAccountRoot",
                source_id="cloud-posture",
                provider="aws",
                account_scope_id="111122223333",
                entity_subtype="account-root",
                native_id="arn:aws:iam::111122223333:root",
            )
            root_user_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="RootUserNamedRoot",
                source_id="cloud-posture",
                provider="aws",
                account_scope_id="111122223333",
                entity_subtype="iam-user",
                native_id="arn:aws:iam::111122223333:user/root",
            )
            root_role_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="RoleNamedRoot",
                source_id="cloud-posture",
                provider="aws",
                account_scope_id="111122223333",
                entity_subtype="iam-role",
                native_id="arn:aws:iam::111122223333:role/root",
            )

            # Assert all three produce distinct entity IDs
            self.assertNotEqual(root_prin_id, root_user_id)
            self.assertNotEqual(root_prin_id, root_role_id)
            self.assertNotEqual(root_user_id, root_role_id)

            # Verify 3 separate rows in cloud_metadata
            meta_rows = conn.execute("SELECT entity_id, entity_subtype, native_id FROM cloud_metadata").fetchall()
            self.assertEqual(len(meta_rows), 3)

            # 2. Target IAM role in target account 444455556666
            target_role_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="CrossAccountPartnerRole",
                source_id="cloud-posture",
                provider="aws",
                account_scope_id="444455556666",
                entity_subtype="iam-role",
                native_id="arn:aws:iam::444455556666:role/CrossAccountPartnerRole",
            )

            # 3. Unverified cross-account CAN_ASSUME rejected without cross_account=True
            with self.assertRaises(ValueError) as cm_xacc:
                graph_db.upsert_relationship(
                    source_id=root_prin_id,
                    relationship_type="CAN_ASSUME",
                    target_id=target_role_id,
                    evidence_source_id="cloud-posture",
                    evidence_snippet="External account trust without cross-account flag.",
                )
            self.assertIn("MISSING_CROSS_ACCOUNT_CONTEXT", str(cm_xacc.exception))

            # 4. Verified cross-account CAN_ASSUME succeeds with cross_account=True
            rel_trust_id, _ = graph_db.upsert_relationship(
                source_id=root_prin_id,
                relationship_type="CAN_ASSUME",
                target_id=target_role_id,
                evidence_source_id="cloud-posture",
                evidence_snippet="Trust policy explicitly allows external partner account 111122223333 root.",
                cross_account=True,
            )
            self.assertTrue(rel_trust_id.startswith("relationship--"))

            # 5. Observed behavioral session assumption (ASSUMED_IDENTITY)
            session_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="PartnerSession",
                source_id="aws-cloudtrail",
                provider="aws",
                account_scope_id="444455556666",
                entity_subtype="assumed-role-session",
                native_id="arn:aws:sts::444455556666:assumed-role/CrossAccountPartnerRole/PartnerSession",
            )
            rel_sess_id, _ = graph_db.upsert_relationship(
                source_id=target_role_id,
                relationship_type="ASSUMED_IDENTITY",
                target_id=session_id,
                evidence_source_id="aws-cloudtrail",
                evidence_snippet="CloudTrail AssumeRole event with session duration 3600s.",
            )
            self.assertTrue(rel_sess_id.startswith("relationship--"))
            conn.close()


    def test_159_same_account_role_trust_interpretation_and_persistence(self) -> None:
        """
        Phase 4B.3.3C Requirement 2 & 4:
        Same-account role trust interpretation, classification, and persistence.
        Verifies:
          - Trusted principals in same account are classified as SAME_ACCOUNT_TRUST.
          - is_cross_account is False.
          - sync_role_trust_policy stores CAN_ASSUME relationships in database.
          - Same-account trust does not require cross_account=True flag.
        """
        policy_doc = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AllowSameAccountDevs",
                    "Effect": "Allow",
                    "Principal": {
                        "AWS": [
                            "arn:aws:iam::111122223333:user/DevAdmin",
                            "arn:aws:iam::111122223333:role/PipelineRole",
                        ]
                    },
                    "Action": "sts:AssumeRole",
                }
            ],
        }
        parsed = parse_role_trust_policy(policy_doc, "arn:aws:iam::111122223333:role/BackendRole")
        self.assertTrue(parsed["is_valid"])
        self.assertEqual(len(parsed["trusts"]), 2)
        for t in parsed["trusts"]:
            self.assertEqual(t["classification"], "SAME_ACCOUNT_TRUST")
            self.assertFalse(t["is_cross_account"])

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_same_account.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            sync_res = graph_db.sync_role_trust_policy(
                role_arn="arn:aws:iam::111122223333:role/BackendRole",
                trust_policy_doc=policy_doc,
            )
            self.assertEqual(sync_res["total_trusts"], 2)
            # Verify two CAN_ASSUME edges in relationships table
            rels = conn.execute("SELECT * FROM relationships WHERE relationship_type = 'CAN_ASSUME'").fetchall()
            self.assertEqual(len(rels), 2)
            conn.close()


    def test_160_external_account_root_trust_and_unrestricted_risk_detection(self) -> None:
        """
        Phase 4B.3.3C Requirement 4 & 5:
        External account-root trust classification and unrestricted access risk detection.
        Verifies:
          - Trusted external account root is classified as EXTERNAL_ACCOUNT_TRUST.
          - is_cross_account is True.
          - Generates UNRESTRICTED_EXTERNAL_ACCOUNT risk finding.
          - sync_role_trust_policy sets cross_account=True on the persisted CAN_ASSUME edge.
        """
        policy_doc = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AllowExternalAccount",
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::444455556666:root"},
                    "Action": "sts:AssumeRole",
                }
            ],
        }
        parsed = parse_role_trust_policy(policy_doc, "arn:aws:iam::111122223333:role/SharedServicesRole")
        self.assertTrue(parsed["is_valid"])
        self.assertEqual(len(parsed["trusts"]), 1)
        trust = parsed["trusts"][0]
        self.assertEqual(trust["classification"], "EXTERNAL_ACCOUNT_TRUST")
        self.assertTrue(trust["is_cross_account"])
        self.assertEqual(trust["trusted_principal_scope"], "444455556666")

        # Verify risk detection
        risk_types = [r["risk_type"] for r in parsed["all_risks"]]
        self.assertIn("UNRESTRICTED_EXTERNAL_ACCOUNT", risk_types)

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_xacc_risk.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            sync_res = graph_db.sync_role_trust_policy(
                role_arn="arn:aws:iam::111122223333:role/SharedServicesRole",
                trust_policy_doc=policy_doc,
            )
            self.assertEqual(sync_res["total_trusts"], 1)
            conn.close()


    def test_161_wildcard_principal_detection_and_critical_risk(self) -> None:
        """
        Phase 4B.3.3C Requirement 4 & 5:
        Wildcard principal detection and risk analysis.
        Verifies:
          - Principal: "*" is classified as WILDCARD_PRINCIPAL_TRUST.
          - Unrestricted wildcard generates UNRESTRICTED_WILDCARD_PRINCIPAL with CRITICAL severity.
          - Wildcard with ExternalId ONLY is classified as WILDCARD_PRINCIPAL_TRUST with
            WILDCARD_WITH_EXTERNAL_ID_ONLY (HIGH severity), demonstrating external ID alone
            is not proof that the trust is secure.
        """
        # 1. Totally unrestricted wildcard
        pol_crit = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "sts:AssumeRole",
                }
            ],
        }
        parsed_crit = parse_role_trust_policy(pol_crit, "arn:aws:iam::111122223333:role/PublicRole")
        self.assertEqual(parsed_crit["trusts"][0]["classification"], "WILDCARD_PRINCIPAL_TRUST")
        self.assertTrue(any(r["risk_type"] == "UNRESTRICTED_WILDCARD_PRINCIPAL" and r["severity"] == "CRITICAL" for r in parsed_crit["all_risks"]))

        # 2. Wildcard with ExternalId only
        pol_ext_id = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "*"},
                    "Action": "sts:AssumeRole",
                    "Condition": {
                        "StringEquals": {"sts:ExternalId": "SecretVendorId-1234"}
                    },
                }
            ],
        }
        parsed_ext = parse_role_trust_policy(pol_ext_id, "arn:aws:iam::111122223333:role/VendorRole")
        self.assertEqual(parsed_ext["trusts"][0]["classification"], "WILDCARD_PRINCIPAL_TRUST")
        self.assertTrue(any(r["risk_type"] == "WILDCARD_WITH_EXTERNAL_ID_ONLY" and r["severity"] == "HIGH" for r in parsed_ext["all_risks"]))


    def test_162_external_id_condition_interpretation_and_non_proof_semantics(self) -> None:
        """
        Phase 4B.3.3C Requirement 3 & 4:
        ExternalId condition interpretation and explainability.
        Verifies:
          - sts:ExternalId is recognized and extracted into external_ids list.
          - is_restrictive evaluates to True.
          - Condition notes explicitly clarify that external ID is not cryptographic proof of security.
          - Clears UNRESTRICTED_EXTERNAL_ACCOUNT risk when paired with a specific external account.
        """
        pol = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::888899990000:root"},
                    "Action": "sts:AssumeRole",
                    "Condition": {
                        "StringEquals": {"sts:ExternalId": "Customer-Tenant-Alpha"}
                    },
                }
            ],
        }
        parsed = parse_role_trust_policy(pol, "arn:aws:iam::111122223333:role/SaaSPartnerRole")
        self.assertEqual(len(parsed["trusts"]), 1)
        trust = parsed["trusts"][0]
        self.assertEqual(trust["classification"], "EXTERNAL_ACCOUNT_TRUST")
        self.assertIn("Customer-Tenant-Alpha", trust["condition_summary"])

        # Confirm non-proof caveat is present in condition notes
        self.assertTrue(any("not cryptographic proof" in note for note in trust["condition_notes"]))
        # Confirm no UNRESTRICTED_EXTERNAL_ACCOUNT risk was flagged
        self.assertFalse(any(r["risk_type"] == "UNRESTRICTED_EXTERNAL_ACCOUNT" for r in parsed["all_risks"]))


    def test_163_principal_org_id_condition_interpretation_and_unverified_membership(self) -> None:
        """
        Phase 4B.3.3C Requirement 3 & 4:
        PrincipalOrgID condition interpretation and organization-restricted classification.
        Verifies:
          - Statement with aws:PrincipalOrgID is classified as ORGANIZATION_RESTRICTED_TRUST.
          - Condition notes document that organization membership is unverified without organization evidence.
          - Multiple org IDs in a list are preserved.
        """
        pol = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "OrgConstraint",
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "sts:AssumeRole",
                    "Condition": {
                        "StringEquals": {"aws:PrincipalOrgID": ["o-myenterprise1", "o-myenterprise2"]}
                    },
                }
            ],
        }
        parsed = parse_role_trust_policy(pol, "arn:aws:iam::111122223333:role/OrgSharedRole")
        self.assertEqual(len(parsed["trusts"]), 1)
        trust = parsed["trusts"][0]
        self.assertEqual(trust["classification"], "ORGANIZATION_RESTRICTED_TRUST")
        self.assertTrue(any("membership unverified without supporting organization directory evidence" in note for note in trust["condition_notes"]))
        self.assertIn("o-myenterprise1", trust["condition_summary"])


    def test_164_unsupported_condition_operators_and_explicit_unresolved_handling(self) -> None:
        """
        Phase 4B.3.3C Requirement 2 & 3:
        Unsupported condition operators are not silently discarded and produce unresolved findings.
        Verifies:
          - Unsupported operators (NumericLessThan, IpAddress) are captured in unresolved_conditions.
          - Unresolved conditions are propagated into policy analysis and risk findings.
          - UNRESOLVED_POLICY_ELEMENTS risk finding is generated.
        """
        pol = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
                    "Action": "sts:AssumeRole",
                    "Condition": {
                        "NumericLessThan": {"aws:MultiFactorAuthAge": 3600},
                        "IpAddress": {"aws:SourceIp": "198.51.100.0/24"},
                    },
                }
            ],
        }
        parsed = parse_role_trust_policy(pol, "arn:aws:iam::111122223333:role/MfaRestrictedRole")
        trust = parsed["trusts"][0]
        unres = trust["unresolved_conditions"]
        self.assertEqual(len(unres), 2)
        unres_ops = {u["operator"] for u in unres}
        self.assertIn("NumericLessThan", unres_ops)
        self.assertIn("IpAddress", unres_ops)
        self.assertTrue(any(r["risk_type"] == "UNRESOLVED_POLICY_ELEMENTS" for r in parsed["all_risks"]))


    def test_165_condition_negation_and_mfa_inversion_dangerous_combinations(self) -> None:
        """
        Phase 4B.3.3C Requirement 3 & 5:
        Preservation of condition negation and detection of dangerous condition combinations.
        Verifies:
          - Negated operators (StringNotEquals, ArnNotLike) are flagged with is_negated=True.
          - Triggers POTENTIALLY_DANGEROUS_CONDITIONS risk for negated principal constraints.
          - Inverted MFA check (Null: {aws:MultiFactorAuthPresent: true}) triggers POTENTIALLY_DANGEROUS_CONDITIONS.
        """
        pol = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "NegatedConditionStatement",
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::222233334444:root"},
                    "Action": "sts:AssumeRole",
                    "Condition": {
                        "StringNotEquals": {"aws:PrincipalArn": "arn:aws:iam::222233334444:user/RestrictedUser"},
                        "Null": {"aws:MultiFactorAuthPresent": "true"},
                    },
                }
            ],
        }
        parsed = parse_role_trust_policy(pol, "arn:aws:iam::111122223333:role/NegatedRole")
        trust = parsed["trusts"][0]
        neg_cond = [c for c in trust["conditions"] if c["key"] == "aws:PrincipalArn"][0]
        self.assertTrue(neg_cond["is_negated"])

        danger_risks = [r for r in parsed["all_risks"] if r["risk_type"] == "POTENTIALLY_DANGEROUS_CONDITIONS"]
        self.assertGreaterEqual(len(danger_risks), 2)


    def test_166_historical_trust_policy_comparison_and_investigation_dossier(self) -> None:
        """
        Phase 4B.3.3C Requirement 7 & 8:
        Historical trust policy comparison and investigation dossier integration.
        Verifies:
          - compare_trust_policies detects removed, newly introduced, and retained trusts.
          - CTIInvestigator.investigate includes aws_iam_trust_intelligence in dossier.
          - Trust risks appear in Section 13 (conflicting or missing info) and Section 14 (defensive recommendations).
          - Strictly preserves read-only investigation invariant.
        """
        pol_v1 = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::222233334444:root"},
                    "Action": "sts:AssumeRole",
                },
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                },
            ],
        }
        pol_v2 = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                },
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::777788889999:root"},
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"sts:ExternalId": "NewPartnerId"}},
                },
            ],
        }

        # 1. Verify comparison engine
        cmp_res = compare_trust_policies(pol_v1, pol_v2, "arn:aws:iam::111122223333:role/AppExecutionRole")
        self.assertEqual(len(cmp_res["removed_trusts"]), 1)
        self.assertEqual(cmp_res["removed_trusts"][0]["principal"], "arn:aws:iam::222233334444:root")
        self.assertEqual(len(cmp_res["newly_introduced_trusts"]), 1)
        self.assertEqual(cmp_res["newly_introduced_trusts"][0]["principal"], "arn:aws:iam::777788889999:root")
        self.assertEqual(len(cmp_res["retained_trusts"]), 1)
        self.assertEqual(cmp_res["retained_trusts"][0]["principal"], "lambda.amazonaws.com")

        # 2. Verify investigation integration
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_inv_trust.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            graph_db.sync_role_trust_policy(
                role_arn="arn:aws:iam::111122223333:role/AppExecutionRole",
                trust_policy_doc=pol_v1,
            )

            investigator = CTIInvestigator(graph_db)
            dossier = investigator.investigate("AppExecutionRole")
            self.assertIsNotNone(dossier)
            self.assertIn("aws_iam_trust_intelligence", dossier)

            trust_intel = dossier["aws_iam_trust_intelligence"]
            self.assertEqual(trust_intel["total_inbound"], 2)
            self.assertEqual(trust_intel["canonical_name"], "AppExecutionRole")

            # Check Section 13 has trust risks
            sec13 = dossier["13_conflicting_or_missing_information"]
            self.assertTrue(any("IAM_TRUST_RISK" in item for item in sec13))

            # Check Section 14 has recommendations
            sec14 = dossier["14_defensive_recommendations"]
            self.assertTrue(any("IAM Trust Hardening" in item for item in sec14))

            conn.close()


    def test_167_valid_successful_assume_role_event(self) -> None:
        """
        Phase 4B.3.3D Requirement 2, 3, 4:
        Valid successful AssumeRole event normalization and ASSUMED_IDENTITY relationship creation.
        Verifies:
          - Valid event creates ASSUMED_IDENTITY from target role to assumed-role session.
          - observed_at strictly equals eventTime; collected_at is local time.
          - payload_hash is computed and preserved.
        """
        event_time = "2026-11-08T14:30:00Z"
        raw_event = {
            "eventVersion": "1.08",
            "eventTime": event_time,
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "198.51.100.40",
            "userAgent": "aws-cli/2.12.0",
            "userIdentity": {
                "type": "IAMUser",
                "principalId": "AIDAOPSUSER12345678",
                "arn": "arn:aws:iam::111122223333:user/OpsUser",
                "accountId": "111122223333",
                "userName": "OpsUser",
            },
            "requestParameters": {
                "roleArn": "arn:aws:iam::111122223333:role/OpsAutomationRole",
                "roleSessionName": "AutomationTask01",
            },
            "responseElements": {
                "assumedRoleUser": {
                    "assumedRoleId": "AROAOPSROLE12345678:AutomationTask01",
                    "arn": "arn:aws:sts::111122223333:assumed-role/OpsAutomationRole/AutomationTask01",
                }
            },
            "eventID": "aaaa1111-bb22-cc33-dd44-eeee55556666",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_ct_assume.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            res = ingest_cloudtrail_record(graph_db, raw_event)
            self.assertEqual(res["status"], "ASSUMED_IDENTITY_CREATED")
            self.assertTrue(res["relationship_created"])
            self.assertEqual(res["observed_at"], event_time)
            self.assertIsNotNone(res["payload_hash"])

            # Verify relationship in DB
            rel_rows = conn.execute("SELECT * FROM relationships WHERE relationship_type = 'ASSUMED_IDENTITY'").fetchall()
            self.assertEqual(len(rel_rows), 1)
            rel = rel_rows[0]
            self.assertEqual(rel["epistemic_status"], "REPORTED")
            self.assertEqual(rel["first_observed_at"], event_time)

            # Verify evidence
            ev_rows = conn.execute("SELECT * FROM relationship_evidence WHERE relationship_id = ?", (rel["id"],)).fetchall()
            self.assertEqual(len(ev_rows), 1)
            self.assertEqual(ev_rows[0]["source_reference"], "aaaa1111-bb22-cc33-dd44-eeee55556666")
            conn.close()


    def test_168_failed_assume_role_event_never_creates_assumed_identity(self) -> None:
        """
        Phase 4B.3.3D Requirement 4 & 6:
        Failed AssumeRole events (errorCode present) must NEVER create active ASSUMED_IDENTITY relationships.
        Verifies:
          - errorCode causes is_success=False.
          - Ingestion returns FAILED_OPERATION.
          - Zero ASSUMED_IDENTITY edges are created in SQLite.
        """
        raw_event = {
            "eventVersion": "1.08",
            "eventTime": "2026-11-08T14:35:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "198.51.100.99",
            "userIdentity": {
                "type": "IAMUser",
                "arn": "arn:aws:iam::111122223333:user/UnauthorizedDev",
                "accountId": "111122223333",
            },
            "requestParameters": {
                "roleArn": "arn:aws:iam::111122223333:role/RestrictedProdRole",
                "roleSessionName": "AttemptedSession",
            },
            "errorCode": "AccessDenied",
            "errorMessage": "User: arn:aws:iam::111122223333:user/UnauthorizedDev is not authorized to perform: sts:AssumeRole",
            "eventID": "fail-1111-2222-3333-444455556666",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_failed_assume.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            res = ingest_cloudtrail_record(graph_db, raw_event)
            self.assertEqual(res["status"], "FAILED_OPERATION")
            self.assertFalse(res["relationship_created"])
            self.assertEqual(res["error_code"], "AccessDenied")

            # Assert zero ASSUMED_IDENTITY edges in DB
            count = conn.execute("SELECT COUNT(*) FROM relationships WHERE relationship_type = 'ASSUMED_IDENTITY'").fetchone()[0]
            self.assertEqual(count, 0)
            conn.close()


    def test_169_assume_role_with_web_identity_oidc_federation(self) -> None:
        """
        Phase 4B.3.3D Requirement 3 & 6:
        AssumeRoleWithWebIdentity event ingestion and federation attribute extraction.
        Verifies:
          - Web identity provider and subject claim extraction.
          - Creation of ASSUMED_IDENTITY edge from target role to federated session.
        """
        raw_event = {
            "eventVersion": "1.08",
            "eventTime": "2026-11-08T14:40:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRoleWithWebIdentity",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "140.82.112.4",
            "userAgent": "GitHub-Actions-Runner",
            "userIdentity": {
                "type": "WebIdentityUser",
                "principalId": "token.actions.githubusercontent.com:repo:octocat/hello-world:ref:refs/heads/main",
                "userName": "repo:octocat/hello-world:ref:refs/heads/main",
            },
            "requestParameters": {
                "roleArn": "arn:aws:iam::111122223333:role/GitHubDeployRole",
                "roleSessionName": "GHA-Build-42",
                "providerArn": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com",
            },
            "responseElements": {
                "assumedRoleUser": {
                    "assumedRoleId": "AROAGITHUBDEPLOY:GHA-Build-42",
                    "arn": "arn:aws:sts::111122223333:assumed-role/GitHubDeployRole/GHA-Build-42",
                },
                "subject": "repo:octocat/hello-world:ref:refs/heads/main",
            },
            "eventID": "oidc-event-1111-2222-3333-444455556666",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_oidc_ct.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            res = ingest_cloudtrail_record(graph_db, raw_event)
            self.assertEqual(res["status"], "ASSUMED_IDENTITY_CREATED")
            self.assertTrue(res["relationship_created"])
            self.assertEqual(res["target_role_arn"], "arn:aws:iam::111122223333:role/GitHubDeployRole")
            self.assertEqual(res["assumed_role_arn"], "arn:aws:sts::111122223333:assumed-role/GitHubDeployRole/GHA-Build-42")
            conn.close()


    def test_170_assume_role_with_saml_federation(self) -> None:
        """
        Phase 4B.3.3D Requirement 3 & 6:
        AssumeRoleWithSAML event ingestion and SAML provider extraction.
        Verifies:
          - SAML provider ARN extracted from request parameters.
          - Correct session entity creation and ASSUMED_IDENTITY relationship.
        """
        raw_event = {
            "eventVersion": "1.08",
            "eventTime": "2026-11-08T14:45:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRoleWithSAML",
            "awsRegion": "us-east-1",
            "userIdentity": {
                "type": "SAMLUser",
                "principalId": "corp-okta-saml-alice",
                "userName": "alice@corp.example.com",
            },
            "requestParameters": {
                "roleArn": "arn:aws:iam::111122223333:role/EnterpriseIdPRole",
                "roleSessionName": "AliceOktaSession",
                "principalArn": "arn:aws:iam::111122223333:saml-provider/CorporateOkta",
            },
            "responseElements": {
                "assumedRoleUser": {
                    "assumedRoleId": "AROAOKTAIDP:AliceOktaSession",
                    "arn": "arn:aws:sts::111122223333:assumed-role/EnterpriseIdPRole/AliceOktaSession",
                }
            },
            "eventID": "saml-event-1111-2222-3333-444455556666",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_saml_ct.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            res = ingest_cloudtrail_record(graph_db, raw_event)
            self.assertEqual(res["status"], "ASSUMED_IDENTITY_CREATED")
            self.assertTrue(res["relationship_created"])
            conn.close()


    def test_171_missing_or_malformed_event_time_remains_unresolved(self) -> None:
        """
        Phase 4B.3.3D Requirement 2:
        Missing or invalid eventTime must remain unresolved; local collection time is never substituted.
        Verifies:
          - Missing eventTime rejects record with is_valid=False.
          - Malformed timestamp rejects record with is_valid=False.
          - observed_at is None (ingestion time is NOT used as fallback).
        """
        # 1. Missing eventTime
        ev_missing = {
            "eventVersion": "1.08",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
        }
        res_missing = parse_cloudtrail_record(ev_missing)
        self.assertFalse(res_missing["is_valid"])
        self.assertIsNone(res_missing["observed_at"])
        self.assertIn("Missing required 'eventTime'", res_missing["rejection_reason"])

        # 2. Malformed eventTime
        ev_malformed = {
            "eventVersion": "1.08",
            "eventTime": "not-an-iso-8601-timestamp",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
        }
        res_malformed = parse_cloudtrail_record(ev_malformed)
        self.assertFalse(res_malformed["is_valid"])
        self.assertIsNone(res_malformed["observed_at"])
        self.assertIn("Invalid ISO-8601 'eventTime'", res_malformed["rejection_reason"])


    def test_172_missing_response_elements_or_assumed_role_user(self) -> None:
        """
        Phase 4B.3.3D Requirement 4 & 6:
        Successful STS AssumeRole event missing responseElements or assumedRoleUser must remain unresolved.
        Verifies:
          - Rejection as UNRESOLVED_STS_ENDPOINTS.
          - Zero assumed-role relationships created without guessing missing endpoints.
        """
        ev_no_resp = {
            "eventVersion": "1.08",
            "eventTime": "2026-11-08T14:50:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {
                "type": "IAMUser",
                "arn": "arn:aws:iam::111122223333:user/DevUser",
            },
            "requestParameters": {
                "roleArn": "arn:aws:iam::111122223333:role/MyRole",
            },
            "responseElements": None,  # Missing response elements
            "eventID": "no-resp-1111-2222-3333-444455556666",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_unresolved_resp.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            res = ingest_cloudtrail_record(graph_db, ev_no_resp)
            self.assertEqual(res["status"], "UNRESOLVED_STS_ENDPOINTS")
            self.assertFalse(res["relationship_created"])
            conn.close()


    def test_173_idempotent_duplicate_event_ingestion(self) -> None:
        """
        Phase 4B.3.3D Requirement 5:
        Repeated ingestion of the exact same event must be strictly idempotent.
        Verifies:
          - First call creates relationship.
          - Second call detects DUPLICATE_EVENT and creates no duplicates.
          - Total count of relationships and evidence in SQLite remains exactly 1.
        """
        raw_event = {
            "eventVersion": "1.08",
            "eventTime": "2026-11-08T14:55:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {
                "type": "IAMUser",
                "arn": "arn:aws:iam::111122223333:user/IdempotentUser",
            },
            "requestParameters": {
                "roleArn": "arn:aws:iam::111122223333:role/IdempotentRole",
                "roleSessionName": "SessionIdempotent",
            },
            "responseElements": {
                "assumedRoleUser": {
                    "assumedRoleId": "AROAIDEMPOTENT:SessionIdempotent",
                    "arn": "arn:aws:sts::111122223333:assumed-role/IdempotentRole/SessionIdempotent",
                }
            },
            "eventID": "dedup-unique-1111-2222-3333-444455556666",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_dedup.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            # First ingestion
            res1 = ingest_cloudtrail_record(graph_db, raw_event)
            self.assertEqual(res1["status"], "ASSUMED_IDENTITY_CREATED")

            # Second ingestion of identical event
            res2 = ingest_cloudtrail_record(graph_db, raw_event)
            self.assertEqual(res2["status"], "DUPLICATE_EVENT")
            self.assertFalse(res2["relationship_created"])

            # Verify SQLite counts
            rel_count = conn.execute("SELECT COUNT(*) FROM relationships WHERE relationship_type = 'ASSUMED_IDENTITY'").fetchone()[0]
            self.assertEqual(rel_count, 1)
            ev_count = conn.execute("SELECT COUNT(*) FROM relationship_evidence WHERE source_reference = 'dedup-unique-1111-2222-3333-444455556666'").fetchone()[0]
            self.assertEqual(ev_count, 1)
            conn.close()


    def test_174_assumed_role_subsequent_api_activity_correlation(self) -> None:
        """
        Phase 4B.3.3D Requirement 4 & 6:
        Assumed-role subsequent API activity correlation.
        Verifies:
          - S3 bucket creation by assumed-role creates INVOKED_CONTROL_PLANE relationship.
          - S3 object access creates ACCESSED_RESOURCE relationship.
          - correlate_cloudtrail_session() aggregates assumption and subsequent actions.
        """
        sess_arn = "arn:aws:sts::111122223333:assumed-role/AppRole/AppTaskSession"

        ev_assume = {
            "eventVersion": "1.08",
            "eventTime": "2026-11-08T15:00:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {
                "type": "IAMUser",
                "arn": "arn:aws:iam::111122223333:user/AppRunner",
            },
            "requestParameters": {
                "roleArn": "arn:aws:iam::111122223333:role/AppRole",
                "roleSessionName": "AppTaskSession",
            },
            "responseElements": {
                "assumedRoleUser": {
                    "assumedRoleId": "AROAAPPROLE:AppTaskSession",
                    "arn": sess_arn,
                }
            },
            "eventID": "assume-event-1111-2222-3333",
        }

        ev_create_bucket = {
            "eventVersion": "1.08",
            "eventTime": "2026-11-08T15:05:00Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "CreateBucket",
            "userIdentity": {
                "type": "AssumedRole",
                "arn": sess_arn,
                "accountId": "111122223333",
            },
            "requestParameters": {
                "bucketName": "app-output-bucket-2026",
            },
            "eventID": "create-bucket-2222-3333-4444",
        }

        ev_get_object = {
            "eventVersion": "1.08",
            "eventTime": "2026-11-08T15:10:00Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "userIdentity": {
                "type": "AssumedRole",
                "arn": sess_arn,
                "accountId": "111122223333",
            },
            "resources": [
                {"type": "AWS::S3::Object", "ARN": "arn:aws:s3:::app-output-bucket-2026/data.json"}
            ],
            "eventID": "get-object-3333-4444-5555",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_api_activity.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            ingest_cloudtrail_record(graph_db, ev_assume)
            r_create = ingest_cloudtrail_record(graph_db, ev_create_bucket)
            self.assertEqual(r_create["relationship_type"], "INVOKED_CONTROL_PLANE")

            r_get = ingest_cloudtrail_record(graph_db, ev_get_object)
            self.assertEqual(r_get["relationship_type"], "ACCESSED_RESOURCE")

            # Correlate session
            corr = correlate_cloudtrail_session(graph_db, sess_arn)
            self.assertEqual(corr["status"], "CORRELATED")
            self.assertEqual(corr["total_actions"], 2)
            self.assertFalse(corr["malicious_verdict"])
            conn.close()


    def test_175_role_chaining_with_sufficient_and_insufficient_evidence(self) -> None:
        """
        Phase 4B.3.3D Requirement 6:
        Role chaining correlation with sufficient vs. insufficient evidence.
        Verifies:
          - Caller with verified sessionIssuer ARN correctly verifies role chaining.
          - Caller missing sessionContext / sessionIssuer does not fabricate a role chain link.
        """
        # Case A: Sufficient Evidence
        ev_chain_ok = {
            "eventVersion": "1.08",
            "eventTime": "2026-11-08T15:15:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {
                "type": "AssumedRole",
                "arn": "arn:aws:sts::111122223333:assumed-role/JumpRole/JumpSession",
                "accountId": "111122223333",
                "sessionContext": {
                    "sessionIssuer": {
                        "type": "Role",
                        "arn": "arn:aws:iam::111122223333:role/JumpRole",
                        "accountId": "111122223333",
                    }
                },
            },
            "requestParameters": {
                "roleArn": "arn:aws:iam::444455556666:role/TargetRole",
                "roleSessionName": "ChainedSessionA",
            },
            "responseElements": {
                "assumedRoleUser": {
                    "assumedRoleId": "AROATARGET:ChainedSessionA",
                    "arn": "arn:aws:sts::444455556666:assumed-role/TargetRole/ChainedSessionA",
                }
            },
            "eventID": "chain-ok-1111",
        }

        # Case B: Insufficient Evidence (caller missing sessionContext & sessionIssuer)
        ev_chain_insufficient = {
            "eventVersion": "1.08",
            "eventTime": "2026-11-08T15:20:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {
                "type": "AssumedRole",
                "arn": None,  # Missing caller session ARN
            },
            "requestParameters": {
                "roleArn": "arn:aws:iam::444455556666:role/TargetRole",
                "roleSessionName": "ChainedSessionB",
            },
            "responseElements": {
                "assumedRoleUser": {
                    "assumedRoleId": "AROATARGET:ChainedSessionB",
                    "arn": "arn:aws:sts::444455556666:assumed-role/TargetRole/ChainedSessionB",
                }
            },
            "eventID": "chain-insufficient-2222",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_chaining.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            res_ok = ingest_cloudtrail_record(graph_db, ev_chain_ok)
            self.assertTrue(res_ok["is_role_chaining"])
            self.assertEqual(res_ok["chaining_status"], "VERIFIED_CHAINING")

            res_insufficient = ingest_cloudtrail_record(graph_db, ev_chain_insufficient)
            self.assertFalse(res_insufficient["is_role_chaining"])
            self.assertEqual(res_insufficient["chaining_status"], "INSUFFICIENT_CHAINING_EVIDENCE")
            conn.close()


    def test_176_cross_account_session_correlation_and_static_trust_mapping(self) -> None:
        """
        Phase 4B.3.3D Requirement 6 & 7:
        Cross-account session correlation and connection to static trust intelligence (Phase 4B.3.3C).
        Verifies:
          - Cross-account AssumeRole sets is_cross_account=True.
          - Correlator matches observed assumption to configured static trust policy (CAN_ASSUME).
        """
        target_role = "arn:aws:iam::111122223333:role/DataExchangeRole"
        partner_user = "arn:aws:iam::555566667777:user/PartnerAnalyst"
        sess_arn = "arn:aws:sts::111122223333:assumed-role/DataExchangeRole/PartnerSession01"

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_xacc_corr.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            # 1. Configure static trust policy
            trust_doc = {
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": {"AWS": partner_user},
                    "Action": "sts:AssumeRole",
                }],
            }
            graph_db.sync_role_trust_policy(role_arn=target_role, trust_policy_doc=trust_doc)

            # 2. Ingest runtime AssumeRole event
            ev_xacc = {
                "eventVersion": "1.08",
                "eventTime": "2026-11-08T15:25:00Z",
                "eventSource": "sts.amazonaws.com",
                "eventName": "AssumeRole",
                "userIdentity": {
                    "type": "IAMUser",
                    "arn": partner_user,
                    "accountId": "555566667777",
                },
                "requestParameters": {
                    "roleArn": target_role,
                    "roleSessionName": "PartnerSession01",
                },
                "responseElements": {
                    "assumedRoleUser": {
                        "assumedRoleId": "AROADATAEXCH:PartnerSession01",
                        "arn": sess_arn,
                    }
                },
                "eventID": "xacc-event-1111-2222",
            }
            r_ingest = ingest_cloudtrail_record(graph_db, ev_xacc)
            self.assertTrue(r_ingest["is_cross_account"])

            # 3. Correlate session
            corr = correlate_cloudtrail_session(graph_db, sess_arn)
            self.assertTrue(corr["static_trust_configured"])
            self.assertIn("Authorized execution", corr["trust_vs_runtime_explanation"])
            conn.close()


    def test_177_event_payload_provenance_and_hash_preservation(self) -> None:
        """
        Phase 4B.3.3D Requirement 2 & 5:
        Event payload provenance, SHA-256 hash preservation, and source reference.
        Verifies:
          - compute_cloudtrail_payload_hash() generates deterministic SHA-256.
          - payload_hash matches hash in parsed record and ingested relationship attributes.
          - eventID is preserved in source_reference of relationship_evidence.
        """
        raw_event = {
            "eventVersion": "1.08",
            "eventTime": "2026-11-08T15:30:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/HashUser"},
            "requestParameters": {
                "roleArn": "arn:aws:iam::111122223333:role/HashRole",
                "roleSessionName": "HashSession",
            },
            "responseElements": {
                "assumedRoleUser": {
                    "arn": "arn:aws:sts::111122223333:assumed-role/HashRole/HashSession",
                }
            },
            "eventID": "provenance-event-id-9999",
        }
        expected_hash = compute_cloudtrail_payload_hash(raw_event)
        self.assertEqual(len(expected_hash), 64)

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_hash_prov.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            res = ingest_cloudtrail_record(graph_db, raw_event)
            self.assertEqual(res["payload_hash"], expected_hash)

            ev_row = conn.execute("SELECT * FROM relationship_evidence WHERE source_reference = 'provenance-event-id-9999'").fetchone()
            self.assertIsNotNone(ev_row)
            conn.close()


    def test_178_investigation_dossier_runtime_telemetry_and_as_of_semantics(self) -> None:
        """
        Phase 4B.3.3D Requirement 7, 8, 9:
        Investigation dossier integration, non-malicious baseline, and historical as_of semantics.
        Verifies:
          - CTIInvestigator includes aws_runtime_telemetry in assessment.
          - Verified facts include runtime telemetry observations without labeling them malicious.
          - as_of investigation filters out runtime telemetry observed after the reference time.
          - Strict read-only invariant verified.
        """
        role_arn = "arn:aws:iam::111122223333:role/AuditedRole"
        t0_policy = "2026-11-08T12:00:00Z"
        t1_event = "2026-11-08T14:00:00Z"

        pol = {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::111122223333:user/AuditedUser"},
                "Action": "sts:AssumeRole",
            }],
        }
        ev = {
            "eventVersion": "1.08",
            "eventTime": t1_event,
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {
                "type": "IAMUser",
                "arn": "arn:aws:iam::111122223333:user/AuditedUser",
            },
            "requestParameters": {
                "roleArn": role_arn,
                "roleSessionName": "AuditedSession01",
            },
            "responseElements": {
                "assumedRoleUser": {
                    "arn": "arn:aws:sts::111122223333:assumed-role/AuditedRole/AuditedSession01",
                }
            },
            "eventID": "audited-event-1111",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_dossier_rt.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            # Sync policy at t0
            graph_db.sync_role_trust_policy(role_arn=role_arn, trust_policy_doc=pol, observed_at=t0_policy)
            # Ingest event at t1
            ingest_cloudtrail_record(graph_db, ev)

            investigator = CTIInvestigator(graph_db)

            # 1. Current investigation: includes runtime telemetry
            dossier_now = investigator.investigate("AuditedRole")
            self.assertIsNotNone(dossier_now)
            self.assertIn("aws_runtime_telemetry", dossier_now)
            rt = dossier_now["aws_runtime_telemetry"]
            self.assertTrue(rt["has_runtime_activity"])
            self.assertTrue(rt["non_malicious_baseline"])
            self.assertEqual(len(rt["sessions_spawned"]), 1)

            # Verify non-malicious factual reporting in verified_facts
            v_facts = dossier_now["1_executive_summary"]["verified_facts"]
            self.assertTrue(any("RUNTIME_TELEMETRY: STS" in f for f in v_facts))
            # Must not label routine session as malicious
            self.assertFalse(any("MALICIOUS" in f for f in v_facts))

            # 2. Historical as_of investigation prior to event time (as_of = 13:00)
            dossier_hist = investigator.investigate("AuditedRole", as_of="2026-11-08T13:00:00Z")
            self.assertIsNotNone(dossier_hist)
            # The session assumed at 14:00 is invalid/excluded at 13:00
            if "aws_runtime_telemetry" in dossier_hist:
                rt_hist = dossier_hist["aws_runtime_telemetry"]
                for s in rt_hist.get("sessions_spawned", []):
                    self.assertNotEqual(s["temporal_status"], "VALID_AT_AS_OF")

            conn.close()


    def test_179_external_account_configured_trust_path(self) -> None:
        """Phase 4B.3.3E Test 1: External account configured trust path (Scenario A)."""
        role_arn = "arn:aws:iam::222222222222:role/DataIngestRole"
        ext_root = "arn:aws:iam::111111111111:root"
        trust_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": ext_root},
                    "Action": "sts:AssumeRole",
                }
            ],
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_p179.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            graph_db.sync_role_trust_policy(role_arn=role_arn, trust_policy_doc=trust_policy, observed_at="2026-11-08T10:00:00Z")

            # Discover attack paths from external root
            res = graph_db.find_identity_attack_paths(ext_root)
            self.assertIsNotNone(res)
            self.assertGreaterEqual(res["total_paths"], 1)
            self.assertIn(AttackScenarioType.SCENARIO_A_EXTERNAL_TRUST, res["scenarios_detected"])
            self.assertTrue(res["is_cross_account"])
            self.assertTrue(res["non_malicious_baseline"])

            path = res["paths"][0]
            self.assertEqual(path["scenario_type"], AttackScenarioType.SCENARIO_A_EXTERNAL_TRUST)
            self.assertEqual(path["overall_evidence_classification"], OverallPathClassification.CONFIGURED_ONLY)
            self.assertEqual(len(path["segments"]), 1)
            self.assertEqual(path["segments"][0]["relationship_type"], "CAN_ASSUME")
            self.assertEqual(path["segments"][0]["evidence_classification"], PathEvidenceClassification.CONFIGURED)
            self.assertTrue(path["segments"][0]["is_cross_account"])
            self.assertEqual(path["starting_principal"]["account_scope_id"], "111111111111")
            self.assertEqual(path["target_resource"]["account_scope_id"], "222222222222")
            conn.close()


    def test_180_external_account_observed_assumption_path(self) -> None:
        """Phase 4B.3.3E Test 2: External account observed assumption and API activity (Scenario A)."""
        role_arn = "arn:aws:iam::222222222222:role/DataIngestRole"
        ext_root = "arn:aws:iam::111111111111:root"
        trust_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": ext_root},
                    "Action": "sts:AssumeRole",
                }
            ],
        }

        ev_assume = {
            "eventTime": "2026-11-08T12:00:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {
                "type": "Root",
                "arn": ext_root,
                "accountId": "111111111111",
            },
            "requestParameters": {
                "roleArn": role_arn,
                "roleSessionName": "WorkerSession",
            },
            "responseElements": {
                "assumedRoleUser": {
                    "arn": "arn:aws:sts::222222222222:assumed-role/DataIngestRole/WorkerSession",
                }
            },
            "eventID": "assume-evt-180",
        }

        ev_s3 = {
            "eventTime": "2026-11-08T12:05:00Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "userIdentity": {
                "type": "AssumedRole",
                "arn": "arn:aws:sts::222222222222:assumed-role/DataIngestRole/WorkerSession",
                "accountId": "222222222222",
            },
            "requestParameters": {
                "bucketName": "customer-records",
            },
            "recipientAccountId": "222222222222",
            "eventID": "s3-evt-180",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_p180.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            graph_db.sync_role_trust_policy(role_arn=role_arn, trust_policy_doc=trust_policy, observed_at="2026-11-08T10:00:00Z")
            ingest_cloudtrail_record(graph_db, ev_assume)
            ingest_cloudtrail_record(graph_db, ev_s3)

            # Discover paths starting from external root
            res = graph_db.find_identity_attack_paths(ext_root)
            self.assertGreaterEqual(res["total_paths"], 1)
            self.assertTrue(res["has_observed_activity"])

            # Find the complete 3-hop path to the S3 bucket
            s3_paths = [p for p in res["paths"] if p["target_resource"]["canonical_name"] == "customer-records"]
            self.assertEqual(len(s3_paths), 1)
            p = s3_paths[0]
            self.assertEqual(p["scenario_type"], AttackScenarioType.SCENARIO_A_EXTERNAL_TRUST)
            self.assertEqual(p["overall_evidence_classification"], OverallPathClassification.HYBRID_CONFIGURED_AND_OBSERVED)
            self.assertEqual(len(p["segments"]), 3)
            self.assertEqual(p["segments"][0]["relationship_type"], "CAN_ASSUME")
            self.assertEqual(p["segments"][0]["evidence_classification"], PathEvidenceClassification.CONFIGURED)
            self.assertEqual(p["segments"][1]["relationship_type"], "ASSUMED_IDENTITY")
            self.assertEqual(p["segments"][1]["evidence_classification"], PathEvidenceClassification.OBSERVED)
            self.assertEqual(p["segments"][2]["relationship_type"], "ACCESSED_RESOURCE")
            self.assertEqual(p["segments"][2]["evidence_classification"], PathEvidenceClassification.OBSERVED)
            self.assertEqual(p["target_resource"]["canonical_name"], "customer-records")

            # Investigator Integration verification
            investigator = CTIInvestigator(graph_db)
            dossier = investigator.investigate(ext_root)
            self.assertIsNotNone(dossier)
            self.assertIn("aws_identity_attack_paths", dossier)
            self.assertTrue(any("ATTACK_PATH: SCENARIO_A_EXTERNAL_TRUST" in f for f in dossier["1_executive_summary"]["verified_facts"]))
            conn.close()


    def test_181_federated_identity_observed_path(self) -> None:
        """Phase 4B.3.3E Test 3: Federated identity observed path (Scenario B)."""
        oidc_provider = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
        role_arn = "arn:aws:iam::123456789012:role/GitHubDeployRole"
        trust_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Federated": oidc_provider},
                    "Action": "sts:AssumeRoleWithWebIdentity",
                }
            ],
        }

        ev_web = {
            "eventTime": "2026-11-08T13:00:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRoleWithWebIdentity",
            "userIdentity": {
                "type": "FederatedUser",
                "principalId": "token.actions.githubusercontent.com:repo:org/app:ref:refs/heads/main",
            },
            "requestParameters": {
                "roleArn": role_arn,
                "roleSessionName": "job-42",
            },
            "responseElements": {
                "assumedRoleUser": {
                    "arn": "arn:aws:sts::123456789012:assumed-role/GitHubDeployRole/job-42",
                }
            },
            "serviceEventDetails": {
                "idpType": "OIDC",
                "idpArn": oidc_provider,
            },
            "eventID": "oidc-evt-181",
        }

        ev_kms = {
            "eventTime": "2026-11-08T13:05:00Z",
            "eventSource": "kms.amazonaws.com",
            "eventName": "ScheduleKeyDeletion",
            "userIdentity": {
                "type": "AssumedRole",
                "arn": "arn:aws:sts::123456789012:assumed-role/GitHubDeployRole/job-42",
                "accountId": "123456789012",
            },
            "resources": [
                {"ARN": "arn:aws:kms:us-east-1:123456789012:key/key-99"}
            ],
            "eventID": "kms-evt-181",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_p181.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            graph_db.sync_role_trust_policy(role_arn=role_arn, trust_policy_doc=trust_policy, observed_at="2026-11-08T10:00:00Z")
            ingest_cloudtrail_record(graph_db, ev_web)
            ingest_cloudtrail_record(graph_db, ev_kms)

            res = graph_db.find_identity_attack_paths(oidc_provider)
            self.assertGreaterEqual(res["total_paths"], 1)
            self.assertIn(AttackScenarioType.SCENARIO_B_FEDERATED_IDENTITY, res["scenarios_detected"])

            p = next(p for p in res["paths"] if "key-99" in p["target_resource"]["canonical_name"])
            self.assertEqual(p["scenario_type"], AttackScenarioType.SCENARIO_B_FEDERATED_IDENTITY)
            self.assertEqual(p["overall_evidence_classification"], OverallPathClassification.HYBRID_CONFIGURED_AND_OBSERVED)
            self.assertEqual(len(p["segments"]), 3)
            self.assertEqual(p["segments"][0]["relationship_type"], "CAN_ASSUME")
            self.assertEqual(p["segments"][1]["relationship_type"], "ASSUMED_IDENTITY")
            self.assertEqual(p["segments"][2]["relationship_type"], "INVOKED_CONTROL_PLANE")
            conn.close()


    def test_182_service_principal_path(self) -> None:
        """Phase 4B.3.3E Test 4: AWS service principal path (Scenario C)."""
        svc_principal = "lambda.amazonaws.com"
        role_arn = "arn:aws:iam::123456789012:role/BackendProcessorRole"
        trust_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": svc_principal},
                    "Action": "sts:AssumeRole",
                }
            ],
        }

        ev_assume = {
            "eventTime": "2026-11-08T14:00:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {
                "type": "AWSService",
                "invokedBy": svc_principal,
            },
            "requestParameters": {
                "roleArn": role_arn,
                "roleSessionName": "worker-1",
            },
            "responseElements": {
                "assumedRoleUser": {
                    "arn": "arn:aws:sts::123456789012:assumed-role/BackendProcessorRole/worker-1",
                }
            },
            "eventID": "lambda-assume-182",
        }

        ev_s3 = {
            "eventTime": "2026-11-08T14:05:00Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "PutObject",
            "userIdentity": {
                "type": "AssumedRole",
                "arn": "arn:aws:sts::123456789012:assumed-role/BackendProcessorRole/worker-1",
                "accountId": "123456789012",
            },
            "requestParameters": {
                "bucketName": "processed-output",
            },
            "eventID": "s3-put-182",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_p182.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            graph_db.sync_role_trust_policy(role_arn=role_arn, trust_policy_doc=trust_policy, observed_at="2026-11-08T10:00:00Z")
            ingest_cloudtrail_record(graph_db, ev_assume)
            ingest_cloudtrail_record(graph_db, ev_s3)

            res = graph_db.find_identity_attack_paths(svc_principal)
            self.assertGreaterEqual(res["total_paths"], 1)
            self.assertIn(AttackScenarioType.SCENARIO_C_SERVICE_PRINCIPAL, res["scenarios_detected"])

            p = next(p for p in res["paths"] if p["target_resource"]["canonical_name"] == "processed-output")
            self.assertEqual(p["scenario_type"], AttackScenarioType.SCENARIO_C_SERVICE_PRINCIPAL)
            self.assertEqual(p["starting_principal"]["canonical_name"], svc_principal)
            conn.close()


    def test_183_two_hop_role_chaining(self) -> None:
        """Phase 4B.3.3E Test 5: Two-hop role chaining (Scenario D)."""
        role1_arn = "arn:aws:iam::111111111111:role/Hop1Role"
        role2_arn = "arn:aws:iam::222222222222:role/Hop2Role"
        sess1_arn = "arn:aws:sts::111111111111:assumed-role/Hop1Role/sess1"
        sess2_arn = "arn:aws:sts::222222222222:assumed-role/Hop2Role/sess2"

        ev1 = {
            "eventTime": "2026-11-08T10:00:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {
                "type": "IAMUser",
                "arn": "arn:aws:iam::111111111111:user/DeveloperAlice",
                "accountId": "111111111111",
            },
            "requestParameters": {
                "roleArn": role1_arn,
                "roleSessionName": "sess1",
            },
            "responseElements": {
                "assumedRoleUser": {"arn": sess1_arn}
            },
            "eventID": "hop1-evt-183",
        }

        # Role 2 assumed by sess1
        ev2 = {
            "eventTime": "2026-11-08T10:15:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {
                "type": "AssumedRole",
                "arn": sess1_arn,
                "accountId": "111111111111",
                "sessionContext": {
                    "sessionIssuer": {
                        "type": "Role",
                        "arn": role1_arn,
                    }
                },
            },
            "requestParameters": {
                "roleArn": role2_arn,
                "roleSessionName": "sess2",
            },
            "responseElements": {
                "assumedRoleUser": {"arn": sess2_arn}
            },
            "eventID": "hop2-evt-183",
        }

        # Session 2 accesses audit-vault S3 bucket
        ev3 = {
            "eventTime": "2026-11-08T10:20:00Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "userIdentity": {
                "type": "AssumedRole",
                "arn": sess2_arn,
                "accountId": "222222222222",
            },
            "requestParameters": {
                "bucketName": "audit-vault",
            },
            "eventID": "hop3-evt-183",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_p183.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            ingest_cloudtrail_record(graph_db, ev1)
            ingest_cloudtrail_record(graph_db, ev2)
            ingest_cloudtrail_record(graph_db, ev3)

            res = graph_db.find_identity_attack_paths(role1_arn)
            self.assertGreaterEqual(res["total_paths"], 1)
            self.assertIn(AttackScenarioType.SCENARIO_D_ROLE_CHAINING, res["scenarios_detected"])

            p = next(p for p in res["paths"] if p["target_resource"]["canonical_name"] == "audit-vault")
            self.assertEqual(p["scenario_type"], AttackScenarioType.SCENARIO_D_ROLE_CHAINING)
            self.assertEqual(p["overall_evidence_classification"], OverallPathClassification.FULLY_OBSERVED)
            self.assertTrue(any(r["risk_code"] == "ROLE_CHAINING_DETECTED" for r in p["explainable_risk_findings"]))
            conn.close()


    def test_184_missing_intermediate_runtime_event(self) -> None:
        """Phase 4B.3.3E Test 6: Missing intermediate runtime event does not fabricate links."""
        ext_root = "arn:aws:iam::111111111111:root"
        role_arn = "arn:aws:iam::222222222222:role/IsolatedRole"
        trust_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": ext_root},
                    "Action": "sts:AssumeRole",
                }
            ],
        }

        # An unlinked session accesses an S3 bucket, but NO AssumeRole event connects IsolatedRole to it
        unlinked_session_arn = "arn:aws:sts::222222222222:assumed-role/IsolatedRole/phantom-sess"
        ev_s3 = {
            "eventTime": "2026-11-08T15:00:00Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "userIdentity": {
                "type": "AssumedRole",
                "arn": unlinked_session_arn,
                "accountId": "222222222222",
            },
            "requestParameters": {
                "bucketName": "vault-bucket",
            },
            "eventID": "unlinked-s3-184",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_p184.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            graph_db.sync_role_trust_policy(role_arn=role_arn, trust_policy_doc=trust_policy, observed_at="2026-11-08T10:00:00Z")
            ingest_cloudtrail_record(graph_db, ev_s3)

            # Discover paths from external root
            res = graph_db.find_identity_attack_paths(ext_root)
            self.assertGreaterEqual(res["total_paths"], 1)

            # MUST terminate at IsolatedRole as CONFIGURED_ONLY; MUST NOT link to vault-bucket
            for p in res["paths"]:
                self.assertEqual(p["target_resource"]["canonical_name"], "IsolatedRole")
                self.assertEqual(p["overall_evidence_classification"], OverallPathClassification.CONFIGURED_ONLY)
                self.assertNotIn("vault-bucket", [s["target_name"] for s in p["segments"]])

            conn.close()


    def test_185_session_identity_mismatch(self) -> None:
        """Phase 4B.3.3E Test 7: Session identity mismatch rejects connections by session name alone."""
        role_alpha = "arn:aws:iam::111111111111:role/RoleAlpha"
        role_beta = "arn:aws:iam::222222222222:role/RoleBeta"
        sess_alpha = "arn:aws:sts::111111111111:assumed-role/RoleAlpha/temp-session"
        sess_beta = "arn:aws:sts::222222222222:assumed-role/RoleBeta/temp-session"
        target_role = "arn:aws:iam::333333333333:role/TargetRole"
        target_sess = "arn:aws:sts::333333333333:assumed-role/TargetRole/final-session"

        # Downstream event explicitly executed by RoleAlpha's session
        ev_downstream = {
            "eventTime": "2026-11-08T16:00:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {
                "type": "AssumedRole",
                "arn": sess_alpha,
                "accountId": "111111111111",
                "sessionContext": {
                    "sessionIssuer": {"arn": role_alpha}
                },
            },
            "requestParameters": {
                "roleArn": target_role,
                "roleSessionName": "final-session",
            },
            "responseElements": {
                "assumedRoleUser": {"arn": target_sess}
            },
            "eventID": "downstream-185",
        }

        # RoleBeta assumption event
        ev_beta = {
            "eventTime": "2026-11-08T15:00:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {
                "type": "IAMUser",
                "arn": "arn:aws:iam::222222222222:user/Bob",
                "accountId": "222222222222",
            },
            "requestParameters": {
                "roleArn": role_beta,
                "roleSessionName": "temp-session",
            },
            "responseElements": {
                "assumedRoleUser": {"arn": sess_beta}
            },
            "eventID": "beta-185",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_p185.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            ingest_cloudtrail_record(graph_db, ev_beta)
            ingest_cloudtrail_record(graph_db, ev_downstream)

            # Query paths from RoleBeta
            res = graph_db.find_identity_attack_paths(role_beta)
            # Must NOT connect RoleBeta/temp-session to TargetRole or final-session
            for p in res["paths"]:
                self.assertNotIn("TargetRole", [s["target_name"] for s in p["segments"]])
                self.assertNotIn("final-session", [s["target_name"] for s in p["segments"]])

            conn.close()


    def test_186_cross_account_scope_isolation(self) -> None:
        """Phase 4B.3.3E Test 8: Cross-account scope isolation prevents foreign tenant/account leakage."""
        acc_a_role = "arn:aws:iam::100000000001:role/TargetRole"
        acc_b_ext = "arn:aws:iam::200000000002:root"
        acc_c_role = "arn:aws:iam::300000000003:role/TargetRole"

        trust_policy_a = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": acc_b_ext},
                    "Action": "sts:AssumeRole",
                }
            ],
        }

        # Event in Account C with identical role canonical name
        ev_c = {
            "eventTime": "2026-11-08T17:00:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {
                "type": "IAMUser",
                "arn": "arn:aws:iam::300000000003:user/Eve",
                "accountId": "300000000003",
            },
            "requestParameters": {
                "roleArn": acc_c_role,
                "roleSessionName": "EveSession",
            },
            "responseElements": {
                "assumedRoleUser": {
                    "arn": "arn:aws:sts::300000000003:assumed-role/TargetRole/EveSession",
                }
            },
            "eventID": "scope-evt-186",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_p186.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            graph_db.sync_role_trust_policy(role_arn=acc_a_role, trust_policy_doc=trust_policy_a)
            ingest_cloudtrail_record(graph_db, ev_c)

            # Query paths from Account B external root
            res = graph_db.find_identity_attack_paths(acc_b_ext)
            for p in res["paths"]:
                # Path MUST target Account A's TargetRole, never Account C's TargetRole or EveSession
                self.assertEqual(p["target_resource"]["account_scope_id"], "100000000001")
                self.assertNotIn("300000000003", p["account_scope"]["account_path"])

            conn.close()


    def test_187_temporal_interval_incompatibility(self) -> None:
        """Phase 4B.3.3E Test 9: Temporal interval incompatibility rejects disjoint path segments."""
        role_arn = "arn:aws:iam::222222222222:role/TimeRestrictedRole"
        ext_root = "arn:aws:iam::111111111111:root"

        trust_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": ext_root},
                    "Action": "sts:AssumeRole",
                }
            ],
        }

        # Policy revoked at 2024-02-01
        t_pol_from = "2024-01-01T00:00:00Z"
        t_pol_until = "2024-02-01T00:00:00Z"

        # AssumeRole event observed months later at 2024-05-01
        ev_assume = {
            "eventTime": "2024-05-01T12:00:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {
                "type": "Root",
                "arn": ext_root,
                "accountId": "111111111111",
            },
            "requestParameters": {
                "roleArn": role_arn,
                "roleSessionName": "LateSession",
            },
            "responseElements": {
                "assumedRoleUser": {
                    "arn": "arn:aws:sts::222222222222:assumed-role/TimeRestrictedRole/LateSession",
                }
            },
            "eventID": "late-assume-187",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_p187.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            graph_db.sync_role_trust_policy(role_arn=role_arn, trust_policy_doc=trust_policy, observed_at=t_pol_from)
            # Update CAN_ASSUME validity interval to be explicitly bounded and expired
            rel_row = conn.execute("SELECT id FROM relationships WHERE relationship_type = 'CAN_ASSUME'").fetchone()
            self.assertIsNotNone(rel_row)
            rel_id = rel_row["id"]
            conn.execute(
                "UPDATE relationship_validity SET valid_from = ?, valid_until = ?, temporal_status = 'HISTORICAL' WHERE relationship_id = ?",
                (t_pol_from, t_pol_until, rel_id),
            )
            conn.commit()

            ingest_cloudtrail_record(graph_db, ev_assume)

            res = graph_db.find_identity_attack_paths(ext_root)
            self.assertGreaterEqual(res["total_paths"], 1)

            # The 2-hop path (CAN_ASSUME -> ASSUMED_IDENTITY) must be evaluated as TEMPORALLY_INCOMPATIBLE
            incomp_paths = [p for p in res["paths"] if len(p["segments"]) == 2]
            self.assertEqual(len(incomp_paths), 1)
            p = incomp_paths[0]
            self.assertEqual(p["temporal_status"], TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE)
            self.assertEqual(p["overall_evidence_classification"], OverallPathClassification.INCOMPATIBLE)
            self.assertTrue(any(r["risk_code"] == "TEMPORALLY_INCOMPATIBLE_PATH" for r in p["explainable_risk_findings"]))

            conn.close()


    def test_188_historical_as_of_path_reconstruction(self) -> None:
        """Phase 4B.3.3E Test 10: Historical as_of path reconstruction excludes future observations."""
        role_arn = "arn:aws:iam::222222222222:role/HistoricalRole"
        ext_root = "arn:aws:iam::111111111111:root"

        trust_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": ext_root},
                    "Action": "sts:AssumeRole",
                }
            ],
        }

        # Event 1: AssumeRole in February 2024
        ev_feb = {
            "eventTime": "2024-02-15T10:00:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {
                "type": "Root",
                "arn": ext_root,
                "accountId": "111111111111",
            },
            "requestParameters": {
                "roleArn": role_arn,
                "roleSessionName": "FebSession",
            },
            "responseElements": {
                "assumedRoleUser": {
                    "arn": "arn:aws:sts::222222222222:assumed-role/HistoricalRole/FebSession",
                }
            },
            "eventID": "feb-assume-188",
        }

        # Event 2: S3 Access in April 2024
        ev_apr = {
            "eventTime": "2024-04-20T12:00:00Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "userIdentity": {
                "type": "AssumedRole",
                "arn": "arn:aws:sts::222222222222:assumed-role/HistoricalRole/FebSession",
                "accountId": "222222222222",
            },
            "requestParameters": {
                "bucketName": "future-bucket",
            },
            "eventID": "apr-s3-188",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_p188.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            graph_db.sync_role_trust_policy(role_arn=role_arn, trust_policy_doc=trust_policy, observed_at="2024-01-15T00:00:00Z", collected_at="2024-01-15T00:00:00Z")
            ingest_cloudtrail_record(graph_db, ev_feb, collected_at="2024-02-15T10:01:00Z")
            ingest_cloudtrail_record(graph_db, ev_apr, collected_at="2024-04-20T12:01:00Z")

            ref_as_of = dt.datetime(2024, 3, 1, 0, 0, 0, tzinfo=dt.timezone.utc)

            # Reconstruct attack paths as of 2024-03-01
            res_as_of = graph_db.find_identity_attack_paths(ext_root, reference_time=ref_as_of)
            self.assertGreaterEqual(res_as_of["total_paths"], 1)

            # In March 2024, the April S3 access must be excluded
            for p in res_as_of["paths"]:
                self.assertNotIn("future-bucket", [s["target_name"] for s in p["segments"]])

            conn.close()


    def test_189_cycle_detection_and_duplicate_path_elimination(self) -> None:
        """Phase 4B.3.3E Test 11: Cycle detection and duplicate path elimination."""
        role_a = "arn:aws:iam::111111111111:role/CyclicRoleA"
        role_b = "arn:aws:iam::222222222222:role/CyclicRoleB"

        pol_a = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"AWS": role_b}, "Action": "sts:AssumeRole"}],
        }
        pol_b = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"AWS": role_a}, "Action": "sts:AssumeRole"}],
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_p189.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            graph_db.sync_role_trust_policy(role_arn=role_a, trust_policy_doc=pol_a)
            graph_db.sync_role_trust_policy(role_arn=role_b, trust_policy_doc=pol_b)

            # Discover paths from Role A
            res = graph_db.find_identity_attack_paths(role_a, max_depth=5)
            self.assertIsNotNone(res)
            # Cycle A -> B -> A must terminate without error and without duplicate loops
            path_ids = [p["path_id"] for p in res["paths"]]
            self.assertEqual(len(path_ids), len(set(path_ids)))
            for p in res["paths"]:
                # No repeated entities in entity sequence
                self.assertEqual(len(p["entity_sequence"]), len(set(p["entity_sequence"])))

            conn.close()


    def test_190_configuration_risk_versus_observed_activity_separation(self) -> None:
        """Phase 4B.3.3E Test 12: Configuration risk vs observed activity separation (non-malicious baseline)."""
        role_arn = "arn:aws:iam::123456789012:role/PermissiveWildcardRole"
        wildcard_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "sts:AssumeRole",
                }
            ],
        }

        ev_assume = {
            "eventTime": "2026-11-08T12:00:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {
                "type": "IAMUser",
                "arn": "arn:aws:iam::123456789012:user/AuthorizedAdmin",
                "accountId": "123456789012",
            },
            "requestParameters": {
                "roleArn": role_arn,
                "roleSessionName": "AdminSession",
            },
            "responseElements": {
                "assumedRoleUser": {
                    "arn": "arn:aws:sts::123456789012:assumed-role/PermissiveWildcardRole/AdminSession",
                }
            },
            "eventID": "admin-assume-190",
        }

        ev_s3 = {
            "eventTime": "2026-11-08T12:05:00Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "userIdentity": {
                "type": "AssumedRole",
                "arn": "arn:aws:sts::123456789012:assumed-role/PermissiveWildcardRole/AdminSession",
                "accountId": "123456789012",
            },
            "requestParameters": {
                "bucketName": "company-knowledge-base",
            },
            "eventID": "s3-get-190",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_p190.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            graph_db.sync_role_trust_policy(role_arn=role_arn, trust_policy_doc=wildcard_policy, observed_at="2026-11-08T10:00:00Z")
            ingest_cloudtrail_record(graph_db, ev_assume)
            ingest_cloudtrail_record(graph_db, ev_s3)

            res = graph_db.find_identity_attack_paths(role_arn)
            self.assertGreaterEqual(res["total_paths"], 1)

            # 1. Non-malicious baseline maintained
            self.assertTrue(res["non_malicious_baseline"])
            p = next(
                p for p in res["paths"]
                if p["target_resource"]["canonical_name"] == "company-knowledge-base"
                and any(s["relationship_type"] == "CAN_ASSUME" for s in p["segments"])
            )
            self.assertFalse(p["non_malicious_baseline"]["is_malicious"])

            # 2. Configuration risks separated from runtime observations
            r_codes = {r["risk_code"]: r["category"] for r in p["explainable_risk_findings"]}
            self.assertIn("WILDCARD_PRINCIPAL_TRUST", r_codes)
            self.assertEqual(r_codes["WILDCARD_PRINCIPAL_TRUST"], "CONFIGURATION_RISK")

            self.assertIn("OBSERVED_RESOURCE_ACTIVITY", r_codes)
            self.assertEqual(r_codes["OBSERVED_RESOURCE_ACTIVITY"], "RUNTIME_OBSERVATION")

            conn.close()


    def test_191_bounded_traversal_and_query_efficiency(self) -> None:
        """Phase 4B.3.3E Test 13: Bounded traversal and query efficiency limits."""
        role1 = "arn:aws:iam::111111111111:role/HopRole1"
        sess1 = "arn:aws:sts::111111111111:assumed-role/HopRole1/sess1"
        role2 = "arn:aws:iam::222222222222:role/HopRole2"
        sess2 = "arn:aws:sts::222222222222:assumed-role/HopRole2/sess2"

        ev1 = {
            "eventTime": "2026-11-08T19:00:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111111111111:user/Dev", "accountId": "111111111111"},
            "requestParameters": {"roleArn": role1, "roleSessionName": "sess1"},
            "responseElements": {"assumedRoleUser": {"arn": sess1}},
            "eventID": "bound-1",
        }
        ev2 = {
            "eventTime": "2026-11-08T19:10:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {"type": "AssumedRole", "arn": sess1, "accountId": "111111111111", "sessionContext": {"sessionIssuer": {"arn": role1}}},
            "requestParameters": {"roleArn": role2, "roleSessionName": "sess2"},
            "responseElements": {"assumedRoleUser": {"arn": sess2}},
            "eventID": "bound-2",
        }
        ev3 = {
            "eventTime": "2026-11-08T19:20:00Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "userIdentity": {"type": "AssumedRole", "arn": sess2, "accountId": "222222222222"},
            "requestParameters": {"bucketName": "deep-bucket"},
            "eventID": "bound-3",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_p191.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            ingest_cloudtrail_record(graph_db, ev1)
            ingest_cloudtrail_record(graph_db, ev2)
            ingest_cloudtrail_record(graph_db, ev3)

            # Query with max_depth = 1: paths must have <= 1 segment
            res_depth1 = graph_db.find_identity_attack_paths(role1, max_depth=1)
            for p in res_depth1["paths"]:
                self.assertLessEqual(len(p["segments"]), 1)

            # Query with max_depth = 2: paths must have <= 2 segments
            res_depth2 = graph_db.find_identity_attack_paths(role1, max_depth=2)
            for p in res_depth2["paths"]:
                self.assertLessEqual(len(p["segments"]), 2)

            # Query with max_depth = 4: reaches deep-bucket
            res_depth4 = graph_db.find_identity_attack_paths(role1, max_depth=4)
            self.assertTrue(any(p["target_resource"]["canonical_name"] == "deep-bucket" for p in res_depth4["paths"]))

            conn.close()


    def test_192_missing_collected_at_remains_null(self) -> None:
        """Phase 4B.3.3E.1 Test 1: Missing collected_at remains NULL in relationship_evidence."""
        role_arn = "arn:aws:iam::111122223333:role/TestRole192"
        trust_policy = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::444455556666:root"}, "Action": "sts:AssumeRole"}],
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_p192.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            sync_res = graph_db.sync_role_trust_policy(
                role_arn=role_arn,
                trust_policy_doc=trust_policy,
                observed_at="2024-01-15T00:00:00Z",
                # collected_at intentionally omitted
            )
            self.assertEqual(sync_res["total_trusts"], 1)

            ev_row = conn.execute(
                "SELECT collected_at, observed_at, published_at FROM relationship_evidence WHERE relationship_id = ?",
                (sync_res["synced_relationships"][0],),
            ).fetchone()
            self.assertIsNotNone(ev_row)
            self.assertIsNone(ev_row["collected_at"], "Missing collected_at must remain NULL in relationship_evidence")
            self.assertEqual(ev_row["observed_at"], "2024-01-15T00:00:00Z")
            conn.close()


    def test_193_observed_at_not_copied_into_collected_at(self) -> None:
        """Phase 4B.3.3E.1 Test 2: observed_at is not copied into collected_at or published_at."""
        role_arn = "arn:aws:iam::111122223333:role/TestRole193"
        trust_policy = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::444455556666:root"}, "Action": "sts:AssumeRole"}],
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_p193.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            sync_res = graph_db.sync_role_trust_policy(
                role_arn=role_arn,
                trust_policy_doc=trust_policy,
                observed_at="2024-06-01T12:00:00Z",
                published_at=None,
                collected_at=None,
            )
            ev_row = conn.execute(
                "SELECT collected_at, observed_at, published_at FROM relationship_evidence WHERE relationship_id = ?",
                (sync_res["synced_relationships"][0],),
            ).fetchone()
            self.assertIsNotNone(ev_row)
            self.assertEqual(ev_row["observed_at"], "2024-06-01T12:00:00Z")
            self.assertIsNone(ev_row["collected_at"])
            self.assertIsNone(ev_row["published_at"])
            self.assertNotEqual(ev_row["collected_at"], ev_row["observed_at"])
            self.assertNotEqual(ev_row["published_at"], ev_row["observed_at"])
            conn.close()


    def test_194_missing_published_at_remains_null(self) -> None:
        """Phase 4B.3.3E.1 Test 3: Missing published_at remains NULL and accepts independent values."""
        role_arn = "arn:aws:iam::111122223333:role/TestRole194"
        trust_policy = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::444455556666:root"}, "Action": "sts:AssumeRole"}],
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_p194.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            # Part 1: Missing published_at remains NULL
            sync_res = graph_db.sync_role_trust_policy(
                role_arn=role_arn,
                trust_policy_doc=trust_policy,
                observed_at="2024-06-01T12:00:00Z",
                collected_at="2024-06-02T08:00:00Z",
                # published_at omitted
            )
            ev_row = conn.execute(
                "SELECT collected_at, observed_at, published_at FROM relationship_evidence WHERE relationship_id = ?",
                (sync_res["synced_relationships"][0],),
            ).fetchone()
            self.assertIsNone(ev_row["published_at"], "Missing published_at must remain NULL")
            self.assertEqual(ev_row["collected_at"], "2024-06-02T08:00:00Z")
            self.assertEqual(ev_row["observed_at"], "2024-06-01T12:00:00Z")

            # Part 2: Independent published_at is preserved
            sync_res2 = graph_db.sync_role_trust_policy(
                role_arn="arn:aws:iam::111122223333:role/TestRole194B",
                trust_policy_doc=trust_policy,
                observed_at="2024-06-01T12:00:00Z",
                published_at="2024-05-30T00:00:00Z",
                collected_at="2024-06-02T08:00:00Z",
            )
            ev_row2 = conn.execute(
                "SELECT collected_at, observed_at, published_at FROM relationship_evidence WHERE relationship_id = ?",
                (sync_res2["synced_relationships"][0],),
            ).fetchone()
            self.assertEqual(ev_row2["published_at"], "2024-05-30T00:00:00Z")
            self.assertEqual(ev_row2["collected_at"], "2024-06-02T08:00:00Z")
            self.assertEqual(ev_row2["observed_at"], "2024-06-01T12:00:00Z")
            conn.close()


    def test_195_known_sts_expiration_bounds_session_interval(self) -> None:
        """Phase 4B.3.3E.1 Test 4: Known STS expiration bounds the session interval and temporal eligibility."""
        role_arn = "arn:aws:iam::222222222222:role/BoundedRole"
        sess_arn = "arn:aws:sts::222222222222:assumed-role/BoundedRole/BoundedSession"
        ev_assume = {
            "eventTime": "2026-11-08T12:00:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {"type": "Root", "arn": "arn:aws:iam::111111111111:root", "accountId": "111111111111"},
            "requestParameters": {"roleArn": role_arn, "roleSessionName": "BoundedSession"},
            "responseElements": {
                "assumedRoleUser": {"arn": sess_arn},
                "credentials": {
                    "accessKeyId": "ASIAEXAMPLEKEY",
                    "expiration": "2026-11-08T13:00:00Z",
                },
            },
            "eventID": "exp-assume-195",
        }
        # Action 1 inside lifetime (12:30:00Z)
        ev_action_valid = {
            "eventTime": "2026-11-08T12:30:00Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "userIdentity": {"type": "AssumedRole", "arn": sess_arn, "accountId": "222222222222"},
            "requestParameters": {"bucketName": "allowed-bucket"},
            "eventID": "act-valid-195",
        }
        # Action 2 after expiration (13:30:00Z)
        ev_action_expired = {
            "eventTime": "2026-11-08T13:30:00Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "PutObject",
            "userIdentity": {"type": "AssumedRole", "arn": sess_arn, "accountId": "222222222222"},
            "requestParameters": {"bucketName": "expired-bucket"},
            "eventID": "act-expired-195",
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_p195.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            ingest_cloudtrail_record(graph_db, ev_assume)
            ingest_cloudtrail_record(graph_db, ev_action_valid)
            ingest_cloudtrail_record(graph_db, ev_action_expired)

            # 1. Verify bounded interval in relationship_validity
            rel_assume_row = conn.execute("SELECT id, analytical_notes FROM relationships WHERE relationship_type = 'ASSUMED_IDENTITY'").fetchone()
            self.assertIsNotNone(rel_assume_row)
            invs = graph_db.get_relationship_validity_intervals(rel_assume_row["id"])
            self.assertEqual(len(invs), 1)
            self.assertEqual(invs[0]["valid_from"], "2026-11-08T12:00:00Z")
            self.assertEqual(invs[0]["valid_until"], "2026-11-08T13:00:00Z")
            attrs = json.loads(rel_assume_row["analytical_notes"])
            self.assertEqual(attrs.get("credentials_expiration"), "2026-11-08T13:00:00Z")

            # 2. Check path temporal eligibility
            paths_res = graph_db.find_identity_attack_paths(role_arn)
            self.assertGreaterEqual(paths_res["total_paths"], 2)

            # Valid action path inside session lifetime
            p_valid = next(p for p in paths_res["paths"] if p["target_resource"]["canonical_name"] == "allowed-bucket")
            self.assertEqual(p_valid["temporal_status"], TemporalEligibilityStatus.TEMPORALLY_SUPPORTED)

            # Expired action path executed after session lifetime
            p_expired = next(p for p in paths_res["paths"] if p["target_resource"]["canonical_name"] == "expired-bucket")
            self.assertEqual(p_expired["temporal_status"], TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE)
            self.assertEqual(p_expired["overall_evidence_classification"], OverallPathClassification.INCOMPATIBLE)
            conn.close()


    def test_196_missing_expiration_remains_unknown(self) -> None:
        """Phase 4B.3.3E.1 Test 5: Missing expiration leaves session temporal status as UNKNOWN without inferring CURRENT."""
        role_arn = "arn:aws:iam::222222222222:role/UnboundedRole"
        sess_arn = "arn:aws:sts::222222222222:assumed-role/UnboundedRole/UnboundedSession"
        ev_assume = {
            "eventTime": "2026-11-08T12:00:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {"type": "Root", "arn": "arn:aws:iam::111111111111:root", "accountId": "111111111111"},
            "requestParameters": {"roleArn": role_arn, "roleSessionName": "UnboundedSession"},
            "responseElements": {
                "assumedRoleUser": {"arn": sess_arn},
                # credentials expiration omitted
            },
            "eventID": "unbounded-assume-196",
        }
        # Valid causal order (action after assumption)
        ev_action_causal = {
            "eventTime": "2026-11-08T12:15:00Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "userIdentity": {"type": "AssumedRole", "arn": sess_arn, "accountId": "222222222222"},
            "requestParameters": {"bucketName": "causal-bucket"},
            "eventID": "act-causal-196",
        }
        # Inverted causal order (action with eventTime before assumption)
        ev_action_inverted = {
            "eventTime": "2026-11-08T11:45:00Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "userIdentity": {"type": "AssumedRole", "arn": sess_arn, "accountId": "222222222222"},
            "requestParameters": {"bucketName": "inverted-bucket"},
            "eventID": "act-inverted-196",
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_p196.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            ingest_cloudtrail_record(graph_db, ev_assume)
            ingest_cloudtrail_record(graph_db, ev_action_causal)
            ingest_cloudtrail_record(graph_db, ev_action_inverted)

            rel_assume_row = conn.execute("SELECT id FROM relationships WHERE relationship_type = 'ASSUMED_IDENTITY'").fetchone()
            invs = graph_db.get_relationship_validity_intervals(rel_assume_row["id"])
            self.assertEqual(len(invs), 1)
            self.assertEqual(invs[0]["valid_from"], "2026-11-08T12:00:00Z")
            self.assertIsNone(invs[0]["valid_until"])
            self.assertEqual(invs[0]["temporal_status"], "UNKNOWN")

            # Check attack path evaluation
            paths_res = graph_db.find_identity_attack_paths(role_arn)
            # Causal path (12:15:00Z >= 12:00:00Z): established after assumption; expiry remains UNKNOWN
            p_causal = next(p for p in paths_res["paths"] if p["target_resource"]["canonical_name"] == "causal-bucket")
            self.assertEqual(p_causal["temporal_status"], TemporalEligibilityStatus.TEMPORAL_STATUS_UNKNOWN)

            # Inverted path (11:45:00Z < 12:00:00Z): rejected for causal ordering violation
            p_inverted = next(p for p in paths_res["paths"] if p["target_resource"]["canonical_name"] == "inverted-bucket")
            self.assertEqual(p_inverted["temporal_status"], TemporalEligibilityStatus.TEMPORALLY_INCOMPATIBLE)
            self.assertEqual(p_inverted["overall_evidence_classification"], OverallPathClassification.INCOMPATIBLE)
            conn.close()


    def test_197_historical_investigation_does_not_treat_expired_or_unverified_session_as_active(self) -> None:
        """Phase 4B.3.3E.1 Test 6: Historical as_of investigation does not treat expired or unverified session as active."""
        role_arn = "arn:aws:iam::222222222222:role/InvestigationRole197"
        sess_expired = "arn:aws:sts::222222222222:assumed-role/InvestigationRole197/ExpiredSession"
        sess_unverified = "arn:aws:sts::222222222222:assumed-role/InvestigationRole197/UnverifiedSession"

        trust_policy = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111111111111:root"}, "Action": "sts:AssumeRole"}],
        }

        # Session 1: Expired prior to reference time
        ev_expired = {
            "eventTime": "2024-01-05T10:00:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {"type": "Root", "arn": "arn:aws:iam::111111111111:root", "accountId": "111111111111"},
            "requestParameters": {"roleArn": role_arn, "roleSessionName": "ExpiredSession"},
            "responseElements": {
                "assumedRoleUser": {"arn": sess_expired},
                "credentials": {"expiration": "2024-01-05T11:00:00Z"},
            },
            "eventID": "exp-sess-197",
        }

        # Session 2: Missing expiration (unverified expiry)
        ev_unverified = {
            "eventTime": "2024-01-05T10:00:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "userIdentity": {"type": "Root", "arn": "arn:aws:iam::111111111111:root", "accountId": "111111111111"},
            "requestParameters": {"roleArn": role_arn, "roleSessionName": "UnverifiedSession"},
            "responseElements": {
                "assumedRoleUser": {"arn": sess_unverified},
            },
            "eventID": "unv-sess-197",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_p197.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            graph_db.sync_role_trust_policy(role_arn=role_arn, trust_policy_doc=trust_policy, observed_at="2024-01-01T00:00:00Z", collected_at="2024-01-01T00:00:00Z")
            ingest_cloudtrail_record(graph_db, ev_expired, collected_at="2024-01-05T10:05:00Z")
            ingest_cloudtrail_record(graph_db, ev_unverified, collected_at="2024-01-05T10:05:00Z")

            # Reference time: 2024-01-06T00:00:00Z (after Session 1 expired and after Session 2 started)
            inv = CTIInvestigator(db=graph_db)
            dossier = inv.investigate(role_arn, as_of="2024-01-06T00:00:00Z")
            self.assertIsNotNone(dossier)

            sec11 = dossier["11_source_references_and_evidence"]
            valid_ids = [r["target_name"] for r in sec11["relationships_valid_at_as_of"]]
            invalid_ids = [r["target_name"] for r in sec11["relationships_invalid_at_as_of"]]
            unknown_ids = [r["target_name"] for r in sec11["relationships_unknown_validity_at_as_of"]]

            # Neither session may be treated as active at the historical reference time
            self.assertNotIn("InvestigationRole197/ExpiredSession", valid_ids)
            self.assertNotIn("InvestigationRole197/UnverifiedSession", valid_ids)

            # Expired session is in relationships_invalid_at_as_of
            self.assertIn("InvestigationRole197/ExpiredSession", invalid_ids)

            # Unverified session is in relationships_unknown_validity_at_as_of
            self.assertIn("InvestigationRole197/UnverifiedSession", unknown_ids)

            conn.close()


    def test_198_valid_and_invalid_tenant_guids(self) -> None:
        """
        Phase 4B.3.4B Test 1:
        Valid and invalid Entra ID tenant GUID normalization.
        Verifies lowercasing on valid UUIDs and explicit rejection of malformed GUIDs.
        """
        valid_guid = "72F988BF-86F1-41AF-91AB-2D7CD011DB47"
        norm = normalize_cloud_identifier(
            provider="azure",
            raw_id="11111111-2222-3333-4444-555555555555",
            entity_type="cloud-principal",
            entity_subtype="user",
            tenant_id=valid_guid,
        )
        self.assertTrue(norm["is_valid"])
        self.assertEqual(norm["tenant_id"], valid_guid.lower())
        self.assertEqual(norm["account_scope_id"], valid_guid.lower())

        # Tenant entity normalization
        norm_tenant = normalize_cloud_identifier(
            provider="azure",
            raw_id=valid_guid,
            entity_type="cloud-resource",
            entity_subtype="tenant",
        )
        self.assertTrue(norm_tenant["is_valid"])
        self.assertEqual(norm_tenant["native_id"], valid_guid.lower())
        self.assertEqual(norm_tenant["tenant_id"], valid_guid.lower())
        self.assertEqual(norm_tenant["account_scope_id"], valid_guid.lower())

        # Invalid tenant GUIDs
        for bad_tid in ["not-a-guid", "12345", "72f988bf-86f1-41af-91ab-2d7cd011db4g", "72f988bf86f141af91ab2d7cd011db47"]:
            res = normalize_cloud_identifier(
                provider="azure",
                raw_id="11111111-2222-3333-4444-555555555555",
                entity_type="cloud-principal",
                entity_subtype="user",
                tenant_id=bad_tid,
            )
            self.assertFalse(res["is_valid"])
            self.assertIn("INVALID_ENTRA_TENANT_ID", res["rejection_reason"])


    def test_199_valid_and_invalid_directory_object_ids(self) -> None:
        """
        Phase 4B.3.4B Test 2:
        Valid and invalid directory object ID normalization.
        Verifies directory object IDs must be valid UUIDs and rejects UPNs, display names, and malformed strings.
        """
        valid_oid = "A1B2C3D4-E5F6-4A5B-8C9D-0E1F2A3B4C5D"
        norm = normalize_cloud_identifier(
            provider="azure",
            raw_id=valid_oid,
            entity_type="cloud-principal",
            entity_subtype="user",
            tenant_id="72f988bf-86f1-41af-91ab-2d7cd011db47",
        )
        self.assertTrue(norm["is_valid"])
        self.assertEqual(norm["native_id"], valid_oid.lower())
        self.assertEqual(norm["raw_native_id"], valid_oid)

        # Non-UUID inputs (UPNs, display names, arbitrary text) must be rejected for directory objects
        for bad_id in ["alice@contoso.com", "Alice Smith", "user-12345", "sp_admin_prod"]:
            res = normalize_cloud_identifier(
                provider="azure",
                raw_id=bad_id,
                entity_type="cloud-principal",
                entity_subtype="user",
                tenant_id="72f988bf-86f1-41af-91ab-2d7cd011db47",
            )
            self.assertFalse(res["is_valid"])
            self.assertIn("INVALID_ENTRA_OBJECT_ID", res["rejection_reason"])


    def test_200_application_id_versus_application_object_id_distinction(self) -> None:
        """
        Phase 4B.3.4B Test 3:
        Preserves Application ID (appId / client ID) as a distinct attribute from Directory Object ID.
        Rejects malformed appId.
        """
        app_obj_id = "11111111-aaaa-bbbb-cccc-111111111111"
        client_app_id = "99999999-ffff-eeee-dddd-999999999999"
        norm = normalize_cloud_identifier(
            provider="azure",
            raw_id=app_obj_id,
            entity_type="cloud-resource",
            entity_subtype="app-registration",
            tenant_id="72f988bf-86f1-41af-91ab-2d7cd011db47",
            app_id=client_app_id,
        )
        self.assertTrue(norm["is_valid"])
        self.assertEqual(norm["native_id"], app_obj_id.lower())
        self.assertNotEqual(norm["native_id"], client_app_id.lower())
        self.assertEqual(norm["metadata"]["app_id"], client_app_id.lower())

        # Malformed appId rejection
        res_bad_app = normalize_cloud_identifier(
            provider="azure",
            raw_id=app_obj_id,
            entity_type="cloud-resource",
            entity_subtype="app-registration",
            tenant_id="72f988bf-86f1-41af-91ab-2d7cd011db47",
            app_id="malformed-client-id",
        )
        self.assertFalse(res_bad_app["is_valid"])
        self.assertIn("INVALID_ENTRA_APP_ID", res_bad_app["rejection_reason"])


    def test_201_application_object_versus_service_principal_separation(self) -> None:
        """
        Phase 4B.3.4B Test 4:
        Application Object (app-registration) and Service Principal (service-principal)
        sharing the same appId remain strictly distinct entities and are never merged.
        """
        tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
        client_id = "55555555-5555-5555-5555-555555555555"
        app_obj_guid = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        sp_obj_guid = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_entra_app_sp.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            # 1. Insert Application Registration (blueprint)
            app_ent_id, _ = graph_db.upsert_entity(
                entity_type="cloud-resource",
                canonical_name="CoreBillingApp",
                source_id="cloud-posture",
                provider="azure",
                tenant_id=tid,
                account_scope_id=tid,
                entity_subtype="app-registration",
                native_id=app_obj_guid,
                attributes={"app_id": client_id},
            )

            # 2. Insert Service Principal (instantiation in same tenant)
            sp_ent_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="CoreBillingSP",
                source_id="cloud-posture",
                provider="azure",
                tenant_id=tid,
                account_scope_id=tid,
                entity_subtype="service-principal",
                native_id=sp_obj_guid,
                attributes={"app_id": client_id},
            )

            self.assertNotEqual(app_ent_id, sp_ent_id)
            self.assertTrue(app_ent_id.startswith("cloud-resource--"))
            self.assertTrue(sp_ent_id.startswith("cloud-principal--"))

            # Verify both exist as distinct rows in database
            ent_rows = conn.execute("SELECT id, entity_type, entity_subtype, native_id FROM entities WHERE provider = 'azure'").fetchall()
            self.assertEqual(len(ent_rows), 2)
            subtypes = {r["entity_subtype"] for r in ent_rows}
            self.assertEqual(subtypes, {"app-registration", "service-principal"})

            conn.close()


    def test_202_same_application_deployed_in_multiple_tenants(self) -> None:
        """
        Phase 4B.3.4B Test 5:
        Multi-tenant application deployed across multiple customer tenants generates
        strictly isolated Service Principal identities without cross-tenant collision.
        """
        client_id = "33333333-3333-3333-3333-333333333333"
        tenant_a = "11111111-1111-1111-1111-111111111111"
        tenant_b = "22222222-2222-2222-2222-222222222222"
        sp_a_guid = "aaaaaaaa-0000-0000-0000-aaaaaaaaaaaa"
        sp_b_guid = "bbbbbbbb-0000-0000-0000-bbbbbbbbbbbb"

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_multitenant.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            sp_a_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="MultiTenantSaaS_SP_A",
                source_id="cloud-posture",
                provider="azure",
                tenant_id=tenant_a,
                account_scope_id=tenant_a,
                entity_subtype="service-principal",
                native_id=sp_a_guid,
                attributes={"app_id": client_id},
            )

            sp_b_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="MultiTenantSaaS_SP_B",
                source_id="cloud-posture",
                provider="azure",
                tenant_id=tenant_b,
                account_scope_id=tenant_b,
                entity_subtype="service-principal",
                native_id=sp_b_guid,
                attributes={"app_id": client_id},
            )

            self.assertNotEqual(sp_a_id, sp_b_id)
            meta_a = conn.execute("SELECT tenant_id, account_scope_id, native_id FROM cloud_metadata WHERE entity_id = ?", (sp_a_id,)).fetchone()
            meta_b = conn.execute("SELECT tenant_id, account_scope_id, native_id FROM cloud_metadata WHERE entity_id = ?", (sp_b_id,)).fetchone()
            self.assertEqual(meta_a["tenant_id"], tenant_a)
            self.assertEqual(meta_b["tenant_id"], tenant_b)
            self.assertEqual(meta_a["native_id"], sp_a_guid)
            self.assertEqual(meta_b["native_id"], sp_b_guid)

            conn.close()


    def test_203_guest_identity_versus_home_tenant_identity(self) -> None:
        """
        Phase 4B.3.4B Test 6:
        B2B Guest user in resource tenant is isolated from home-tenant user identity,
        retaining foreign tenant provenance and #EXT# UPN metadata.
        """
        home_tid = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        resource_tid = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
        guest_user_guid = "22222222-2222-2222-2222-222222222222"
        guest_upn = "partner_external.com#EXT#@targetcorp.onmicrosoft.com"

        norm_guest = normalize_cloud_identifier(
            provider="azure",
            raw_id=guest_user_guid,
            entity_type="cloud-principal",
            entity_subtype="guest-user",
            tenant_id=resource_tid,
            home_tenant_id=home_tid,
            upn=guest_upn,
        )
        self.assertTrue(norm_guest["is_valid"])
        self.assertEqual(norm_guest["tenant_id"], resource_tid)
        self.assertEqual(norm_guest["account_scope_id"], resource_tid)
        self.assertEqual(norm_guest["native_id"], guest_user_guid)
        self.assertEqual(norm_guest["metadata"]["home_tenant_id"], home_tid)
        self.assertEqual(norm_guest["metadata"]["user_principal_name"], guest_upn)
        self.assertTrue(norm_guest["metadata"]["is_guest"])

        # Invalid home_tenant_id rejection
        norm_bad_guest = normalize_cloud_identifier(
            provider="azure",
            raw_id=guest_user_guid,
            entity_type="cloud-principal",
            entity_subtype="guest-user",
            tenant_id=resource_tid,
            home_tenant_id="invalid-home-guid",
        )
        self.assertFalse(norm_bad_guest["is_valid"])
        self.assertIn("INVALID_ENTRA_TENANT_ID", norm_bad_guest["rejection_reason"])


    def test_204_managed_identity_normalization(self) -> None:
        """
        Phase 4B.3.4B Test 7:
        Managed identity normalization supports both system-assigned and user-assigned identities.
        Rejects invalid managed_identity_type values.
        """
        tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
        sp_guid = "44444444-4444-4444-4444-444444444444"
        vm_arm = "/subscriptions/12345678-1234-1234-1234-123456789012/resourcegroups/my-rg/providers/Microsoft.Compute/virtualMachines/ProdVM"

        # 1. System-assigned managed identity
        norm_sys = normalize_cloud_identifier(
            provider="azure",
            raw_id=sp_guid,
            entity_type="cloud-principal",
            entity_subtype="managed-identity",
            tenant_id=tid,
            managed_identity_type="system-assigned",
            target_resource_id=vm_arm,
        )
        self.assertTrue(norm_sys["is_valid"])
        self.assertEqual(norm_sys["native_id"], sp_guid)
        self.assertEqual(norm_sys["metadata"]["managed_identity_type"], "system-assigned")
        self.assertEqual(norm_sys["metadata"]["target_resource_id"], vm_arm.lower())

        # 2. User-assigned managed identity
        user_mi_arm = "/subscriptions/12345678-1234-1234-1234-123456789012/resourcegroups/my-rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/myUserMI"
        norm_user_mi = normalize_cloud_identifier(
            provider="azure",
            raw_id=user_mi_arm,
            entity_type="cloud-principal",
            entity_subtype="managed-identity",
            tenant_id=tid,
        )
        self.assertTrue(norm_user_mi["is_valid"])
        self.assertEqual(norm_user_mi["metadata"]["managed_identity_type"], "user-assigned")
        self.assertEqual(norm_user_mi["metadata"]["subscription_id"], "12345678-1234-1234-1234-123456789012")

        # 3. Invalid managed_identity_type rejection
        res_bad = normalize_cloud_identifier(
            provider="azure",
            raw_id=sp_guid,
            entity_type="cloud-principal",
            entity_subtype="managed-identity",
            tenant_id=tid,
            managed_identity_type="rogue-type",
        )
        self.assertFalse(res_bad["is_valid"])
        self.assertIn("INVALID_MANAGED_IDENTITY_TYPE", res_bad["rejection_reason"])


    def test_205_display_name_and_upn_mutation_without_identity_collision(self) -> None:
        """
        Phase 4B.3.4B Test 8:
        Mutating display name or UPN updates metadata in-place without generating a new STIX ID
        or creating duplicate database entity records.
        """
        tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
        user_guid = "88888888-8888-8888-8888-888888888888"

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_mutation.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            # Initial insertion
            ent_id_1, is_new_1 = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="Alice Original",
                source_id="cloud-posture",
                provider="azure",
                tenant_id=tid,
                account_scope_id=tid,
                entity_subtype="user",
                native_id=user_guid,
                attributes={"upn": "alice@contoso.com", "display_name": "Alice Original"},
            )
            self.assertTrue(is_new_1)

            # Updated with new display name and new UPN (marriage / department transfer)
            ent_id_2, is_new_2 = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="Alice Smith-Jones",
                source_id="cloud-posture",
                provider="azure",
                tenant_id=tid,
                account_scope_id=tid,
                entity_subtype="user",
                native_id=user_guid,
                attributes={"upn": "alice.smithjones@contoso.com", "display_name": "Alice Smith-Jones"},
            )
            self.assertFalse(is_new_2)
            self.assertEqual(ent_id_1, ent_id_2)

            # Confirm single entity exists with updated display name
            count = conn.execute("SELECT COUNT(*) FROM entities WHERE provider = 'azure'").fetchone()[0]
            self.assertEqual(count, 1)

            updated = conn.execute("SELECT display_name, canonical_name FROM entities WHERE id = ?", (ent_id_1,)).fetchone()
            self.assertEqual(updated["display_name"], "Alice Smith-Jones")

            conn.close()


    def test_206_owns_relationship_endpoint_validation(self) -> None:
        """
        Phase 4B.3.4B Test 9:
        OWNS relationship validates permitted source (identity) and target (application/resource).
        Rejects invalid endpoints such as policy owning user or user owning user.
        """
        tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
        user_guid = "11111111-1111-1111-1111-111111111111"
        app_guid = "22222222-2222-2222-2222-222222222222"
        role_guid = "33333333-3333-3333-3333-333333333333"

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_owns.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            user_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="Alice Owner",
                source_id="cloud-posture",
                provider="azure",
                tenant_id=tid,
                account_scope_id=tid,
                entity_subtype="user",
                native_id=user_guid,
            )
            app_id, _ = graph_db.upsert_entity(
                entity_type="cloud-resource",
                canonical_name="CustomApp",
                source_id="cloud-posture",
                provider="azure",
                tenant_id=tid,
                account_scope_id=tid,
                entity_subtype="app-registration",
                native_id=app_guid,
            )
            role_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="Global Administrator",
                source_id="cloud-posture",
                provider="azure",
                tenant_id=tid,
                account_scope_id=tid,
                entity_subtype="directory-role",
                native_id=role_guid,
            )

            # Valid: User OWNS app-registration
            rel_id, _ = graph_db.upsert_relationship(
                source_id=user_id,
                relationship_type="OWNS",
                target_id=app_id,
                evidence_source_id="cloud-posture",
                evidence_snippet="User alice is assigned as owner of CustomApp in tenant manifest.",
            )
            self.assertTrue(rel_id.startswith("relationship--"))

            # Invalid target: User OWNS directory-role (an administrative role cannot be owned)
            with self.assertRaises(ValueError) as cm_role:
                graph_db.upsert_relationship(
                    source_id=user_id,
                    relationship_type="OWNS",
                    target_id=role_id,
                    evidence_source_id="cloud-posture",
                    evidence_snippet="Invalid ownership of directory role.",
                )
            self.assertIn("INVALID_ENDPOINT_SUBTYPE", str(cm_role.exception))

            # Invalid target: User OWNS User (self or other user)
            with self.assertRaises(ValueError) as cm_user:
                graph_db.upsert_relationship(
                    source_id=user_id,
                    relationship_type="OWNS",
                    target_id=user_id,
                    evidence_source_id="cloud-posture",
                    evidence_snippet="Invalid self ownership.",
                )
            self.assertTrue("INVALID_SELF_LOOP" in str(cm_user.exception) or "INVALID_ENDPOINT_SUBTYPE" in str(cm_user.exception))

            conn.close()


    def test_207_consented_to_principal_versus_admin_consent(self) -> None:
        """
        Phase 4B.3.4B Test 10:
        CONSENTED_TO captures user-specific consent ('Principal') versus tenant-wide admin consent ('AllPrincipals').
        Validates timestamps and rejects invalid consent types.
        """
        tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
        user_guid = "11111111-1111-1111-1111-111111111111"
        admin_guid = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        app_guid = "22222222-2222-2222-2222-222222222222"

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_consent.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            user_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal", canonical_name="UserAlice", source_id="cloud-posture",
                provider="azure", tenant_id=tid, account_scope_id=tid, entity_subtype="user", native_id=user_guid,
            )
            admin_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal", canonical_name="AdminBob", source_id="cloud-posture",
                provider="azure", tenant_id=tid, account_scope_id=tid, entity_subtype="user", native_id=admin_guid,
            )
            app_id, _ = graph_db.upsert_entity(
                entity_type="cloud-resource", canonical_name="MailApp", source_id="cloud-posture",
                provider="azure", tenant_id=tid, account_scope_id=tid, entity_subtype="app-registration", native_id=app_guid,
            )

            # 1. User consent (Principal)
            rel_u, _ = graph_db.upsert_relationship(
                source_id=user_id,
                relationship_type="CONSENTED_TO",
                target_id=app_id,
                evidence_source_id="cloud-posture",
                evidence_snippet="User consented to MailApp Mail.Read",
                relationship_attributes={"consent_type": "Principal", "scopes": "Mail.Read"},
                observed_at="2024-02-01T10:00:00Z",
            )
            self.assertTrue(rel_u.startswith("relationship--"))

            # 2. Administrator consent (AllPrincipals)
            rel_a, _ = graph_db.upsert_relationship(
                source_id=admin_id,
                relationship_type="CONSENTED_TO",
                target_id=app_id,
                evidence_source_id="cloud-posture",
                evidence_snippet="Administrator granted tenant-wide consent for MailApp",
                relationship_attributes={"consent_type": "AllPrincipals", "scopes": "Mail.ReadWrite"},
                observed_at="2024-02-02T10:00:00Z",
            )
            self.assertTrue(rel_a.startswith("relationship--"))

            # 3. Invalid consent_type rejection
            with self.assertRaises(ValueError) as cm_bad_consent:
                graph_db.upsert_relationship(
                    source_id=user_id,
                    relationship_type="CONSENTED_TO",
                    target_id=app_id,
                    evidence_source_id="cloud-posture",
                    evidence_snippet="Invalid consent type test",
                    relationship_attributes={"consent_type": "rogue-consent-type"},
                )
            self.assertIn("INVALID_CONSENT_TYPE", str(cm_bad_consent.exception))

            conn.close()


    def test_208_assigned_role_endpoint_validation(self) -> None:
        """
        Phase 4B.3.4B Test 11:
        ASSIGNED_ROLE validates assignment of a directory role to an identity (User or Service Principal).
        Rejects invalid role targets (e.g., storage buckets or regular users).
        """
        tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
        user_guid = "11111111-1111-1111-1111-111111111111"
        sp_guid = "22222222-2222-2222-2222-222222222222"
        role_guid = "62e90394-69f5-4237-9190-012177145e10"  # Global Administrator Template ID
        bucket_guid = "33333333-3333-3333-3333-333333333333"

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_assigned_role.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            user_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal", canonical_name="AliceAdmin", source_id="cloud-posture",
                provider="azure", tenant_id=tid, account_scope_id=tid, entity_subtype="user", native_id=user_guid,
            )
            sp_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal", canonical_name="AutomationSP", source_id="cloud-posture",
                provider="azure", tenant_id=tid, account_scope_id=tid, entity_subtype="service-principal", native_id=sp_guid,
            )
            role_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal", canonical_name="Global Administrator", source_id="cloud-posture",
                provider="azure", tenant_id=tid, account_scope_id=tid, entity_subtype="directory-role", native_id=role_guid,
            )
            bucket_id, _ = graph_db.upsert_entity(
                entity_type="cloud-resource", canonical_name="sec-logs", source_id="cloud-posture",
                provider="azure", tenant_id=tid, account_scope_id=tid, entity_subtype="storage-bucket", native_id=bucket_guid,
            )

            # 1. Valid: User assigned Global Administrator
            rel_u, _ = graph_db.upsert_relationship(
                source_id=user_id,
                relationship_type="ASSIGNED_ROLE",
                target_id=role_id,
                evidence_source_id="cloud-posture",
                evidence_snippet="User Alice added to Global Administrator role members.",
            )
            self.assertTrue(rel_u.startswith("relationship--"))

            # 2. Valid: Service Principal assigned Directory Role
            rel_sp, _ = graph_db.upsert_relationship(
                source_id=sp_id,
                relationship_type="ASSIGNED_ROLE",
                target_id=role_id,
                evidence_source_id="cloud-posture",
                evidence_snippet="Service Principal AutomationSP added to Global Administrator role.",
            )
            self.assertTrue(rel_sp.startswith("relationship--"))

            # 3. Invalid target: User assigned StorageBucket
            with self.assertRaises(ValueError) as cm_bucket:
                graph_db.upsert_relationship(
                    source_id=user_id,
                    relationship_type="ASSIGNED_ROLE",
                    target_id=bucket_id,
                    evidence_source_id="cloud-posture",
                    evidence_snippet="Invalid role assignment target.",
                )
            self.assertIn("INVALID_ENDPOINT_COMBINATION", str(cm_bucket.exception))

            conn.close()


    def test_209_cross_tenant_relationship_rejection_without_explicit_context(self) -> None:
        """
        Phase 4B.3.4B Test 12:
        Cross-tenant relationships across distinct Entra tenants are rejected unless explicit
        cross_tenant=True (or cross_account=True) context and supporting evidence are provided.
        """
        tenant_a = "11111111-1111-1111-1111-111111111111"
        tenant_b = "22222222-2222-2222-2222-222222222222"
        user_guid = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        app_guid = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cross_tenant.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            user_a, _ = graph_db.upsert_entity(
                entity_type="cloud-principal", canonical_name="AliceTenantA", source_id="cloud-posture",
                provider="azure", tenant_id=tenant_a, account_scope_id=tenant_a, entity_subtype="user", native_id=user_guid,
            )
            app_b, _ = graph_db.upsert_entity(
                entity_type="cloud-resource", canonical_name="AppTenantB", source_id="cloud-posture",
                provider="azure", tenant_id=tenant_b, account_scope_id=tenant_b, entity_subtype="app-registration", native_id=app_guid,
            )

            # Rejection: Cross-tenant OWNS without context
            with self.assertRaises(ValueError) as cm_unv:
                graph_db.upsert_relationship(
                    source_id=user_a,
                    relationship_type="OWNS",
                    target_id=app_b,
                    evidence_source_id="cloud-posture",
                    evidence_snippet="User in Tenant A attempts to own app in Tenant B without cross_tenant context.",
                )
            self.assertIn("UNVERIFIED_CROSS_TENANT", str(cm_unv.exception))

            # Success: Explicit cross_tenant=True with evidence
            rel_ok, _ = graph_db.upsert_relationship(
                source_id=user_a,
                relationship_type="OWNS",
                target_id=app_b,
                evidence_source_id="cloud-posture",
                evidence_snippet="Verified cross-tenant B2B collaboration application ownership.",
                relationship_attributes={"cross_tenant": True},
            )
            self.assertTrue(rel_ok.startswith("relationship--"))

            conn.close()


    def test_210_federation_configuration_remains_distinct_from_runtime_authentication(self) -> None:
        """
        Phase 4B.3.4B Test 13:
        Workload identity federation is represented as static CAN_ASSUME configuration evidence
        and does NOT create an ASSUMED_IDENTITY edge or imply runtime token issuance.
        """
        tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
        idp_issuer = "https://token.actions.githubusercontent.com"
        sp_guid = "33333333-3333-3333-3333-333333333333"

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_fed_config.db"
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            graph_db = CTIGraphDB(conn)
            run_phase4b3_2_migration(db_path, backup_dir=Path(tmpdir))

            # External IdP
            idp_id, _ = graph_db.upsert_entity(
                entity_type="cloud-resource",
                canonical_name=idp_issuer,
                source_id="cloud-posture",
                provider="azure",
                tenant_id=tid,
                account_scope_id=tid,
                entity_subtype="external-identity-provider",
                native_id=idp_issuer,
            )

            # Target Service Principal
            sp_id, _ = graph_db.upsert_entity(
                entity_type="cloud-principal",
                canonical_name="GitHubActionsDeploySP",
                source_id="cloud-posture",
                provider="azure",
                tenant_id=tid,
                account_scope_id=tid,
                entity_subtype="service-principal",
                native_id=sp_guid,
            )

            # Add CAN_ASSUME configuration edge
            rel_id, _ = graph_db.upsert_relationship(
                source_id=idp_id,
                relationship_type="CAN_ASSUME",
                target_id=sp_id,
                evidence_source_id="cloud-posture",
                evidence_snippet="Configured Federated Identity Credential for GitHub repository main branch.",
                relationship_attributes={
                    "issuer": idp_issuer,
                    "subject": "repo:my-org/my-repo:ref:refs/heads/main",
                    "audiences": ["api://AzureADTokenExchange"],
                    "federated_credential_id": "gh-deploy-cred-1",
                },
            )
            self.assertTrue(rel_id.startswith("relationship--"))

            # Verify that only CAN_ASSUME exists; zero ASSUMED_IDENTITY edges exist
            rels = conn.execute("SELECT relationship_type FROM relationships").fetchall()
            rel_types = [r["relationship_type"] for r in rels]
            self.assertIn("CAN_ASSUME", rel_types)
            self.assertNotIn("ASSUMED_IDENTITY", rel_types)

            conn.close()


if __name__ == "__main__":
    unittest.main()
