#!/usr/bin/env python3
"""
Tests covering:
1. GCP Cloud Audit Log normalization, runtime telemetry, & source IP linking
2. GCP Identity Attack-Path Correlation + Investigator + Detections
3. Kubernetes RBAC, EKS/GKE/AKS Workload Identity bridges, Audit events & escape paths
4. Automatic CloudTrail / Entra / GCP / K8s IP-to-ThreatBook ARTEX/CSAI overlap alerts
5. Database Hygiene (FK audit/repair + KB source registration) & Micro-Batched Streaming Worker
"""

import json
import tempfile
import unittest
from pathlib import Path
from typing import Tuple

import cloud_sentinel
from cti.cloudtrail import ingest_cloudtrail_record
from cti.collectors import summarize_agentic_tool_monitoring
from cti.database import CTIGraphDB, run_phase4b3_2_migration, run_phase4b3_4_migration
from cti.detections import compile_detections
from cti.ecosystem import detect_payload_format, ingest_payload
from cti.entra_telemetry import ingest_entra_audit_log, ingest_entra_signin_log
from cti.gcp_attack_path import find_gcp_identity_attack_paths
from cti.gcp_audit import get_gcp_runtime_telemetry, ingest_gcp_audit_log
from cti.gcp_iam import sync_gcp_iam_policy
from cti.hygiene import (
    CloudSentinelIngestionWorker,
    NDJSONArchiveSink,
    audit_database_hygiene,
    repair_database_hygiene,
)
from cti.investigator import CTIInvestigator
from cti.knowledge_base import seed_doctrinal_knowledge_base
from cti.kubernetes import find_k8s_attack_paths, ingest_k8s_audit_event


def _new_db(tmp_dir: str, name: str = "test.db") -> Tuple[cloud_sentinel.ThreatIntelDB, CTIGraphDB, Path]:
    db_path = Path(tmp_dir) / name
    tdb = cloud_sentinel.ThreatIntelDB(db_path=db_path)
    gdb = CTIGraphDB(tdb.conn)
    tdb.conn.close()
    run_phase4b3_2_migration(db_path, backup_dir=Path(tmp_dir) / "backups")
    run_phase4b3_4_migration(db_path, backup_dir=Path(tmp_dir) / "backups")
    tdb = cloud_sentinel.ThreatIntelDB(db_path=db_path)
    gdb = CTIGraphDB(tdb.conn)
    gdb.register_source("aws-cloudtrail", "AWS CloudTrail", admiralty_reliability="A", source_type="telemetry")
    gdb.register_source("entra-signin", "Entra SignIn", admiralty_reliability="A", source_type="telemetry")
    gdb.register_source("entra-audit", "Entra Audit", admiralty_reliability="A", source_type="telemetry")
    gdb.register_source("gcp-iam-cli", "GCP IAM", admiralty_reliability="A", source_type="cloud-snapshot")
    gdb.register_source("threatbook-artex", "ThreatBook ARTEX Feed", admiralty_reliability="B", source_type="osint-feed")
    return tdb, gdb, db_path


class TestGCPAuditAndAttackPaths(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tdb, self.gdb, self.db_path = _new_db(self._tmp.name)

    def tearDown(self) -> None:
        self.tdb.conn.close()
        self._tmp.cleanup()

    def test_gcp_audit_impersonation_data_access_and_denied_handling(self) -> None:
        # 1. Token impersonation (GenerateAccessToken)
        imp_event = {
            "logName": "projects/prod-sec-123/logs/cloudaudit.googleapis.com%2Fdata_access",
            "insertId": "gcp-imp-001",
            "timestamp": "2026-10-01T10:00:00Z",
            "resource": {"type": "service_account", "labels": {"project_id": "prod-sec-123"}},
            "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "serviceName": "iamcredentials.googleapis.com",
                "methodName": "google.iam.credentials.v1.IAMCredentials.GenerateAccessToken",
                "resourceName": "projects/-/serviceAccounts/deploy-sa@prod-sec-123.iam.gserviceaccount.com",
                "authenticationInfo": {
                    "principalEmail": "alice@corp.example",
                    "serviceAccountDelegationInfo": [
                        {"firstPartyPrincipal": {"principalEmail": "broker-sa@prod-sec-123.iam.gserviceaccount.com"}}
                    ],
                },
                "requestMetadata": {"callerIp": "198.51.100.44", "callerSuppliedUserAgent": "gcloud/455.0"},
                "status": {"code": 0},
            },
        }
        res1 = ingest_gcp_audit_log(self.gdb, imp_event)
        self.assertEqual(res1["status"], "ASSUMED_IDENTITY_CREATED")
        self.assertEqual(res1["relationship_type"], "ASSUMED_IDENTITY")
        self.assertIsNotNone(res1["source_ip_indicator_id"])

        # Replay must deduplicate cleanly
        dup = ingest_gcp_audit_log(self.gdb, imp_event)
        self.assertEqual(dup["status"], "DUPLICATE_EVENT")

        # 2. Secret Manager data access
        sec_event = {
            "logName": "projects/prod-sec-123/logs/cloudaudit.googleapis.com%2Fdata_access",
            "insertId": "gcp-sec-002",
            "timestamp": "2026-10-01T10:05:00Z",
            "resource": {"type": "audited_resource", "labels": {"project_id": "prod-sec-123"}},
            "protoPayload": {
                "serviceName": "secretmanager.googleapis.com",
                "methodName": "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion",
                "resourceName": "projects/prod-sec-123/secrets/db-master-key/versions/1",
                "authenticationInfo": {"principalEmail": "deploy-sa@prod-sec-123.iam.gserviceaccount.com"},
                "requestMetadata": {"callerIp": "198.51.100.44"},
                "status": {"code": 0},
            },
        }
        res2 = ingest_gcp_audit_log(self.gdb, sec_event)
        self.assertEqual(res2["status"], "ACCESSED_RESOURCE_CREATED")

        # 3. Failed IAM mutation must NOT create an active edge, yet must link callerIp
        fail_event = {
            "logName": "projects/prod-sec-123/logs/cloudaudit.googleapis.com%2Factivity",
            "insertId": "gcp-fail-003",
            "timestamp": "2026-10-01T10:10:00Z",
            "resource": {"type": "project", "labels": {"project_id": "prod-sec-123"}},
            "protoPayload": {
                "serviceName": "cloudresourcemanager.googleapis.com",
                "methodName": "SetIamPolicy",
                "resourceName": "projects/prod-sec-123",
                "authenticationInfo": {"principalEmail": "alice@corp.example"},
                "requestMetadata": {"callerIp": "203.0.113.88"},
                "status": {"code": 7, "message": "PERMISSION_DENIED"},
            },
        }
        res3 = ingest_gcp_audit_log(self.gdb, fail_event)
        self.assertEqual(res3["status"], "FAILED_OPERATION")
        self.assertFalse(res3["relationship_created"])
        self.assertIsNotNone(res3["source_ip_indicator_id"])

        # 4. Attack-path correlation from alice@corp.example -> deploy-sa -> db-master-key
        paths_res = find_gcp_identity_attack_paths(self.gdb, res1["actor_entity_id"])
        self.assertEqual(paths_res["status"], "COMPLETED")
        self.assertGreaterEqual(paths_res["path_count"], 1)
        data_paths = [p for p in paths_res["paths"] if p["scenario_type"] == "SCENARIO_E_WORKLOAD_TO_DATA_ACCESS"]
        self.assertTrue(data_paths, f"Expected SCENARIO_E path, got: {paths_res['paths']}")
        self.assertEqual(data_paths[0]["overall_evidence_classification"], "FULLY_OBSERVED")

        # 5. Historical as_of cutoff hides later 10:05 secret access on deploy-sa
        rt_early = get_gcp_runtime_telemetry(self.gdb, res1["target_entity_id"], as_of="2026-10-01T10:02:00Z")
        self.assertEqual(rt_early["runtime_event_count"], 1)
        rt_full = get_gcp_runtime_telemetry(self.gdb, res1["target_entity_id"], as_of="2026-10-01T10:15:00Z")
        self.assertEqual(rt_full["runtime_event_count"], 2)

    def test_gcp_hybrid_iam_plus_audit_investigator_and_detections(self) -> None:
        sync_gcp_iam_policy(
            self.gdb,
            "target-sa@prod-sec-123.iam.gserviceaccount.com",
            {
                "bindings": [
                    {
                        "role": "roles/iam.serviceAccountTokenCreator",
                        "members": ["user:bob@corp.example"],
                    }
                ]
            },
            source_id="gcp-iam-cli",
        )
        res = ingest_gcp_audit_log(
            self.gdb,
            {
                "logName": "projects/prod-sec-123/logs/cloudaudit.googleapis.com%2Fdata_access",
                "insertId": "gcp-hyb-001",
                "timestamp": "2026-10-02T09:00:00Z",
                "protoPayload": {
                    "serviceName": "storage.googleapis.com",
                    "methodName": "storage.objects.get",
                    "resourceName": "projects/prod-sec-123/buckets/pii-lake/objects/dump.csv",
                    "authenticationInfo": {"principalEmail": "target-sa@prod-sec-123.iam.gserviceaccount.com"},
                    "requestMetadata": {"callerIp": "198.51.100.77"},
                },
            },
        )
        self.assertTrue(res["relationship_created"])

        inv = CTIInvestigator(self.gdb)
        dossier = inv.investigate("bob@corp.example")
        self.assertIsNotNone(dossier.get("gcp_identity_attack_paths"))
        self.assertTrue(
            any(
                p["overall_evidence_classification"] == "HYBRID_CONFIGURED_AND_OBSERVED"
                for p in dossier["gcp_identity_attack_paths"]["paths"]
            )
        )
        det = compile_detections(dossier)
        self.assertIn("gcp", det["rules"])
        self.assertIn("198.51.100.77", det["rules"]["gcp"])


class TestKubernetesAndEcosystem(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tdb, self.gdb, self.db_path = _new_db(self._tmp.name)

    def tearDown(self) -> None:
        self.tdb.conn.close()
        self._tmp.cleanup()

    def test_k8s_eks_gke_aks_rbac_escape_and_audit(self) -> None:
        bundle = {
            "kind": "List",
            "items": [
                {
                    "kind": "ServiceAccount",
                    "metadata": {
                        "name": "payments-sa",
                        "namespace": "prod",
                        "annotations": {"eks.amazonaws.com/role-arn": "arn:aws:iam::123456789012:role/PaymentsAdminRole"},
                    },
                },
                {
                    "kind": "ServiceAccount",
                    "metadata": {
                        "name": "ml-worker",
                        "namespace": "ml",
                        "annotations": {"iam.gke.io/gcp-service-account": "ml-runner@ai-proj.iam.gserviceaccount.com"},
                    },
                },
                {
                    "kind": "ServiceAccount",
                    "metadata": {
                        "name": "aks-agent",
                        "namespace": "ops",
                        "annotations": {"azure.workload.identity/client-id": "11111111-2222-3333-4444-555555555555"},
                    },
                },
                {
                    "kind": "ClusterRole",
                    "metadata": {"name": "secret-exec-role"},
                    "rules": [
                        {"apiGroups": [""], "resources": ["secrets", "pods/exec"], "verbs": ["get", "list", "create"]},
                    ],
                },
                {
                    "kind": "ClusterRoleBinding",
                    "metadata": {"name": "bind-payments-exec"},
                    "roleRef": {"kind": "ClusterRole", "name": "secret-exec-role"},
                    "subjects": [{"kind": "ServiceAccount", "name": "payments-sa", "namespace": "prod"}],
                },
                {
                    "kind": "Pod",
                    "metadata": {"name": "api-gw-0", "namespace": "prod"},
                    "spec": {
                        "serviceAccountName": "payments-sa",
                        "hostPID": True,
                        "containers": [{"name": "app", "securityContext": {"privileged": True}}],
                        "volumes": [{"name": "sock", "hostPath": {"path": "/var/run/docker.sock"}}],
                    },
                },
            ],
        }

        self.assertEqual(detect_payload_format(bundle), "k8s-resources")
        ing = ingest_payload(self.gdb, bundle, default_scope="eks-prod-us-east-1")
        self.assertEqual(len(ing["workload_identity_bridges"]), 3)
        self.assertEqual(len(ing["privileged_roles"]), 1)
        self.assertEqual(len(ing["escape_capable_pods"]), 1)

        pod_ent = self.gdb.find_entity("prod/api-gw-0")
        self.assertIsNotNone(pod_ent)
        k8s_paths = find_k8s_attack_paths(self.gdb, pod_ent["id"])
        self.assertGreaterEqual(k8s_paths["path_count"], 1)
        scenarios = {p["scenario_type"] for p in k8s_paths["paths"]}
        self.assertIn("K8S_WORKLOAD_IDENTITY_CLOUD_PIVOT", scenarios)
        self.assertIn("K8S_RBAC_PRIVILEGE_ESCALATION", scenarios)

        # Ingest Kubernetes audit event for pods/exec
        k8s_audit = {
            "kind": "Event",
            "apiVersion": "audit.k8s.io/v1",
            "auditID": "k8s-exec-991",
            "stage": "ResponseComplete",
            "verb": "create",
            "user": {"username": "system:serviceaccount:prod:payments-sa"},
            "sourceIPs": ["198.51.100.77"],
            "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "prod", "name": "db-proxy-0"},
            "responseStatus": {"code": 101},
            "stageTimestamp": "2026-10-05T14:00:00Z",
        }
        self.assertEqual(detect_payload_format(k8s_audit), "k8s-audit-logs")
        ares = ingest_k8s_audit_event(self.gdb, k8s_audit, cluster_name="eks-prod-us-east-1")
        self.assertEqual(ares["relationship_type"], "ACCESSED_RESOURCE")
        self.assertEqual(len(ares["linked_ip_ids"]), 1)


class TestIPOverlapAndHygiene(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tdb, self.gdb, self.db_path = _new_db(self._tmp.name)

    def tearDown(self) -> None:
        self.tdb.conn.close()
        self._tmp.cleanup()

    def test_automatic_ip_overlap_across_cloudtrail_entra_gcp_k8s_and_warninglist_skip(self) -> None:
        # Register ARTEX tool & ThreatBook C2 IP indicator (198.51.100.77)
        tool_id, _ = self.gdb.upsert_entity(
            entity_type="tool",
            canonical_name="ARTEX",
            source_id="threatbook-artex",
            sub_type="offensive-ai-agent",
        )
        ip_id, _ = self.gdb.upsert_entity(
            entity_type="indicator",
            canonical_name="198.51.100.77",
            sub_type="ipv4-addr",
            source_id="threatbook-artex",
        )
        self.gdb.upsert_relationship(
            source_id=ip_id,
            relationship_type="INDICATES",
            target_id=tool_id,
            evidence_source_id="threatbook-artex",
            epistemic_claim="REPORTED",
            evidence_snippet="ThreatBook ARTEX C2 IP 198.51.100.77:8443",
        )

        # 1. CloudTrail AssumeRole from ARTEX IP
        ct_res = ingest_cloudtrail_record(
            self.gdb,
            {
                "eventID": "ct-ov-001",
                "eventTime": "2026-11-01T12:00:00Z",
                "eventSource": "sts.amazonaws.com",
                "eventName": "AssumeRole",
                "sourceIPAddress": "198.51.100.77",
                "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ops", "accountId": "111122223333"},
                "requestParameters": {"roleArn": "arn:aws:iam::111122223333:role/Admin", "roleSessionName": "s1"},
                "responseElements": {"assumedRoleUser": {"arn": "arn:aws:sts::111122223333:assumed-role/Admin/s1"}},
            },
            source_id="aws-cloudtrail",
        )
        self.assertEqual(ct_res["source_ip_indicator_id"], ip_id)

        # 2. CloudTrail IMDS link-local IP must be ignored by link_runtime_source_ip
        imds_res = ingest_cloudtrail_record(
            self.gdb,
            {
                "eventID": "ct-imds-002",
                "eventTime": "2026-11-01T12:05:00Z",
                "eventSource": "sts.amazonaws.com",
                "eventName": "AssumeRole",
                "sourceIPAddress": "169.254.169.254",
                "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ops2", "accountId": "111122223333"},
                "requestParameters": {"roleArn": "arn:aws:iam::111122223333:role/Admin", "roleSessionName": "s2"},
                "responseElements": {"assumedRoleUser": {"arn": "arn:aws:sts::111122223333:assumed-role/Admin/s2"}},
            },
            source_id="aws-cloudtrail",
        )
        self.assertIsNone(imds_res["source_ip_indicator_id"])

        # 3. Entra SignIn + Entra Audit from ARTEX IP
        tid = "11111111-1111-1111-1111-111111111111"
        uid = "aaaaaaaa-1111-1111-1111-111111111111"
        aid = "bbbbbbbb-2222-2222-2222-222222222222"
        spid = "cccccccc-3333-3333-3333-333333333333"
        signin_res = ingest_entra_signin_log(
            self.gdb,
            {
                "id": "entra-ov-1",
                "createdDateTime": "2026-11-01T12:10:00Z",
                "tenantId": tid,
                "userId": uid,
                "userPrincipalName": "dev@contoso.onmicrosoft.com",
                "appId": aid,
                "resourceId": "00000003-0000-0000-c000-000000000000",
                "ipAddress": "198.51.100.77",
                "status": {"errorCode": 0},
            },
            source_id="entra-signin",
        )
        self.assertEqual(signin_res["source_ip_indicator_id"], ip_id)

        audit_res = ingest_entra_audit_log(
            self.gdb,
            {
                "id": "entra-aud-1",
                "activityDateTime": "2026-11-01T12:15:00Z",
                "tenantId": tid,
                "activityDisplayName": "Add service principal credentials",
                "category": "ApplicationManagement",
                "result": "success",
                "initiatedBy": {"user": {"id": uid, "userPrincipalName": "dev@contoso.onmicrosoft.com", "ipAddress": "198.51.100.77"}},
                "targetResources": [{"id": spid, "displayName": "BuildSP", "type": "ServicePrincipal"}],
            },
            source_id="entra-audit",
        )
        self.assertEqual(audit_res["source_ip_indicator_id"], ip_id)

        # 4. Verify summarize_agentic_tool_monitoring triggers overlap alerts automatically
        summary = summarize_agentic_tool_monitoring(self.gdb)
        overlaps = summary["cloud_and_network_overlaps"]
        matched_sources = {o["evidence_source"] for o in overlaps}
        self.assertIn("aws-cloudtrail", matched_sources)
        self.assertIn("entra-signin", matched_sources)
        self.assertIn("entra-audit", matched_sources)

    def test_kb_seeding_zero_fk_violations_and_hygiene_repair_preserves_entities(self) -> None:
        # 1. Clean KB seeding must produce 0 FK violations
        seed_doctrinal_knowledge_base(self.gdb)
        pre_clean = audit_database_hygiene(self.db_path)
        self.assertTrue(pre_clean["healthy"])
        self.assertEqual(pre_clean["fk_violation_count"], 0)

        # 2. Simulate the exact legacy FK violation (cloud-knowledge-base missing in sources)
        self.tdb.conn.execute("PRAGMA foreign_keys = OFF;")
        self.tdb.conn.execute(
            """
            INSERT INTO entity_observations (
                entity_id, source_id, observed_value, original_value,
                first_observed_at, last_observed_at, collected_at
            )
            SELECT id, 'cloud-knowledge-base', canonical_name, canonical_name,
                   first_seen_at, last_seen_at, last_seen_at
            FROM entities LIMIT 2
            """
        )
        self.tdb.conn.execute("DELETE FROM sources WHERE id = 'cloud-knowledge-base';")
        self.tdb.conn.commit()
        self.tdb.conn.execute("PRAGMA foreign_keys = ON;")

        broken = audit_database_hygiene(self.db_path)
        self.assertFalse(broken["healthy"])
        self.assertGreaterEqual(broken["fk_violation_count"], 2)
        self.assertIn("cloud-knowledge-base", broken["missing_source_ids"])

        entity_count_before = broken["table_counts"]["entities"]
        repaired = repair_database_hygiene(self.db_path, backup_dir=Path(self._tmp.name) / "backups")
        self.assertEqual(repaired["status"], "REPAIRED")
        self.assertEqual(repaired["post_fk_violations"], 0)
        self.assertIn("cloud-knowledge-base", repaired["registered_sources"])
        self.assertEqual(repaired["post_audit"]["table_counts"]["entities"], entity_count_before)
        self.assertTrue(Path(repaired["backup"]["backup_path"]).exists())

    def test_streaming_worker_microbatch_and_ndjson_offload(self) -> None:
        archive_path = Path(self._tmp.name) / "offload" / "telemetry.ndjson"
        sink = NDJSONArchiveSink(archive_path)
        worker = CloudSentinelIngestionWorker(self.gdb, batch_size=2, archive_sink=sink)

        stream = [
            {
                "eventID": "ct-s-1",
                "eventTime": "2026-11-02T01:00:00Z",
                "eventSource": "sts.amazonaws.com",
                "eventName": "AssumeRole",
                "sourceIPAddress": "198.51.100.10",
                "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/u1", "accountId": "111122223333"},
                "requestParameters": {"roleArn": "arn:aws:iam::111122223333:role/R1", "roleSessionName": "s1"},
                "responseElements": {"assumedRoleUser": {"arn": "arn:aws:sts::111122223333:assumed-role/R1/s1"}},
            },
            {
                "logName": "projects/prod-sec-123/logs/cloudaudit.googleapis.com%2Fdata_access",
                "insertId": "gcp-s-2",
                "timestamp": "2026-11-02T01:01:00Z",
                "protoPayload": {
                    "serviceName": "secretmanager.googleapis.com",
                    "methodName": "AccessSecretVersion",
                    "resourceName": "projects/prod-sec-123/secrets/k1/versions/1",
                    "authenticationInfo": {"principalEmail": "sa@prod-sec-123.iam.gserviceaccount.com"},
                    "requestMetadata": {"callerIp": "198.51.100.11"},
                },
            },
            {
                "apiVersion": "audit.k8s.io/v1",
                "kind": "Event",
                "auditID": "k8s-s-3",
                "verb": "create",
                "user": {"username": "system:serviceaccount:default:runner"},
                "sourceIPs": ["198.51.100.12"],
                "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "default", "name": "p-0"},
                "responseStatus": {"code": 200},
                "stageTimestamp": "2026-11-02T01:02:00Z",
            },
        ]
        res = worker.process_stream(stream)
        self.assertEqual(res["total_records"], 3)
        self.assertEqual(res["ingested"], 3)
        self.assertEqual(res["errors"], 0)
        self.assertEqual(res["batches_committed"], 2)
        self.assertEqual(res["linked_source_ips"], 3)
        self.assertEqual(res["archived_records"], 3)
        self.assertEqual(len(archive_path.read_text(encoding="utf-8").splitlines()), 3)

    def test_repair_deduplicates_legacy_threatbook_source_aliases(self) -> None:
        # Simulate legacy duplicated ThreatBook source slugs alongside canonical IDs
        self.gdb.register_source(
            "threatbook-csai",
            "ThreatBook Cyberstrike AI Real-Time IOC Feed",
            admiralty_reliability="B",
            source_type="threat-feed",
        )
        self.gdb.conn.execute(
            """
            INSERT OR IGNORE INTO sources
                (id, name, admiralty_reliability, source_type)
            VALUES (?, ?, ?, ?)
            """,
            (
                "threatbook-cyberstrike-ai-real-time-ioc-feed",
                "ThreatBook Cyberstrike AI Real-Time IOC Feed",
                "C",
                "ioc-feed",
            ),
        )
        self.gdb.conn.execute(
            """
            INSERT OR IGNORE INTO sources
                (id, name, admiralty_reliability, source_type)
            VALUES (?, ?, ?, ?)
            """,
            (
                "threatbook-artex-real-time-ioc-feed",
                "ThreatBook ARTEX Real-Time IOC Feed",
                "C",
                "ioc-feed",
            ),
        )

        # Shared IP observed under both canonical and legacy duplicate slug, plus unique legacy-only IP
        shared_id, _ = self.gdb.upsert_entity(
            entity_type="indicator",
            canonical_name="198.51.100.200",
            sub_type="ipv4-addr",
            source_id="threatbook-csai",
        )
        self.gdb.conn.execute(
            """
            INSERT INTO entity_observations (entity_id, source_id, observed_value)
            VALUES (?, ?, ?)
            """,
            (
                shared_id,
                "threatbook-cyberstrike-ai-real-time-ioc-feed",
                "198.51.100.200",
            ),
        )
        artex_id, _ = self.gdb.upsert_entity(
            entity_type="indicator",
            canonical_name="198.51.100.201",
            sub_type="ipv4-addr",
            source_id="threatbook-csai",
        )
        self.gdb.conn.execute(
            """
            UPDATE entity_observations
            SET source_id = ?
            WHERE entity_id = ? AND source_id = ?
            """,
            (
                "threatbook-artex-real-time-ioc-feed",
                artex_id,
                "threatbook-csai",
            ),
        )
        # Immutable append-only observation_history + relationship_evidence + relationship_validity
        self.gdb.conn.execute(
            """
            INSERT INTO observation_history
                (entity_id, source_id, source_name, original_value, normalized_value, collected_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                shared_id,
                "threatbook-cyberstrike-ai-real-time-ioc-feed",
                "ThreatBook Cyberstrike AI Real-Time IOC Feed",
                "198.51.100.200",
                "198.51.100.200",
                "2026-12-01T00:00:00Z",
            ),
        )
        target_id, _ = self.gdb.upsert_entity(
            entity_type="malware",
            canonical_name="Cobalt Strike",
            source_id="threatbook-csai",
        )
        self.gdb.conn.execute(
            """
            INSERT INTO relationships
                (id, source_id, relationship_type, target_id, first_seen_at, last_seen_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                "rel-alias-test",
                shared_id,
                "INDICATES",
                target_id,
                "2026-12-01T00:00:00Z",
                "2026-12-01T00:00:00Z",
            ),
        )
        canon_ev_cur = self.gdb.conn.execute(
            """
            INSERT INTO relationship_evidence
                (relationship_id, source_id, epistemic_claim, evidence_snippet)
            VALUES (?, ?, ?, ?)
            """,
            ("rel-alias-test", "threatbook-csai", "REPORTED", "Same IOC claim"),
        )
        canon_ev_id = canon_ev_cur.lastrowid
        alias_ev_cur = self.gdb.conn.execute(
            """
            INSERT INTO relationship_evidence
                (relationship_id, source_id, epistemic_claim, evidence_snippet)
            VALUES (?, ?, ?, ?)
            """,
            (
                "rel-alias-test",
                "threatbook-cyberstrike-ai-real-time-ioc-feed",
                "REPORTED",
                "Same IOC claim",
            ),
        )
        alias_ev_id = alias_ev_cur.lastrowid
        self.gdb.conn.execute(
            """
            INSERT INTO relationship_validity
                (id, relationship_id, temporal_status, evidence_id, source_id, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "rv-alias-test",
                "rel-alias-test",
                "CURRENT",
                alias_ev_id,
                "threatbook-cyberstrike-ai-real-time-ioc-feed",
                "2026-12-01T00:00:00Z",
                "2026-12-01T00:00:00Z",
            ),
        )
        self.gdb.conn.commit()
        self.tdb.conn.commit()
        self.tdb.conn.close()

        rep = repair_database_hygiene(self.db_path)
        self.assertEqual(rep["status"], "REPAIRED")
        self.assertEqual(rep["post_fk_violations"], 0)
        self.assertEqual(rep["post_audit"]["journal_mode"].lower(), "wal")
        self.assertEqual(rep["post_audit"]["recommendations"], [])
        merged = {m["alias_id"]: m["canonical_id"] for m in rep["deduplicated_sources"]["merged_aliases"]}
        self.assertEqual(merged["threatbook-cyberstrike-ai-real-time-ioc-feed"], "threatbook-csai")
        self.assertEqual(merged["threatbook-artex-real-time-ioc-feed"], "threatbook-artex")

        # Re-open and confirm duplicate slugs are gone while entities/observations were reassigned cleanly
        self.tdb = cloud_sentinel.ThreatIntelDB(db_path=self.db_path)
        self.gdb = CTIGraphDB(self.tdb.conn)
        self.assertIsNone(
            self.gdb.conn.execute("SELECT 1 FROM sources WHERE id = 'threatbook-cyberstrike-ai-real-time-ioc-feed'").fetchone()
        )
        self.assertIsNone(
            self.gdb.conn.execute("SELECT 1 FROM sources WHERE id = 'threatbook-artex-real-time-ioc-feed'").fetchone()
        )
        artex_obs = self.gdb.conn.execute(
            "SELECT COUNT(*) FROM entity_observations WHERE source_id = 'threatbook-artex'"
        ).fetchone()[0]
        self.assertEqual(artex_obs, 1)
        rv_row = self.gdb.conn.execute(
            "SELECT source_id, evidence_id FROM relationship_validity WHERE id = 'rv-alias-test'"
        ).fetchone()
        self.assertEqual(rv_row["source_id"], "threatbook-csai")
        self.assertEqual(rv_row["evidence_id"], canon_ev_id)
        hist_row = self.gdb.conn.execute(
            "SELECT historical_ids_json FROM sources WHERE id = 'threatbook-csai'"
        ).fetchone()
        self.assertIn("threatbook-cyberstrike-ai-real-time-ioc-feed", json.loads(hist_row["historical_ids_json"]))
        imm_count = self.gdb.conn.execute(
            "SELECT COUNT(*) FROM observation_history WHERE source_id = 'threatbook-cyberstrike-ai-real-time-ioc-feed'"
        ).fetchone()[0]
        self.assertEqual(imm_count, 1)

    def test_backup_retention_pruning_keep_last(self) -> None:
        from cti.migrations import create_verified_backup

        with tempfile.TemporaryDirectory() as rot_tmp:
            backup_dir = Path(rot_tmp) / "rot_backups"
            created_paths = []
            for idx in range(7):
                bak = create_verified_backup(
                    self.db_path,
                    backup_dir=backup_dir,
                    label=f"rot_{idx:02d}",
                    keep_last=5,
                )
                created_paths.append(Path(bak["backup_path"]))

            remaining = sorted(backup_dir.glob("*.db"))
            self.assertEqual(len(remaining), 5)
            self.assertTrue(created_paths[-1].exists())
            # Oldest 2 backups must have been pruned
            self.assertFalse(created_paths[0].exists())
            self.assertFalse(created_paths[1].exists())


if __name__ == "__main__":
    unittest.main()
