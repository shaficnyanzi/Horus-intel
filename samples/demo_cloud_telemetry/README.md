# Multi-Cloud Telemetry Starter Samples

Sanitized starter telemetry fixtures for testing Horus-Intel's AWS CloudTrail, Microsoft Entra SignInLogs, GCP Cloud Audit Logs, and Kubernetes RBAC / Escape correlation pipelines without touching production accounts.

## 1. Try Against a Clean Scratch Database (Recommended)

```bash
cd "/Users/sixty/Desktop/Vibe code/cloud-threat-intel"

.venv/bin/python3 horus_intel.py --db /tmp/demo_cloud.db ingest samples/demo_cloud_telemetry/
.venv/bin/python3 horus_intel.py --db /tmp/demo_cloud.db correlate
.venv/bin/python3 horus_intel.py --db /tmp/demo_cloud.db investigate "prod/api-gw-0" --offline
.venv/bin/python3 horus_intel.py --db /tmp/demo_cloud.db investigate "198.51.100.77" --offline --llm
```

## 2. Collect Read-Only Live Cloud Snapshots

When ready to scan your real environment (using your local authenticated `aws`, `az`, `gcloud`, or `kubectl` CLI):

```bash
.venv/bin/python3 horus_intel.py cloud-scan --provider aws --live
.venv/bin/python3 horus_intel.py cloud-scan --provider azure --live
.venv/bin/python3 horus_intel.py cloud-scan --provider gcp --live
.venv/bin/python3 horus_intel.py cloud-scan --provider eks --live --scope my-cluster
```
