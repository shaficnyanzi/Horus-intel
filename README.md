# Horus-Intel — Multi-Domain CTI Workstation & SOC Workbench

An offline-first, SQLite-backed Cyber Threat Intelligence (CTI) aggregator, attack-path correlator, SBOM supply-chain scanner, and detection compiler with an interactive browser workspace, TAXII 2.1 feed server, and optional local-private Ollama AI synthesis.

## 7 Intelligence Domains

1. `cve` — CISA KEV, ENISA EUVD, CIRCL CVE Record v5, NIST NVD v2, FIRST EPSS, Cloudflare Zero Wire, Nuclei & PoC-in-GitHub PoCs, MSRC, Red Hat Security Data, OSV.dev & GHSA reviewed CVEs
2. `cloud` — AWS / Azure / Entra / GCP / Kubernetes posture & telemetry + `k8s-cves`, AWS & GCP Security Bulletins, AWS/GCP IP ranges, MISP Warninglists, `wiz-rss`, `datadog-rss`
3. `email` — `proofpoint-rss`, `cofense-rss`, `sublime-rss`, `dfir-report-rss`, `huntress-rss`, `microsoft-rss`, plus live Cloudflare DoH MX/SPF/DMARC spoofing checks
4. `phishing` — OpenPhish, PhishStats, URLhaus & AiTM infrastructure indicators (`proofpoint-rss`, `cofense-rss`, `sublime-rss`)
5. `network` — MITRE ATT&CK STIX, Malpedia, ETDA Threat Groups, Abuse.ch ThreatFox/MalwareBazaar/Feodo/SSLBL, C2 trackers, Tor/FireHOL/`spamhaus-drop`/`emerging-threats`, Cloudflare Radar / RIPEstat RPKI, Ransomware.live, `dfir-report-rss`, `huntress-rss`, MISP OSINT
6. `ai` — OSV.dev AI/ML & MCP ecosystem CVEs (`langchain`, `llama-index`, `vllm`, `transformers`, `mcp`), ThreatBook ARTEX & Cyberstrike AI feeds, `mitre-atlas`, `owasp-genai-rss`, `embracethered-rss`, `trailofbits-rss`
7. `supply-chain` — `openssf-malicious-packages` (OSV bulk npm/PyPI/Go/crates.io/Maven), `ghsa-malware`, `deps-dev` (repo links & OpenSSF Scorecard), SafeDep Security Research (`safedep-rss`), `ox-radar`

## Key Capabilities

- **STIX 2.1 Property Graph & Append-Only Provenance Ledger**: Canonical entity/relationship model with Admiralty reliability (`A`–`F`), temporal `as_of` playback, Commodity/Shared-Tool guardrails, MISP Warninglists, and immutable `observation_history`.
- **SQLite FTS5 Search & Case Notebook**: Sub-5ms BM25 full-text search across canonical names, aliases, descriptions, and hyphenated CVEs (`search`), plus persistent local investigation notebooks (`case create|list|show|pin|note|status|export`) with Markdown & STIX 2.1 export.
- **Organization Tech-Stack / PIR Profile**: Register your stack, packages, cloud providers, ASNs, and crown-jewel domains (`profile set|show|import|clear`) to highlight `IMPACTS YOUR STACK` across `daily-news`, `cve-watch`, `triage`, and `sbom-scan`.
- **Batch IOC Triage & Offline Supply-Chain Scanner**: Extract, refang, and triage IPs/CIDRs/domains/URLs/hashes/CVEs/GHSAs (`triage`), and scan CycloneDX, SPDX, lockfiles (`requirements.txt`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `uv.lock`, `Cargo.lock`, `go.mod`, `pom.xml`), OpenVEX suppressions, and `.github/workflows` (`sbom-scan`, offline OSV/NVD CPE SemVer matching).
- **8 Compiled Detection Formats**: Export Sigma YAML, Microsoft Sentinel KQL, Splunk SPL, CrowdStrike Falcon LogScale (CQL), AWS Athena SQL, GCP Cloud Logging, Suricata IDS, and YARA rules directly from `investigate` or the Web UI.
- **Enterprise Security, Alerting & Operations**: Per-user expiring/revocable RBAC API tokens (`token`), trusted-proxy OIDC/SSO, rate limiting, strict CSP nonces, SSRF/TLP-enforced outbound connectors (`alert` for Webhook, Slack, Teams, Splunk HEC, Microsoft Sentinel, TheHive, Jira), Prometheus `/metrics`, `/readyz`, lifecycle maintenance (`db audit|repair|compact|prune|backup`), and headless `daemon` / Docker deployment.

---

## Quick Start

```bash
git clone <your-repo-url>
cd cloud-threat-intel
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install --no-build-isolation --no-deps -e .

# 1. Domain matrix & isolated analysis (offline)
horus-intel --offline analyze all
horus-intel --offline analyze --domain ai

# 2. Full-text search, triage, & supply-chain SBOM scan
horus-intel --offline search "CVE"
horus-intel --offline triage "Blocked beacon to 45.134.26[.]42 exploiting CVE-2026-50001" --yara
horus-intel --offline sbom-scan .

# 3. Organization PIR profile & local analyst case notebook
horus-intel --offline profile set --org "Acme SOC" --stack nginx,kubernetes --pir-packages requests
horus-intel --offline case create "Q4 Edge Intrusion" --severity high --tlp TLP:AMBER

# 4. Sync feeds, inspect CVEs, & run daily newsroom
horus-intel sync --domain email
horus-intel cve-watch --kev-only
horus-intel daily-news --news-scope cve --dry-run

# 5. Launch hardened interactive Web UI & TAXII 2.1 server
horus-intel ui --allow-enrich --rate-limit-rpm 120

# 6. Enterprise token lifecycle, alerting, & database maintenance
horus-intel token create alice@corp.local --role analyst --expires-days 90
horus-intel --offline alert --dry-run
horus-intel --offline db audit
horus-intel --offline db prune --dry-run

# 7. Run all test suites with strict ResourceWarning checks
python -W error::ResourceWarning -m unittest discover -s . -p "test_*.py" -v
```

---

## Docker & Daemon Deployment

```bash
export HORUS_API_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
export HORUS_ALLOWED_HOSTS="horus.corp.internal"
docker compose up -d horus-intel
# Optional scheduled sync / alert / retention / backup worker:
docker compose --profile daemon up -d horus-daemon
```

---

## Optional Environment Variables

Core feeds work keyless out-of-the-box. Optional keys & enterprise settings:

```bash
# Threat Feeds & Local-First AI
export ABUSECH_AUTH_KEY="..."        # ThreatFox, URLhaus, MalwareBazaar
export GREYNOISE_API_KEY="..."       # GreyNoise Community API
export NVD_API_KEY="..."             # Higher NVD API v2 rate limit
export OTX_API_KEY="..."             # AlienVault OTX pulses
export VT_API_KEY="..."              # VirusTotal v3 on-demand IOC lookup
export OLLAMA_MODEL="qwen3:8b"       # Local private AI synthesis (GEMINI_API_KEY / OPENAI_API_KEY optional)

# Enterprise Server & Alerting
export HORUS_API_TOKEN="..."         # Bootstrap admin token (prefer SQLite `horus-intel token create`)
export HORUS_ALLOWED_HOSTS="..."     # Reverse-proxy Host allowlist
export HORUS_TRUST_PROXY_AUTH="1"    # Honor SSO headers only from HORUS_TRUSTED_PROXIES
export HORUS_TRUSTED_PROXIES="10.0.0.0/8,127.0.0.1"
export HORUS_RATE_LIMIT_RPM="120"
export HORUS_AUDIT_LOG_PATH="/data/http_audit.jsonl"
export HORUS_ALERT_URL="..."
export HORUS_ALERT_TOKEN="..."
export HORUS_ALERT_SECRET="..."
```
