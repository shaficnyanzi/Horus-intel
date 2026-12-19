# Software Supply Chain Attacks & Package Ecosystems — Intelligence Briefing  
*Malicious packages and CI/CD compromises in PyPI/npm/Go ecosystems dominate 384 entities tracked across 11 sources, with SafeDep and OpenSSF reporting 198 supply-chain reports and 39 linked CVEs.*  

**Date:** 2026-12-08 | **Domain:** supply-chain | **Matched Entities:** 384 | **Active Sources:** 11  

## Domain Threat Landscape  
The supply-chain domain is dominated by PyPI (167 entities), npm (87), and Go (12), with notable threats including typosquatting, CI/CD secret theft, and malicious package distribution via GitHub Actions. Key attack vectors include compromised automation accounts, fake developer history farms, and exploit kits masquerading as legitimate APIs.  

## Key Findings & Priority Signals  
- **High-impact reports**: SafeDep highlights GitHub cheat campaigns (171 repos), HashiCorp bot secret theft (12 repos), and fake MIT AI APIs installing StealC.  
- **CVE activity**: 39 linked CVEs, including recent entries like CVE-2026-148392 (Telegram exploit) and CVE-2026-44843 (PyPI package malware).  
- **Malicious indicators**: 10 high-confidence file hashes and URLs (e.g., `https://bad-packages.kam193.eu/pypi/package/weex-mcp`) tied to Epsilon Stealer and PowerShell-based payloads.  
- **CI/CD risks**: 4 reports on GitHub Actions and Docker build vulnerabilities, emphasizing secret exfiltration via untrusted packages.  

## Actionable Defender Controls  
- **Pin lockfiles**: Verify hashes/provenance for npm/PyPI dependencies flagged in SafeDep or OSV.  
- **Restrict CI/CD egress**: Block secret exfiltration by limiting outbound access from build runners.  
- **Enable PMG_CONTAINER_TRUST**: Mitigate Docker build risks without modifying Dockerfiles.  

## Verified Sources  
- **osv-ai-ecosystem** (157)  
- **openssf-malicious-packages** (121)  
- **ghsa-malware** (81)  
- **safedep-rss** (21)  
- **github-advisory** (6)  
- **mandiant-rss** (5)  
- **trailofbits-rss** (1)  
- **owasp-genai-rss** (1)  
- **embracethered-rss** (1)  
- **unit42-rss** (1)
