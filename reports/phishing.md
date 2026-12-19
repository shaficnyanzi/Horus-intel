# Phishing Attacks, AiTM & Malicious URLs — Intelligence Briefing  
*Phishing attacks leveraging AiTM kits and spoofed domains are prevalent, with 2550 indicators detected across 18 sources.*  

**Date:** 2026-12-12 | **Domain:** phishing | **Matched Entities:** 2626 | **Active Sources:** 18  

## Domain Threat Landscape  
Phishing campaigns dominate the threat landscape, with 2550 indicators of malicious URLs, AiTM (Adversary-in-the-Middle) kits, and spoofed brand lures. Key sources include **openphish (1147 indicators)**, **abusech-urlhaus (821)**, and **cert-pl (500)**. Top hosts include IP addresses like `107.172.10.154` (24 indicators) and domains such as `norton-dmv.pages.dev` (17 indicators). TLDs like `.dev` (700) and `.com` (403) are heavily used for phishing.  

## Key Findings & Priority Signals  
1. **Automated re-sent emails** bypass secure email gateways, enabling phishing to corporate inboxes (Unit42).  
2. **Com affiliate vishing attacks** target healthcare and finance sectors, involving cloud data theft and extortion (Unit42).  
3. **COLD RELIC (Russian cyber espionage)** uses impersonation tactics to compromise high-value targets (Mandiant).  
4. **UNC6671** continues extortion campaigns targeting financial services and enterprise cloud environments (Mandiant).  
5. **AI-assisted credential harvesting** via exposed servers (Bissa Scanner) leverages tools like Claude Code and OpenClaw (DFIR Report).  

## Actionable Defender Controls  
- **Block verified active phishing hosts/URLs** at SWG/DNS resolvers after excluding Top-100k Tranco allowlist FPs.  
- **Enforce phishing-resistant MFA (FIDO2/WebAuthn)** to neutralize AiTM reverse-proxy token replay.  
- Monitor for spoofed domains and AiTM kits using **cert-pl**, **abusech-urlhaus**, and **openphish** feeds.  

## Verified Sources  
- openphish (1147)  
- abusech-urlhaus (864)  
- cert-pl (500)  
- proofpoint-rss (66)  
- cofense-rss (32)  
- greynoise-community (6)  
- sublime-rss (5)  
- mandiant-rss (4)  
- unit42-rss (2)  
- unit42-rss (2)  
- huntress-rss (2)  
- unit42-rss (2)  
- dfir-report-rss (2)  
- sans-isc-diary (1)  
- unit42-rss (1)  
- unit42-rss (1)  
- unit42-rss (1)  
- unit42-rss (1)
