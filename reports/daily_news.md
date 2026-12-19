# GCP-2026-089: NGINX Vulnerabilities Affect Self-Managed Deployments  
*F5 Discloses Critical HTTP/2 Flaws in NGINX Open Source and Plus, With No Impact on Google Cloud Managed Services*  

**Date:** 2026-12-08 | **Category:** advisory | **Confidence:** 66/100  

## What Happened  
On November 18, 2026, F5 disclosed multiple vulnerabilities in NGINX Open Source and NGINX Plus, including two high-severity HTTP/2 flaws (CVE-2026-123633 and CVE-2026-123007). These vulnerabilities could allow unauthenticated remote attackers to trigger denial-of-service (DoS) conditions or potentially execute arbitrary code, depending on configuration and traffic patterns. Google Cloud explicitly stated that its managed services (e.g., Cloud Load Balancing, GKE, Cloud Run) are unaffected, but self-managed NGINX deployments on Google Cloud are advised to apply patches.  

## Technical Breakdown  
- **Vulnerabilities:**  
  - **CVE-2026-123633** (DoS): Affects NGINX Open Source 1.19.7–1.31.8; NGINX Plus.  
  - **CVE-2026-123007** (RCE): Affects NGINX Open Source 1.9.5–1.31.8; NGINX Plus.  
  - Additional NGINX flaws (CVE-2026-113425, CVE-2026-121810, CVE-2026-123634) are addressed in F5’s master advisory (K000164058).  
- **Impact:** Remote code execution and DoS risks under specific conditions.  
- **Mitigation:** Patch NGINX to version 1.31.8+ for Open Source and NGINX Plus.  

## Defender Actions & Remediation  
- **Check NGINX versions** in self-managed deployments on Google Cloud.  
- **Apply patches** for affected CVEs by upgrading to fixed versions.  
- **No action required** for customers using Google Cloud’s managed services (e.g., Cloud Load Balancing, GKE, Cloud Run).  
- Monitor for exploitation attempts via unusual traffic patterns or failed login attempts.  

## Also on the Radar  
- **GCP-2026-082:** Java 17 and Dataflow security updates (CVE-2026-114938).  
- **CISA Malcolm advisories:** Four vulnerabilities (CVE-2026-117672, CVE-2026-129519, CVE-2026-130431, CVE-2026-131908) in CISA Malcolm < v26.10.0.  

## Verified Sources  
- [GCP-2026-089 Bulletin](https://docs.cloud.google.com/support/bulletins/index#gcp-2026-089)  
- [CISA Advisory ICSA-26-342-06](https://www.cisa.gov/news-events/ics-advisories/icsa-26-342-06)  
- [F5 Master Advisory K000164058](https://www.cisa.gov/news-events/ics-advisories/icsa-26-342-05)  
- [CISA Malcolm Vulnerabilities](https://www.cisa.gov/news-events/ics-advisories/icsa-26-342-02)  
- [NVD CVE Details](https://nvd.nist.gov/vuln/detail/CVE-2026-117672)
