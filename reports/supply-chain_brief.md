# Malware Found in npm Package @vsxid/alya-baileys1  
*Critical GitHub advisory warns of fully compromised systems via supply-chain exploit*  

**Date:** 2026-12-02 | **Category:** Advisory | **Confidence:** 54/100  

## What Happened  
A GitHub security advisory (GHSA-55MP-MV9H-4WWQ) flags the npm package @vsxid/alya-baileys1 as containing malicious payloads. The advisory warns that any system with the package installed is fully compromised, requiring immediate action to rotate secrets, remove the package, and mitigate potential persistence.  

## Technical Breakdown  
The advisory, published on GitHub, identifies the package as a supply-chain threat. While no specific CVE or MITRE ATT&CK technique is detailed, the advisory emphasizes that the package’s presence grants attackers full control, potentially enabling data exfiltration or lateral movement. No fixed versions or patch details are provided in the dossier.  

## Defender Actions & Remediation  
1. **Remove the package** immediately using npm or manual deletion.  
2. **Rotate all secrets and cryptographic keys** stored on affected systems from a secure, isolated environment.  
3. **Scan systems for residual malware** using endpoint detection and response (EDR) tools, as the advisory notes no guarantee of full eradication.  
4. **Audit dependencies** for other compromised packages and verify all npm sources for integrity.  

## Verified Sources  
- [GitHub Advisory GHSA-55mp-mv9h-4wwq](https://github.com/advisories/GHSA-55mp-mv9h-4wwq)  
- URL hash: `c6d80ee5e13deb80f5bfa8003a25d53df656d77dce797dde805fbd2f0e260d34`
