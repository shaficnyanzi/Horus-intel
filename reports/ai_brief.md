# Autonomous Offensive AI Agent 'Cyberstrike AI': 1298 Active IPs Tracked  
*ThreatBook identifies AI-driven offensive toolkit leveraging multi-cloud infrastructure*  

**Date:** 2026-12-02 | **Category:** agentic_tool | **Confidence:** 49/100  

## What Happened  
ThreatBook detected 1298 active IP addresses associated with the AI-powered offensive agent "Cyberstrike AI," linked to 879 endpoint devices. The tool employs MITRE ATT&CK techniques T1190 (exploit public-facing applications) and T1526 (network share discovery), with no local cloud/network telemetry overlaps.  

## Technical Breakdown  
Top observed ports:  
- 8080 (733)  
- 8444 (237)  
- 8085 (72)  
- 443 (67)  
- 80 (56)  
- 8084 (56)  
- 18080 (25)  
- 8443 (20)  
- 8081 (18)  
- 9090 (13)  

Sample endpoints include:  
`1.13.248.143:8080`, `101.201.50.178:8080`, `102.220.91.54:80`, and `103.1.226.194:8080`.  

## Defender Actions & Remediation  
Monitor traffic on ports 80, 443, 8080, 8443, and 8084 for unauthorized access. Validate cloud infrastructure for anomalies and enforce network segmentation to limit lateral movement.  

## Also on the Radar  
- **Autonomous Offensive AI Agent 'ARTEX':** 889 active IPs tracked across 650 endpoints, using ports 80, 443, 8787, 8080, and 8443.  

## Verified Sources  
- [ThreatBook Cyberstrike AI Feed](https://threatbook.io/hubfs/Feeds/CSAI.txt)  
- [ThreatBook ARTEX Feed](https://threatbook.io/hubfs/Feeds/ARTEX.txt)
