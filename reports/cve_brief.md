```markdown
# CVE-2026-133347: Joomla! Core - PHP Object Injection Vulnerability

*URGENT - Critical Severity Exposure*

**Date:** 2026-12-01 | **Severity:** Critical | **CVSS:** 9.4 | **EPSS:** N/A | **CISA KEV:** No

## What Happened

Joomla! CMS versions 1.5.0 through 5.4.11 and 6.0.0 through 6.2.1 contain a critical vulnerability where the file cache storage mechanism improperly handles protection headers. This flaw allows attackers to inject serialized PHP objects into cached data, leading to object injection attacks.

## Attack Surface & Technical Breakdown

The vulnerability exists in the file cache storage implementation where:
1. The cache system removes all occurrences of protection headers
2. Instead of only removing the leading occurrence, it removes all occurrences
3. This creates opportunities for attackers to inject serialized objects

## Affected Software & Versions

- **Vendor:** Joomla! Project
- **Product:** Joomla! CMS
- **Affected Versions:** 1.5.0-5.4.11, 6.0.0-6.2.1

## Remediation & Defender Actions

1. **Upgrade:** Apply vendor patches immediately
2. **Restrict Exposure:** Minimize network exposure of Joomla! instances
3. **Monitor:** Watch for suspicious payloads in cache storage

## Also on CVE Watch

## Verified References

- [Joomla! Security Centre](https://developer.joomla.org/security-centre/1158-20261201-core-php-object-injection-through-file-cache-guard-handling.html)
- [CVE.org](https://cve.org/CVE-2026-133347)
- [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-133347)
- [Cloudflare Zero Wire](https://radar.cloudflare.com/zero-wire/cves/CVE-2026-133347)
```
