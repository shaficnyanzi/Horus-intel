"""
Detection-as-Code Compiler (Sigma, Sentinel KQL, AWS Athena SQL, GCP Cloud Logging, YARA)
=========================================================================================
Compiles any Horus-Intel 15-section investigation dossier or IOC batch into immediately
deployable, deterministic detection rules across SIEM, cloud logging, and YARA scanners.
Strictly grounded in verified entity observables, MITRE ATT&CK techniques, and
observed/configured cloud identity paths present in the dossier.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import re
import uuid
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from cti.normalizer import IPV4_RE, check_warninglist

SUPPORTED_DETECTION_FORMATS: Tuple[str, ...] = (
    "sigma",
    "kql",
    "spl",
    "cql",
    "athena",
    "gcp",
    "suricata",
    "yara",
)
_DETECTION_NAMESPACE = uuid.UUID("7e4c5328-9214-4d0a-b516-94c8e18e73a1")
_TECH_ID_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)
_HASH_RE = re.compile(r"^(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})$")


def _is_public_ip_literal(val: str) -> Optional[str]:
    try:
        ip_obj = ipaddress.ip_address(val.strip("[]"))
    except ValueError:
        return None
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
        return None
    return str(ip_obj)


def _extract_detection_signals(assessment: Dict[str, Any]) -> Dict[str, Any]:
    """Extract normalized, warninglist-filtered observables and cloud context from a dossier."""
    prof = assessment.get("2_entity_profile") or {}
    cname = str(prof.get("canonical_name") or "Unknown")
    etype = str(prof.get("entity_type") or "unknown")
    provider = str(prof.get("provider") or "").lower()
    subtype = str(prof.get("entity_subtype") or prof.get("sub_type") or "").lower()

    ips: List[str] = []
    domains: List[str] = []
    hashes: List[str] = []
    cves: List[str] = []
    attack_tags: List[str] = []

    def _classify_ioc(val: str) -> None:
        v = str(val or "").strip()
        if not v:
            return
        if IPV4_RE.fullmatch(v):
            if not check_warninglist(v, "ipv4-addr") and v not in ips:
                ips.append(v)
        elif ":" in v and not v.startswith("arn:") and "://" not in v and _is_public_ip_literal(v):
            norm_v6 = _is_public_ip_literal(v)
            if norm_v6 and norm_v6 not in ips:
                ips.append(norm_v6)
        elif _HASH_RE.fullmatch(v):
            lv = v.lower()
            if lv not in hashes:
                hashes.append(lv)
        elif "://" in v:
            host = v.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0].lower()
            if IPV4_RE.fullmatch(host):
                if not check_warninglist(host, "ipv4-addr") and host not in ips:
                    ips.append(host)
            elif "." in host and not check_warninglist(host, "domain-name") and host not in domains:
                domains.append(host)
        elif "." in v and " " not in v and "@" not in v and not v.startswith("arn:"):
            lv = v.lower().rstrip(".")
            if not check_warninglist(lv, "domain-name") and lv not in domains:
                domains.append(lv)

    if etype == "indicator":
        _classify_ioc(cname)
    elif etype == "vulnerability":
        cves.append(cname.upper())

    struct_attrs = prof.get("structured_attributes") or {}
    if isinstance(struct_attrs, dict):
        for ep in struct_attrs.get("sample_endpoints") or []:
            ep_host = str(ep).split(":", 1)[0].strip()
            _classify_ioc(ep_host)

    agentic_ports: List[int] = []
    if isinstance(struct_attrs, dict):
        for p in struct_attrs.get("agentic_c2_ports") or []:
            try:
                pi = int(p)
                if 1 <= pi <= 65535 and pi not in agentic_ports:
                    agentic_ports.append(pi)
            except (ValueError, TypeError):
                pass
        for tp in struct_attrs.get("top_ports") or []:
            if isinstance(tp, dict) and tp.get("port"):
                try:
                    pi = int(tp["port"])
                    if 1 <= pi <= 65535 and pi not in agentic_ports:
                        agentic_ports.append(pi)
                except (ValueError, TypeError):
                    pass

    for ind in assessment.get("6_ioc_collections") or []:
        if ind.get("epistemic_status") in ("CONFIRMED", "REPORTED", "ASSESSED"):
            _classify_ioc(ind.get("canonical_name", ""))

    for vuln in assessment.get("8_exploited_vulnerabilities") or []:
        vname = str(vuln.get("canonical_name") or "").upper()
        if vname.startswith("CVE-") and vname not in cves:
            cves.append(vname)

    for tech in assessment.get("9_mitre_attack_mapping") or []:
        tname = str(tech.get("canonical_name") or "")
        m = _TECH_ID_RE.search(tname)
        if m:
            tag = f"attack.{m.group(1).lower()}"
            if tag not in attack_tags:
                attack_tags.append(tag)

    aws_roles: Set[str] = set()
    aws_events: Set[str] = set()
    if cname.startswith("arn:aws:"):
        aws_roles.add(cname)
    aws_trust = assessment.get("aws_iam_trust_intelligence") or {}
    for edge in (aws_trust.get("inbound_trusts") or []) + (aws_trust.get("outbound_trusts") or []):
        for key in ("source_name", "target_name"):
            val = str(edge.get(key) or "")
            if val.startswith("arn:aws:"):
                aws_roles.add(val)
    aws_rt = assessment.get("aws_runtime_telemetry") or {}
    for ev in (aws_rt.get("control_plane_actions") or []) + (aws_rt.get("child_session_actions") or []):
        if ev.get("event_name"):
            aws_events.add(str(ev["event_name"]))
    aws_paths = assessment.get("aws_identity_attack_paths") or {}
    for path in aws_paths.get("paths") or []:
        for seg in path.get("segments") or []:
            if seg.get("relationship_type") in ("CAN_ASSUME", "ASSUMED_IDENTITY"):
                aws_events.add("AssumeRole")
            sname = str((seg.get("source") or {}).get("canonical_name") or "")
            tname = str((seg.get("target") or {}).get("canonical_name") or "")
            for arn_cand in (sname, tname):
                if arn_cand.startswith("arn:aws:"):
                    aws_roles.add(arn_cand)

    entra_principals: Set[str] = set()
    entra_scopes: Set[str] = set()
    if provider == "azure":
        entra_principals.add(str(prof.get("native_id") or cname))
    entra_oauth = assessment.get("entra_oauth_intelligence") or {}
    for grant in entra_oauth.get("delegated_grants") or []:
        for tok in str(grant.get("scope_string") or "").split():
            if tok:
                entra_scopes.add(tok)
    for app_role in entra_oauth.get("app_role_assignments") or []:
        if app_role.get("role_value"):
            entra_scopes.add(str(app_role["role_value"]))

    gcp_accounts: Set[str] = set()
    gcp_methods: Set[str] = set()
    if provider == "gcp" and "@" in cname:
        gcp_accounts.add(cname)
    gcp_iam = assessment.get("gcp_iam_intelligence") or {}
    for edge in (gcp_iam.get("inbound_impersonations") or []) + (gcp_iam.get("outbound_impersonations") or []):
        for key in ("source_name", "target_name"):
            val = str(edge.get(key) or "")
            if "@" in val:
                gcp_accounts.add(val)
    if gcp_iam.get("has_gcp_iam"):
        gcp_methods.update([
            "google.iam.credentials.v1.IAMCredentials.GenerateAccessToken",
            "google.iam.admin.v1.CreateServiceAccountKey",
            "SetIamPolicy",
        ])
    gcp_rt = assessment.get("gcp_runtime_telemetry") or {}
    for ev in gcp_rt.get("events") or []:
        if ev.get("method_name"):
            gcp_methods.add(str(ev["method_name"]))
        if ev.get("caller_ip"):
            _classify_ioc(str(ev["caller_ip"]))
    for ip_val in gcp_rt.get("source_ips") or []:
        _classify_ioc(str(ip_val))
    for gp in (assessment.get("gcp_identity_attack_paths") or {}).get("paths") or []:
        for seg in gp.get("segments") or []:
            if seg.get("method_name"):
                gcp_methods.add(str(seg["method_name"]))
            if seg.get("caller_ip"):
                _classify_ioc(str(seg["caller_ip"]))

    k8s_targets: Set[str] = set()
    for kp in (assessment.get("k8s_attack_paths") or {}).get("paths") or []:
        for seg in kp.get("segments") or []:
            if seg.get("target_name"):
                k8s_targets.add(str(seg["target_name"]))

    return {
        "canonical_name": cname,
        "entity_type": etype,
        "provider": provider,
        "subtype": subtype,
        "ips": ips[:50],
        "domains": domains[:25],
        "hashes": hashes[:25],
        "agentic_ports": agentic_ports[:15],
        "cves": cves[:15],
        "attack_tags": attack_tags[:15],
        "aws_roles": sorted(aws_roles)[:15],
        "aws_events": sorted(aws_events)[:15],
        "entra_principals": sorted(entra_principals)[:15],
        "entra_scopes": sorted(entra_scopes)[:15],
        "gcp_accounts": sorted(gcp_accounts)[:15],
        "gcp_methods": sorted(gcp_methods)[:15],
        "k8s_targets": sorted(k8s_targets)[:15],
    }


def _yaml_quote(val: str) -> str:
    escaped = str(val).replace("\\", "\\\\").replace("'", "''")
    return f"'{escaped}'"


def _sql_quote(val: str) -> str:
    return "'" + str(val).replace("'", "''") + "'"


def _build_sigma_rules(sig: Dict[str, Any], date_str: str) -> List[Dict[str, str]]:
    """Build Sigma YAML rules covering IOCs and Cloud control-plane behaviors."""
    rules: List[Dict[str, str]] = []
    cname = sig["canonical_name"]
    tags_yaml = "\n".join(f"    - {t}" for t in sig["attack_tags"]) if sig["attack_tags"] else "    - attack.discovery"

    # 1. Network / Host IOC Sigma Rule
    if sig["ips"] or sig["domains"] or sig["hashes"]:
        rule_id = str(uuid.uuid5(_DETECTION_NAMESPACE, f"sigma-ioc:{cname}"))
        sel_blocks: List[str] = []
        cond_parts: List[str] = []
        if sig["ips"]:
            ip_lines = "\n".join(f"            - {_yaml_quote(i)}" for i in sig["ips"])
            port_clause = ""
            if sig.get("agentic_ports") and sig.get("entity_type") == "indicator":
                p_lines = "\n".join(f"            - {p}" for p in sig["agentic_ports"])
                port_clause = f"\n        DestinationPort:\n{p_lines}"
            sel_blocks.append(f"    selection_ip:\n        DestinationIp:\n{ip_lines}{port_clause}")
            cond_parts.append("selection_ip")
        if sig["domains"]:
            dom_lines = "\n".join(f"            - {_yaml_quote(d)}" for d in sig["domains"])
            sel_blocks.append(f"    selection_domain:\n        QueryName|endswith:\n{dom_lines}")
            cond_parts.append("selection_domain")
        if sig["hashes"]:
            h_lines = "\n".join(f"            - {_yaml_quote(h)}" for h in sig["hashes"])
            sel_blocks.append(f"    selection_hash:\n        Hashes|contains:\n{h_lines}")
            cond_parts.append("selection_hash")

        yaml_text = (
            f"title: Horus-Intel IOC Match - {cname}\n"
            f"id: {rule_id}\n"
            f"status: experimental\n"
            f"description: Detects network or file indicators correlated with {cname} in Horus-Intel CTI graph.\n"
            f"author: Horus-Intel Detection Compiler\n"
            f"date: {date_str}\n"
            f"tags:\n{tags_yaml}\n"
            f"logsource:\n"
            f"    category: network_connection\n"
            f"detection:\n"
            + "\n".join(sel_blocks)
            + f"\n    condition: {' or '.join(cond_parts)}\n"
            f"falsepositives:\n"
            f"    - Authorized security scanning or historical retro-hunting matches\n"
            f"level: high\n"
        )
        rules.append({"name": f"sigma_ioc_{cname.lower().replace(' ', '_')}", "yaml": yaml_text})

    # 2. Cloud / Kubernetes Identity & Control-Plane Sigma Rule (AWS / Entra / GCP / K8s)
    if sig["aws_roles"] or sig["aws_events"] or sig["entra_scopes"] or sig["gcp_accounts"] or sig["gcp_methods"] or sig.get("k8s_targets") or sig["provider"] == "kubernetes":
        rule_id = str(uuid.uuid5(_DETECTION_NAMESPACE, f"sigma-cloud:{cname}"))
        if sig["provider"] == "azure" or sig["entra_scopes"]:
            service = "azure"
            product = "azure"
            events = ["Add delegated permission grant.", "Add app role assignment to service principal.", "Consent to application"]
            ev_lines = "\n".join(f"            - {_yaml_quote(e)}" for e in events)
            sel = f"    selection:\n        properties.message:\n{ev_lines}"
        elif sig["provider"] == "kubernetes" or sig.get("k8s_targets"):
            service = "audit"
            product = "kubernetes"
            verbs = ["create", "patch", "impersonate", "bind", "escalate", "get"]
            v_lines = "\n".join(f"            - {_yaml_quote(v)}" for v in verbs)
            sel = f"    selection:\n        verb:\n{v_lines}\n        objectRef.resource:\n            - 'secrets'\n            - 'pods/exec'\n            - 'clusterrolebindings'\n            - 'serviceaccounts/token'"
        elif sig["provider"] == "gcp" or sig["gcp_accounts"] or sig["gcp_methods"]:
            service = "gcp.audit"
            product = "gcp"
            methods = sig["gcp_methods"] or ["GenerateAccessToken", "CreateServiceAccountKey"]
            m_lines = "\n".join(f"            - {_yaml_quote(m)}" for m in methods)
            sel = f"    selection:\n        gcp.audit.method_name|contains:\n{m_lines}"
        else:
            service = "cloudtrail"
            product = "aws"
            ev_list = sig["aws_events"] or ["AssumeRole", "CreateAccessKey", "PutRolePolicy"]
            e_lines = "\n".join(f"            - {_yaml_quote(e)}" for e in ev_list)
            sel = f"    selection:\n        eventName:\n{e_lines}"
            if sig["aws_roles"]:
                r_lines = "\n".join(f"            - {_yaml_quote(r)}" for r in sig["aws_roles"])
                sel += f"\n        requestParameters.roleArn|contains:\n{r_lines}"

        yaml_text = (
            f"title: Horus-Intel Cloud Identity Risk Activity - {cname}\n"
            f"id: {rule_id}\n"
            f"status: experimental\n"
            f"description: Monitors high-risk cloud IAM/identity operations linked to {cname}.\n"
            f"author: Horus-Intel Detection Compiler\n"
            f"date: {date_str}\n"
            f"tags:\n{tags_yaml}\n"
            f"logsource:\n"
            f"    product: {product}\n"
            f"    service: {service}\n"
            f"detection:\n"
            f"{sel}\n"
            f"    condition: selection\n"
            f"falsepositives:\n"
            f"    - Legitimate automated deployment pipelines or Terraform runs\n"
            f"level: high\n"
        )
        rules.append({"name": f"sigma_cloud_{cname.lower().replace(' ', '_')}", "yaml": yaml_text})

    # Fallback baseline Sigma rule for actors/techniques lacking raw IOCs
    if not rules:
        rule_id = str(uuid.uuid5(_DETECTION_NAMESPACE, f"sigma-base:{cname}"))
        yaml_text = (
            f"title: Horus-Intel Threat Activity Hunt - {cname}\n"
            f"id: {rule_id}\n"
            f"status: experimental\n"
            f"description: Baseline hunting rule for techniques associated with {cname}.\n"
            f"author: Horus-Intel Detection Compiler\n"
            f"date: {date_str}\n"
            f"tags:\n{tags_yaml}\n"
            f"logsource:\n"
            f"    product: aws\n"
            f"    service: cloudtrail\n"
            f"detection:\n"
            f"    selection:\n"
            f"        eventName:\n"
            f"            - 'GetCallerIdentity'\n"
            f"            - 'AssumeRole'\n"
            f"            - 'ListBuckets'\n"
            f"    condition: selection\n"
            f"falsepositives:\n"
            f"    - Normal administrative CLI sessions\n"
            f"level: medium\n"
        )
        rules.append({"name": f"sigma_hunt_{cname.lower().replace(' ', '_')}", "yaml": yaml_text})

    return rules


def _build_kql_query(sig: Dict[str, Any]) -> str:
    """Build Microsoft Sentinel KQL detection query."""
    cname = sig["canonical_name"]
    lines: List[str] = [f"// Horus-Intel Sentinel KQL Hunt for: {cname}"]
    if sig["ips"] or sig["domains"]:
        parts: List[str] = []
        if sig["ips"]:
            ip_set = ", ".join(_sql_quote(i) for i in sig["ips"])
            parts.append(f"RemoteIP in ({ip_set})")
        if sig["domains"]:
            dom_set = ", ".join(_sql_quote(d) for d in sig["domains"])
            parts.append(f"RemoteUrl has_any ({dom_set})")
        lines.extend([
            "DeviceNetworkEvents",
            "| where TimeGenerated > ago(30d)",
            f"| where {' or '.join(parts)}",
            "| project TimeGenerated, DeviceName, InitiatingProcessAccountName, RemoteIP, RemoteUrl, RemotePort",
            "| sort by TimeGenerated desc",
        ])
    elif sig["entra_principals"] or sig["entra_scopes"] or sig["provider"] == "azure":
        filters: List[str] = []
        if sig["entra_principals"]:
            p_set = ", ".join(_sql_quote(p) for p in sig["entra_principals"])
            filters.append(f"AppId in ({p_set}) or ServicePrincipalId in ({p_set}) or ServicePrincipalName in ({p_set})")
        if sig["entra_scopes"]:
            s_set = ", ".join(_sql_quote(s) for s in sig["entra_scopes"])
            filters.append(f"tostring(TargetResources) has_any ({s_set})")
        where_clause = " or ".join(filters) if filters else "Category == 'ApplicationManagement' or OperationName has 'Consent'"
        lines.extend([
            "union AADServicePrincipalSignInLogs, AuditLogs",
            "| where TimeGenerated > ago(30d)",
            f"| where {where_clause}",
            "| project TimeGenerated, OperationName, Category, ResultType, IPAddress, TargetResources",
            "| sort by TimeGenerated desc",
        ])
    else:
        lines.extend([
            "union SigninLogs, AuditLogs, CommonSecurityLog",
            "| where TimeGenerated > ago(30d)",
            f"| where tostring(AdditionalDetails) has {_sql_quote(cname)} or OperationName has_any ('Consent', 'Add app role', 'GetCallerIdentity')",
            "| summarize HitCount = count() by bin(TimeGenerated, 1h), OperationName, IPAddress",
            "| sort by TimeGenerated desc",
        ])
    return "\n".join(lines)


def _build_athena_sql(sig: Dict[str, Any]) -> str:
    """Build AWS Athena / CloudTrail Lake SQL query."""
    cname = sig["canonical_name"]
    clauses: List[str] = []
    if sig["ips"]:
        clauses.append("sourceipaddress IN (" + ", ".join(_sql_quote(i) for i in sig["ips"]) + ")")
    if sig["aws_roles"]:
        role_conds = " OR ".join(f"useridentity.arn LIKE '%{r.split('/')[-1].replace(chr(39), '')}%'" for r in sig["aws_roles"])
        clauses.append(f"({role_conds})")
    if sig["aws_events"]:
        clauses.append("eventname IN (" + ", ".join(_sql_quote(e) for e in sig["aws_events"]) + ")")
    if not clauses:
        clauses.append("eventname IN ('AssumeRole', 'GetCallerIdentity', 'CreateAccessKey', 'PutRolePolicy', 'AttachRolePolicy')")
    where_sql = "\n    AND ".join(clauses)
    return (
        f"-- Horus-Intel AWS CloudTrail Athena SQL Hunt for: {cname}\n"
        f"SELECT eventtime, eventsource, eventname, awsregion,\n"
        f"       sourceipaddress, useridentity.arn AS actor_arn, errorcode\n"
        f"FROM cloudtrail_logs\n"
        f"WHERE {where_sql}\n"
        f"ORDER BY eventtime DESC\n"
        f"LIMIT 200;"
    )


def _build_gcp_logging_filter(sig: Dict[str, Any]) -> str:
    """Build GCP Cloud Logging query filter."""
    cname = sig["canonical_name"]
    clauses: List[str] = ['logName:"cloudaudit.googleapis.com"']
    if sig["gcp_accounts"]:
        acc_or = " OR ".join(f'protoPayload.authenticationInfo.principalEmail="{a}"' for a in sig["gcp_accounts"])
        clauses.append(f"({acc_or})")
    if sig["gcp_methods"]:
        m_or = " OR ".join(f'protoPayload.methodName:"{m}"' for m in sig["gcp_methods"])
        clauses.append(f"({m_or})")
    else:
        clauses.append('(protoPayload.methodName:"GenerateAccessToken" OR protoPayload.methodName:"SetIamPolicy" OR protoPayload.methodName:"CreateServiceAccountKey")')
    if sig["ips"]:
        ip_or = " OR ".join(f'protoPayload.requestMetadata.callerIp="{i}"' for i in sig["ips"])
        clauses.append(f"({ip_or})")
    return f"-- Horus-Intel GCP Cloud Logging Filter for: {cname}\n" + "\nAND ".join(clauses)


def _build_splunk_spl(sig: Dict[str, Any]) -> str:
    """Build Splunk Enterprise / Cloud SPL hunting query."""
    cname = sig["canonical_name"]
    clauses: List[str] = []
    if sig["ips"]:
        ip_list = ", ".join(f'"{i}"' for i in sig["ips"])
        clauses.append(f"dest_ip IN ({ip_list}) OR src_ip IN ({ip_list})")
    if sig["domains"]:
        dom_list = ", ".join(f'"*{d}"' for d in sig["domains"])
        clauses.append(f"query IN ({dom_list}) OR url_domain IN ({dom_list})")
    if sig["hashes"]:
        h_list = ", ".join(f'"{h}"' for h in sig["hashes"])
        clauses.append(f"file_hash IN ({h_list}) OR sha256 IN ({h_list})")
    if sig["aws_events"]:
        ev_list = ", ".join(f'"{e}"' for e in sig["aws_events"])
        clauses.append(f"eventName IN ({ev_list})")
    where_expr = " OR ".join(f"({c})" for c in clauses) if clauses else f'TERM("{cname}")'
    return (
        f"`comment(\"Horus-Intel Splunk SPL Hunt for: {cname}\")`\n"
        f"earliest=-30d ({where_expr})\n"
        f"| stats count min(_time) as first_seen max(_time) as last_seen values(sourcetype) as sourcetypes by src_ip, dest_ip, user\n"
        f"| sort - count"
    )


def _build_crowdstrike_cql(sig: Dict[str, Any]) -> str:
    """Build CrowdStrike Falcon LogScale (CQL) query."""
    cname = sig["canonical_name"]
    filters: List[str] = []
    if sig["ips"]:
        ips_csv = ", ".join(f'"{i}"' for i in sig["ips"])
        filters.append(f"in(RemoteAddressIP4, values=[{ips_csv}]) or in(ContextBaseFileName, values=[{ips_csv}])")
    if sig["domains"]:
        doms_csv = ", ".join(f'"{d}"' for d in sig["domains"])
        filters.append(f"in(DomainName, values=[{doms_csv}])")
    if sig["hashes"]:
        h_csv = ", ".join(f'"{h}"' for h in sig["hashes"])
        filters.append(f"in(SHA256HashData, values=[{h_csv}]) or in(MD5HashData, values=[{h_csv}])")
    body = " or ".join(f"({f})" for f in filters) if filters else f'/"{cname}"/i'
    return (
        f"// Horus-Intel CrowdStrike Falcon LogScale (CQL) Hunt for: {cname}\n"
        f"#event_simpleName=/^(NetworkConnect|DnsRequest|ProcessRollup2)/i\n"
        f"| {body}\n"
        f"| groupBy([ComputerName, UserName, #event_simpleName], function=[count(), min(@timestamp), max(@timestamp)])"
    )


def _build_suricata_rules(sig: Dict[str, Any]) -> str:
    """Build Suricata IDS network/DNS rules for verified IPs and domains."""
    cname = sig["canonical_name"]
    clean_msg = re.sub(r'["\\;]', "", cname)[:64]
    base_sid = 9000000 + (uuid.uuid5(_DETECTION_NAMESPACE, cname).int % 900000)
    lines: List[str] = [f"# Horus-Intel Suricata Rules for: {cname}"]
    offset = 0
    for ip_val in sig["ips"][:15]:
        if ":" in ip_val:
            continue
        lines.append(
            f'alert ip any any -> {ip_val} any (msg:"HORUS-INTEL C2/Threat IP {clean_msg} ({ip_val})"; '
            f"classtype:trojan-activity; sid:{base_sid + offset}; rev:1;)"
        )
        offset += 1
    for dom in sig["domains"][:15]:
        esc_dom = dom.replace('"', "").replace(";", "")
        lines.append(
            f'alert dns any any -> any any (msg:"HORUS-INTEL Malicious Domain {clean_msg} ({esc_dom})"; '
            f'dns.query; content:"{esc_dom}"; nocase; classtype:trojan-activity; sid:{base_sid + offset}; rev:1;)'
        )
        offset += 1
    if offset == 0:
        lines.append(f"# No direct network IPv4 or DNS observables verified for {cname}.")
    return "\n".join(lines)


def _sanitize_yara_ident(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]+", "_", str(raw or "horus_intel")).strip("_")
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"horus_{cleaned}"
    return cleaned[:64]


def _yara_escape(val: str) -> str:
    return str(val).replace("\\", "\\\\").replace('"', '\\"')


def compile_yara_for_observables(
    name: str,
    *,
    ips: Sequence[str] = (),
    domains: Sequence[str] = (),
    hashes: Sequence[str] = (),
    urls: Sequence[str] = (),
    packages: Sequence[str] = (),
    tags: Sequence[str] = (),
    date_str: Optional[str] = None,
) -> str:
    """Build a valid YARA rule from normalized network/host/package observables."""
    eff_date = date_str or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    rule_id = _sanitize_yara_ident(f"HorusIntel_{name}")
    clean_ips = [str(i).strip() for i in ips if IPV4_RE.fullmatch(str(i).strip()) and not check_warninglist(str(i).strip(), "ipv4-addr")][:25]
    clean_doms = [
        str(d).strip().lower()
        for d in domains
        if len(str(d).strip()) >= 5 and "." in str(d).strip() and not check_warninglist(str(d).strip().lower(), "domain-name")
    ][:25]
    clean_urls = [str(u).strip() for u in urls if "://" in str(u).strip() and len(str(u).strip()) >= 10][:20]
    clean_pkgs = [str(p).strip() for p in packages if len(str(p).strip()) >= 5][:20]

    md5s: List[str] = []
    sha1s: List[str] = []
    sha256s: List[str] = []
    for h in hashes:
        hs = str(h or "").strip().lower()
        if not _HASH_RE.fullmatch(hs):
            continue
        if len(hs) == 32 and hs not in md5s:
            md5s.append(hs)
        elif len(hs) == 40 and hs not in sha1s:
            sha1s.append(hs)
        elif len(hs) == 64 and hs not in sha256s:
            sha256s.append(hs)

    has_hashes = bool(md5s or sha1s or sha256s)
    string_lines: List[str] = []
    for idx, ip_v in enumerate(clean_ips):
        string_lines.append(f'        $ip_{idx} = "{_yara_escape(ip_v)}" ascii wide fullword')
    for idx, dom_v in enumerate(clean_doms):
        string_lines.append(f'        $dom_{idx} = "{_yara_escape(dom_v)}" ascii wide nocase fullword')
    for idx, url_v in enumerate(clean_urls):
        string_lines.append(f'        $url_{idx} = "{_yara_escape(url_v)}" ascii wide')
    for idx, pkg_v in enumerate(clean_pkgs):
        string_lines.append(f'        $pkg_{idx} = "{_yara_escape(pkg_v)}" ascii wide nocase fullword')

    cond_clauses: List[str] = []
    if has_hashes:
        hash_checks: List[str] = []
        hash_checks.extend(f'hash.md5(0, filesize) == "{h}"' for h in md5s[:20])
        hash_checks.extend(f'hash.sha1(0, filesize) == "{h}"' for h in sha1s[:20])
        hash_checks.extend(f'hash.sha256(0, filesize) == "{h}"' for h in sha256s[:20])
        cond_clauses.extend(hash_checks)
    if string_lines:
        cond_clauses.append("(filesize < 20MB and any of them)" if has_hashes else "filesize < 20MB and any of them")

    if not cond_clauses:
        return (
            f"// Horus-Intel YARA Rule for: {name}\n"
            f"// No binary hashes, network strings, or package indicators verified for {name}."
        )

    header = 'import "hash"\n\n' if has_hashes else ""
    tag_line = f'        references = "{_yara_escape(", ".join(tags[:8]))}"\n' if tags else ""
    strings_sec = "    strings:\n" + "\n".join(string_lines) + "\n" if string_lines else ""
    return (
        f"{header}rule {rule_id} {{\n"
        f"    meta:\n"
        f'        author = "Horus-Intel Detection Compiler"\n'
        f'        target = "{_yara_escape(name)}"\n'
        f'        date = "{eff_date}"\n'
        f"{tag_line}"
        f'        description = "Detects IOCs/hashes correlated with {_yara_escape(name)}"\n'
        f"{strings_sec}"
        f"    condition:\n"
        f"        {' or '.join(cond_clauses)}\n"
        f"}}"
    )


def compile_detections(
    assessment: Dict[str, Any],
    formats: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """
    Compile Sigma, Sentinel KQL, AWS Athena SQL, GCP Cloud Logging, and YARA detections
    from any Horus-Intel 15-section investigation dossier.
    """
    selected = [
        f.strip().lower()
        for f in (formats or SUPPORTED_DETECTION_FORMATS)
        if f and f.strip().lower() in SUPPORTED_DETECTION_FORMATS
    ]
    if not selected:
        selected = list(SUPPORTED_DETECTION_FORMATS)

    sig = _extract_detection_signals(assessment)
    date_str = dt.datetime.now(dt.timezone.utc).strftime("%Y/%m/%d")

    rules: Dict[str, Any] = {}
    if "sigma" in selected:
        rules["sigma"] = _build_sigma_rules(sig, date_str)
    if "kql" in selected:
        rules["kql"] = _build_kql_query(sig)
    if "spl" in selected:
        rules["spl"] = _build_splunk_spl(sig)
    if "cql" in selected:
        rules["cql"] = _build_crowdstrike_cql(sig)
    if "athena" in selected:
        rules["athena"] = _build_athena_sql(sig)
    if "gcp" in selected:
        rules["gcp"] = _build_gcp_logging_filter(sig)
    if "suricata" in selected:
        rules["suricata"] = _build_suricata_rules(sig)
    if "yara" in selected:
        rules["yara"] = compile_yara_for_observables(
            sig["canonical_name"],
            ips=sig["ips"],
            domains=sig["domains"],
            hashes=sig["hashes"],
            tags=sig["attack_tags"],
            date_str=date_str.replace("/", "-"),
        )

    return {
        "target": sig["canonical_name"],
        "entity_type": sig["entity_type"],
        "signals_used": {
            "ipv4_count": len(sig["ips"]),
            "domain_count": len(sig["domains"]),
            "hash_count": len(sig["hashes"]),
            "mitre_tags": sig["attack_tags"],
            "aws_roles": len(sig["aws_roles"]),
            "entra_scopes": len(sig["entra_scopes"]),
            "gcp_accounts": len(sig["gcp_accounts"]),
        },
        "formats": selected,
        "rules": rules,
    }
