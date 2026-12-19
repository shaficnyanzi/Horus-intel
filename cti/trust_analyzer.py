"""
AWS IAM Trust Policy & Cross-Account Intelligence Engine (Phase 4B.3.3C)
========================================================================
Deterministic, explainable interpretation of AWS IAM role trust policies
(`AssumeRolePolicyDocument`).

Capabilities:
  1. Policy Document Parsing:
     - Extracts Principals (`Principal.AWS`, `Principal.Service`, `Principal.Federated`, `Principal: "*"`).
     - Account root principals, IAM roles, IAM users, OIDC providers, SAML providers.
     - Validates STS AssumeRole actions (sts:AssumeRole, sts:AssumeRoleWithWebIdentity, sts:AssumeRoleWithSAML).
     - Preserves original policy document, hash, and statement provenance.
     - Marks unsupported statements/principals unresolved without silent truncation.
  2. Condition Analysis:
     - Recognizes key condition keys: sts:ExternalId, aws:PrincipalArn, aws:PrincipalOrgID,
       aws:SourceArn, aws:SourceAccount, sts:RoleSessionName, aws:MultiFactorAuthPresent,
       as well as federated claims (*:sub, *:aud).
     - Supports condition operators: StringEquals, StringLike, StringNotEquals, StringNotLike,
       ArnEquals, ArnLike, Bool, Null (and IfExists variants).
     - Preserves condition semantics (negation, wildcard matching, null/bool logic).
     - Marks unsupported operators explicitly as UNRESOLVED_CONDITION.
  3. Cross-Account Trust Classification (7 standard categories):
     - SAME_ACCOUNT_TRUST
     - EXTERNAL_ACCOUNT_TRUST
     - ORGANIZATION_RESTRICTED_TRUST
     - THIRD_PARTY_FEDERATION
     - SERVICE_PRINCIPAL_TRUST
     - WILDCARD_PRINCIPAL_TRUST
     - UNRESOLVED_TRUST
  4. Risk Analysis:
     - Unrestricted wildcard principals.
     - Wildcard with ExternalId only.
     - External account trust without meaningful restrictions.
     - Broad third-party federation trust (missing or wildcard sub/aud).
     - Weakly constrained service-principal trust (missing SourceArn/SourceAccount).
     - Dangerous condition combinations (negated operators, inverted Null/MFA).
  5. Relationship Synchronization & Persistence:
     - Syncs static CAN_ASSUME edges into CTIGraphDB (schema v9).
     - Sets cross_account flag and attaches evidence.
     - Avoids duplicate edges; never creates runtime ASSUMED_IDENTITY relationships.
  6. Historical Trust Comparison:
     - Compares policy snapshots over time: REMOVED_TRUST, NEWLY_INTRODUCED_TRUST,
       CURRENTLY_CONFIGURED, MODIFIED_CONDITIONS, UNKNOWN_HISTORICAL_STATE.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Optional, Tuple, Union

from cti.normalizer import (
    AWS_ARN_RE,
    normalize_cloud_identifier,
)

# ---------------------------------------------------------------------------
# Constants & Registries (Section 3 & 4)
# ---------------------------------------------------------------------------

TRUST_CLASSIFICATIONS = frozenset({
    "SAME_ACCOUNT_TRUST",
    "EXTERNAL_ACCOUNT_TRUST",
    "ORGANIZATION_RESTRICTED_TRUST",
    "THIRD_PARTY_FEDERATION",
    "SERVICE_PRINCIPAL_TRUST",
    "WILDCARD_PRINCIPAL_TRUST",
    "UNRESOLVED_TRUST",
})

SUPPORTED_CONDITION_KEYS = frozenset({
    "sts:ExternalId",
    "aws:PrincipalArn",
    "aws:PrincipalOrgID",
    "aws:SourceArn",
    "aws:SourceAccount",
    "sts:RoleSessionName",
    "aws:MultiFactorAuthPresent",
})

SUPPORTED_CONDITION_OPERATORS = frozenset({
    "StringEquals",
    "StringLike",
    "StringNotEquals",
    "StringNotLike",
    "ArnEquals",
    "ArnLike",
    "Bool",
    "Null",
})

NEGATED_OPERATORS = frozenset({
    "StringNotEquals",
    "StringNotLike",
    "ArnNotEquals",
    "ArnNotLike",
})

WILDCARD_OPERATORS = frozenset({
    "StringLike",
    "StringNotLike",
    "ArnLike",
    "ArnNotLike",
})

STS_ASSUME_ROLE_ACTIONS = frozenset({
    "sts:assumerole",
    "sts:assumerolewithwebidentity",
    "sts:assumerolewithsaml",
    "sts:assumerole*",
    "sts:*",
})


def compute_policy_hash(policy_doc: Union[str, Dict[str, Any]]) -> str:
    """Compute deterministic SHA-256 hash of a policy document."""
    if isinstance(policy_doc, dict):
        raw = json.dumps(policy_doc, sort_keys=True)
    else:
        raw = str(policy_doc)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Condition Analysis (Section 3)
# ---------------------------------------------------------------------------

def parse_statement_conditions(condition_block: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Parse and interpret an AWS IAM statement Condition block.
    Preserves operator semantics (negation, wildcard matching, null checks).
    Unsupported operators produce explicit unresolved records.
    """
    res: Dict[str, Any] = {
        "parsed_conditions": [],
        "has_external_id": False,
        "external_ids": [],
        "has_principal_org_id": False,
        "principal_org_ids": [],
        "has_principal_arn_restriction": False,
        "principal_arns": [],
        "has_source_restriction": False,
        "source_arns": [],
        "source_accounts": [],
        "has_mfa_requirement": False,
        "mfa_inverted": False,
        "has_federation_claim_restriction": False,
        "federation_claims": {},
        "unresolved_conditions": [],
        "is_restrictive": False,
        "summary": "No conditions specified",
    }

    if not condition_block or not isinstance(condition_block, dict):
        return res

    summaries: List[str] = []

    for raw_op, key_map in condition_block.items():
        if not isinstance(key_map, dict):
            res["unresolved_conditions"].append({
                "operator": str(raw_op),
                "reason": f"Malformed condition operator block; expected dict, got {type(key_map).__name__}.",
            })
            continue

        # Strip operator modifiers (e.g. IfExists, ForAnyValue, ForAllValues)
        clean_op = str(raw_op).strip()
        has_if_exists = clean_op.endswith("IfExists")
        base_op = clean_op[:-8] if has_if_exists else clean_op
        if ":" in base_op:
            # Set operator qualifier, e.g. ForAnyValue:StringEquals
            set_qualifier, base_op = base_op.split(":", 1)
        else:
            set_qualifier = None

        is_supported = base_op in SUPPORTED_CONDITION_OPERATORS
        is_negated = base_op in NEGATED_OPERATORS
        is_wildcard = base_op in WILDCARD_OPERATORS

        if not is_supported:
            res["unresolved_conditions"].append({
                "operator": clean_op,
                "base_operator": base_op,
                "keys": list(key_map.keys()),
                "reason": f"Unsupported IAM condition operator '{clean_op}'.",
            })

        for k, v in key_map.items():
            key_name = str(k).strip()
            # Normalize value to list of strings
            if isinstance(v, list):
                val_list = [str(x) for x in v]
            else:
                val_list = [str(v)]

            cond_entry = {
                "raw_operator": clean_op,
                "base_operator": base_op,
                "is_supported": is_supported,
                "is_negated": is_negated,
                "is_wildcard": is_wildcard,
                "has_if_exists": has_if_exists,
                "set_qualifier": set_qualifier,
                "key": key_name,
                "values": val_list,
            }
            res["parsed_conditions"].append(cond_entry)

            # Interpret semantic keys
            k_lower = key_name.lower()
            if k_lower == "sts:externalid":
                res["has_external_id"] = True
                res["external_ids"].extend(val_list)
                summaries.append(f"ExternalId {'!=' if is_negated else '=='} {val_list}")

            elif k_lower == "aws:principalorgid":
                res["has_principal_org_id"] = True
                res["principal_org_ids"].extend(val_list)
                summaries.append(f"PrincipalOrgID {'!=' if is_negated else '=='} {val_list}")

            elif k_lower == "aws:principalarn":
                res["has_principal_arn_restriction"] = True
                res["principal_arns"].extend(val_list)
                summaries.append(f"PrincipalArn {'!=' if is_negated else '=='} {val_list}")

            elif k_lower == "aws:sourcearn":
                res["has_source_restriction"] = True
                res["source_arns"].extend(val_list)
                summaries.append(f"SourceArn {'!=' if is_negated else '=='} {val_list}")

            elif k_lower == "aws:sourceaccount":
                res["has_source_restriction"] = True
                res["source_accounts"].extend(val_list)
                summaries.append(f"SourceAccount {'!=' if is_negated else '=='} {val_list}")

            elif k_lower == "aws:multifactorauthpresent":
                if base_op == "Bool" and any(x.lower() == "true" for x in val_list):
                    res["has_mfa_requirement"] = True
                    summaries.append("MFA=Required")
                elif base_op == "Null" and any(x.lower() == "true" for x in val_list):
                    # Null: aws:MultiFactorAuthPresent = true means MFA is absent!
                    res["mfa_inverted"] = True
                    summaries.append("MFA=InvertedNullCheck (Dangerous)")
                else:
                    summaries.append(f"MFA {base_op} {val_list}")

            elif ":sub" in k_lower or ":aud" in k_lower or k_lower.startswith("saml:"):
                res["has_federation_claim_restriction"] = True
                res["federation_claims"][key_name] = val_list
                summaries.append(f"{key_name} {'!=' if is_negated else '=='} {val_list}")
            else:
                summaries.append(f"{key_name} {clean_op} {val_list}")

    # Determine restrictiveness
    if (
        res["has_external_id"]
        or res["has_principal_org_id"]
        or res["has_principal_arn_restriction"]
        or res["has_source_restriction"]
        or res["has_federation_claim_restriction"]
        or res["has_mfa_requirement"]
    ):
        res["is_restrictive"] = True

    res["summary"] = "; ".join(summaries) if summaries else "No conditions"
    return res


# ---------------------------------------------------------------------------
# Statement Parsing & Principal Extraction (Section 2 & 4)
# ---------------------------------------------------------------------------

def _extract_principal_targets(principal_val: Any) -> Tuple[List[Dict[str, str]], List[str]]:
    """
    Extract individual principal targets and any unparseable elements from a statement Principal block.
    Returns: (targets, unresolved_reasons)
    Where target is: {"category": "AWS"|"Service"|"Federated"|"Wildcard", "raw_value": str}
    """
    targets: List[Dict[str, str]] = []
    unresolved: List[str] = []

    if principal_val == "*":
        targets.append({"category": "Wildcard", "raw_value": "*"})
        return targets, unresolved

    if isinstance(principal_val, str):
        if principal_val == "*":
            targets.append({"category": "Wildcard", "raw_value": "*"})
        else:
            unresolved.append(f"Unexpected raw string principal '{principal_val}'. Expected dict or '*'.")
        return targets, unresolved

    if not isinstance(principal_val, dict):
        unresolved.append(f"Malformed Principal block; expected dict or '*', got {type(principal_val).__name__}.")
        return targets, unresolved

    if not principal_val:
        unresolved.append("Empty Principal block.")
        return targets, unresolved

    for p_type, p_val in principal_val.items():
        p_type_clean = str(p_type).strip()
        items = [p_val] if not isinstance(p_val, list) else p_val

        for item in items:
            s_item = str(item).strip()
            if not s_item:
                continue

            if p_type_clean == "AWS":
                if s_item == "*":
                    targets.append({"category": "Wildcard", "raw_value": "*"})
                else:
                    targets.append({"category": "AWS", "raw_value": s_item})
            elif p_type_clean == "Service":
                targets.append({"category": "Service", "raw_value": s_item})
            elif p_type_clean == "Federated":
                targets.append({"category": "Federated", "raw_value": s_item})
            elif p_type_clean == "CanonicalUser":
                unresolved.append(f"Unsupported legacy Principal type 'CanonicalUser' ({s_item}).")
            else:
                unresolved.append(f"Unsupported Principal key '{p_type_clean}' ({s_item}).")

    return targets, unresolved


# ---------------------------------------------------------------------------
# Risk Analysis (Section 5)
# ---------------------------------------------------------------------------

def analyze_trust_risks(
    classification: str,
    trusted_principal: str,
    conditions: Dict[str, Any],
    statement: Dict[str, Any],
    statement_index: int,
) -> List[Dict[str, Any]]:
    """
    Detect and explain configuration risks for a parsed trust relationship.
    Categorizes severity: CRITICAL, HIGH, MEDIUM, LOW.
    """
    risks: List[Dict[str, Any]] = []

    # 1. Unrestricted wildcard principal
    if classification == "WILDCARD_PRINCIPAL_TRUST":
        if (
            not conditions["has_principal_org_id"]
            and not conditions["has_principal_arn_restriction"]
            and not conditions["has_external_id"]
        ):
            risks.append({
                "risk_id": "RISK-WILDCARD-UNRESTRICTED",
                "severity": "CRITICAL",
                "risk_type": "UNRESTRICTED_WILDCARD_PRINCIPAL",
                "description": (
                    "Role trust policy allows wildcard principal ('*') without any restricting conditions "
                    "(missing aws:PrincipalOrgID, aws:PrincipalArn, or sts:ExternalId). "
                    "Any authenticated AWS principal across any AWS account globally can assume this role."
                ),
                "remediation": "Restrict Principal to specific trusted AWS account IDs or IAM ARNs, or add aws:PrincipalOrgID condition.",
                "statement_index": statement_index,
            })
        elif conditions["has_external_id"] and not conditions["has_principal_org_id"] and not conditions["has_principal_arn_restriction"]:
            risks.append({
                "risk_id": "RISK-WILDCARD-EXTERNAL-ID-ONLY",
                "severity": "HIGH",
                "risk_type": "WILDCARD_WITH_EXTERNAL_ID_ONLY",
                "description": (
                    "Role trust policy pairs a wildcard principal ('*') exclusively with sts:ExternalId. "
                    "An external ID alone does not bind trust to a specific account or organization; "
                    "any AWS customer possessing or guessing the ExternalId can assume this role."
                ),
                "remediation": "Combine sts:ExternalId with explicit account root/ARN principals or aws:PrincipalOrgID.",
                "statement_index": statement_index,
            })

    # 2. External account trust without meaningful restrictions
    if classification == "EXTERNAL_ACCOUNT_TRUST":
        if not conditions["has_external_id"] and not conditions["has_principal_arn_restriction"] and not conditions["has_mfa_requirement"]:
            risks.append({
                "risk_id": "RISK-EXTERNAL-ACCOUNT-UNCONSTRAINED",
                "severity": "HIGH",
                "risk_type": "UNRESTRICTED_EXTERNAL_ACCOUNT",
                "description": (
                    f"External AWS account '{trusted_principal}' is trusted without sts:ExternalId "
                    "or aws:PrincipalArn restrictions. Any principal with sts:AssumeRole permissions in the external "
                    "account can assume this role without a unique shared secret or principal-level constraint."
                ),
                "remediation": "Enforce sts:ExternalId (for SaaS/partner trust) or specify exact principal ARNs in aws:PrincipalArn.",
                "statement_index": statement_index,
            })

    # 3. Broad third-party federation trust
    if classification == "THIRD_PARTY_FEDERATION":
        has_sub = False
        broad_sub = False
        for claim_key, claim_vals in conditions.get("federation_claims", {}).items():
            ck_lower = claim_key.lower()
            if ":sub" in ck_lower or ck_lower.endswith(":sub"):
                has_sub = True
                if any(v == "*" or v == "" for v in claim_vals):
                    broad_sub = True
            if ":aud" in ck_lower or ck_lower.endswith(":aud"):
                _ = ck_lower

        if not has_sub and not conditions.get("has_federation_claim_restriction"):
            risks.append({
                "risk_id": "RISK-FEDERATION-MISSING-SUBJECT",
                "severity": "HIGH",
                "risk_type": "BROAD_FEDERATION_TRUST",
                "description": (
                    f"Identity provider federation '{trusted_principal}' does not enforce a subject (:sub) condition. "
                    "Any identity authenticated by this IdP (e.g. any GitHub repository or Google account) can assume the role."
                ),
                "remediation": "Add StringEquals or StringLike condition on the provider's subject claim (e.g. token.actions.githubusercontent.com:sub).",
                "statement_index": statement_index,
            })
        elif broad_sub:
            risks.append({
                "risk_id": "RISK-FEDERATION-WILDCARD-SUBJECT",
                "severity": "HIGH",
                "risk_type": "BROAD_FEDERATION_TRUST",
                "description": (
                    f"Identity provider federation '{trusted_principal}' uses an unrestricted wildcard subject pattern ('*'). "
                    "This negates identity isolation across tenants of the identity provider."
                ),
                "remediation": "Narrow the subject pattern to specific organizations, repositories, or identity subjects.",
                "statement_index": statement_index,
            })

    # 4. Weakly constrained service-principal trust
    if classification == "SERVICE_PRINCIPAL_TRUST":
        if not conditions["has_source_restriction"]:
            risks.append({
                "risk_id": "RISK-SERVICE-CONFUSED-DEPUTY",
                "severity": "MEDIUM",
                "risk_type": "UNCONSTRAINED_SERVICE_TRUST",
                "description": (
                    f"AWS service principal '{trusted_principal}' is trusted without aws:SourceArn or aws:SourceAccount. "
                    "This role may be vulnerable to the cross-service confused deputy problem if other AWS customers "
                    "can trigger the service to assume this role."
                ),
                "remediation": "Add aws:SourceArn and/or aws:SourceAccount condition statements to restrict which resources can assume the role.",
                "statement_index": statement_index,
            })

    # 5. Potentially dangerous condition operators
    for cond in conditions["parsed_conditions"]:
        if cond.get("is_negated"):
            risks.append({
                "risk_id": f"RISK-COND-NEGATED-{cond['key']}",
                "severity": "HIGH",
                "risk_type": "POTENTIALLY_DANGEROUS_CONDITIONS",
                "description": (
                    f"Trust policy statement uses negation operator '{cond['raw_operator']}' on condition key '{cond['key']}'. "
                    "In IAM trust policies, negation causes the condition to match ANY principal or value other than the specified target, "
                    "frequently resulting in accidental universal access."
                ),
                "remediation": f"Replace negated operator '{cond['raw_operator']}' with an explicit whitelist operator (e.g. StringEquals, ArnEquals).",
                "statement_index": statement_index,
            })

    # 6. Inverted MFA null check
    if conditions.get("mfa_inverted"):
        risks.append({
            "risk_id": "RISK-COND-MFA-INVERTED",
            "severity": "HIGH",
            "risk_type": "POTENTIALLY_DANGEROUS_CONDITIONS",
            "description": (
                "Trust policy uses 'Null: {aws:MultiFactorAuthPresent: true}'. "
                "In IAM condition logic, this condition evaluates to true when MFA is ABSENT, effectively allowing "
                "requests that lack MFA authentication."
            ),
            "remediation": "Use 'Bool: {aws:MultiFactorAuthPresent: true}' to require multi-factor authentication.",
            "statement_index": statement_index,
        })

    # 7. Unresolved conditions present
    if conditions.get("unresolved_conditions"):
        for uc in conditions["unresolved_conditions"]:
            risks.append({
                "risk_id": f"RISK-UNRESOLVED-{uc.get('operator', 'OP')}",
                "severity": "MEDIUM",
                "risk_type": "UNRESOLVED_POLICY_ELEMENTS",
                "description": f"Statement contains unresolved condition elements: {uc.get('reason')}",
                "remediation": "Review and verify unsupported condition syntax manually.",
                "statement_index": statement_index,
            })

    return risks


# ---------------------------------------------------------------------------
# Trust Policy Document Parser (Section 2, 3, 4, 5)
# ---------------------------------------------------------------------------

def parse_role_trust_policy(
    policy_doc: Union[str, Dict[str, Any]],
    role_arn_or_id: str,
    role_account_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Parse an entire AWS IAM role trust policy document.
    Produces deterministic, explainable trust intelligence across all statements.
    """
    if isinstance(policy_doc, str):
        try:
            doc_dict = json.loads(policy_doc)
        except (ValueError, TypeError) as exc:
            return {
                "is_valid": False,
                "rejection_reason": f"Malformed JSON in trust policy document: {exc}",
                "policy_hash": compute_policy_hash(policy_doc),
                "trusts": [],
                "unresolved_statements": [{"raw": str(policy_doc), "reason": f"JSON parse error: {exc}"}],
                "all_risks": [],
                "summary": {},
            }
    elif isinstance(policy_doc, dict):
        doc_dict = policy_doc
    else:
        return {
            "is_valid": False,
            "rejection_reason": f"Invalid policy document type; expected str or dict, got {type(policy_doc).__name__}.",
            "policy_hash": compute_policy_hash(str(policy_doc)),
            "trusts": [],
            "unresolved_statements": [{"raw": str(policy_doc), "reason": "Not a dict or str"}],
            "all_risks": [],
            "summary": {},
        }

    pol_hash = compute_policy_hash(doc_dict)

    # Determine target role account ID
    resolved_role_account = (role_account_id or "").strip()
    if not resolved_role_account and role_arn_or_id.startswith("arn:aws:iam::"):
        arn_match = AWS_ARN_RE.match(role_arn_or_id)
        if arn_match:
            resolved_role_account = arn_match.group("account_id").strip()
    if not resolved_role_account:
        resolved_role_account = "UNSCOPED"

    stmts = doc_dict.get("Statement")
    if stmts is None:
        return {
            "is_valid": False,
            "rejection_reason": "Trust policy document missing top-level 'Statement' element.",
            "policy_hash": pol_hash,
            "trusts": [],
            "unresolved_statements": [{"raw": doc_dict, "reason": "Missing Statement element"}],
            "all_risks": [],
            "summary": {},
        }

    if isinstance(stmts, dict):
        stmt_list = [stmts]
    elif isinstance(stmts, list):
        stmt_list = stmts
    else:
        return {
            "is_valid": False,
            "rejection_reason": f"Expected list or dict for Statement; got {type(stmts).__name__}.",
            "policy_hash": pol_hash,
            "trusts": [],
            "unresolved_statements": [{"raw": stmts, "reason": "Statement is not list or dict"}],
            "all_risks": [],
            "summary": {},
        }

    all_trusts: List[Dict[str, Any]] = []
    unresolved_stmts: List[Dict[str, Any]] = []
    all_risks: List[Dict[str, Any]] = []

    for idx, stmt in enumerate(stmt_list):
        if not isinstance(stmt, dict):
            unresolved_stmts.append({
                "statement_index": idx,
                "raw_statement": stmt,
                "reason": f"Statement item {idx} is not a dictionary.",
            })
            continue

        effect = str(stmt.get("Effect", "Allow")).strip()
        if effect.lower() == "deny":
            # Explicit Deny statement - record for visibility but does not grant trust
            all_trusts.append({
                "statement_index": idx,
                "sid": stmt.get("Sid"),
                "effect": "Deny",
                "action": stmt.get("Action"),
                "trusted_principal_raw": "DENY_ALL",
                "trusted_principal_normalized": "DENY_ALL",
                "trusted_principal_type": "deny-statement",
                "trusted_principal_scope": resolved_role_account,
                "trusted_principal_entity_type": "cloud-policy",
                "is_cross_account": False,
                "classification": "UNRESOLVED_TRUST",
                "conditions": [],
                "condition_summary": "Explicit Deny override",
                "unresolved_conditions": [],
                "risks": [],
                "is_risky": False,
                "statement_json": stmt,
                "notes": "Explicit Deny statement in trust policy document.",
            })
            continue

        # Validate Action
        action_val = stmt.get("Action")
        actions: List[str] = []
        if isinstance(action_val, list):
            actions = [str(a).strip().lower() for a in action_val]
        elif isinstance(action_val, str):
            actions = [action_val.strip().lower()]

        is_assume_role_action = any(a in STS_ASSUME_ROLE_ACTIONS or a.startswith("sts:assumerole") for a in actions)
        if not is_assume_role_action:
            unresolved_stmts.append({
                "statement_index": idx,
                "raw_statement": stmt,
                "reason": f"Statement action(s) {actions} do not include an STS assume role operation.",
            })
            continue

        # Parse conditions
        cond_res = parse_statement_conditions(stmt.get("Condition"))

        # Extract principals
        p_targets, p_unresolved = _extract_principal_targets(stmt.get("Principal"))
        for ur in p_unresolved:
            unresolved_stmts.append({
                "statement_index": idx,
                "raw_statement": stmt,
                "reason": ur,
            })

        for target in p_targets:
            cat = target["category"]
            raw_p = target["raw_value"]

            # Classify and normalize based on principal category
            if cat == "Wildcard":
                norm_res = normalize_cloud_identifier(
                    provider="aws",
                    entity_type="cloud-principal",
                    raw_native_id="*",
                )
                if cond_res["has_principal_org_id"]:
                    classification = "ORGANIZATION_RESTRICTED_TRUST"
                else:
                    classification = "WILDCARD_PRINCIPAL_TRUST"
                is_xacc = True

            elif cat == "Service":
                norm_res = normalize_cloud_identifier(
                    provider="aws",
                    entity_type="cloud-principal",
                    entity_subtype="service-principal",
                    raw_native_id=raw_p,
                )
                classification = "SERVICE_PRINCIPAL_TRUST"
                is_xacc = True  # Service principal account_scope_id is 'AWS', which differs from customer account

            elif cat == "Federated":
                # Check if OIDC/SAML ARN or generic domain
                norm_res = normalize_cloud_identifier(
                    provider="aws",
                    entity_type="cloud-resource",
                    entity_subtype="identity-provider",
                    raw_native_id=raw_p,
                )
                classification = "THIRD_PARTY_FEDERATION"
                # Federation is cross-boundary by definition
                is_xacc = True

            elif cat == "AWS":
                norm_res = normalize_cloud_identifier(
                    provider="aws",
                    entity_type="cloud-principal",
                    raw_native_id=raw_p,
                )
                if not norm_res["is_valid"]:
                    unresolved_stmts.append({
                        "statement_index": idx,
                        "raw_statement": stmt,
                        "principal": raw_p,
                        "reason": norm_res.get("rejection_reason", "Invalid AWS principal identifier."),
                    })
                    continue

                p_scope = norm_res.get("account_scope_id") or "UNSCOPED"
                if p_scope != "UNSCOPED" and resolved_role_account != "UNSCOPED" and p_scope == resolved_role_account:
                    classification = "SAME_ACCOUNT_TRUST"
                    is_xacc = False
                else:
                    if cond_res["has_principal_org_id"]:
                        classification = "ORGANIZATION_RESTRICTED_TRUST"
                    else:
                        classification = "EXTERNAL_ACCOUNT_TRUST"
                    is_xacc = True
            else:
                classification = "UNRESOLVED_TRUST"
                is_xacc = False
                norm_res = {"is_valid": False, "native_id": raw_p, "entity_subtype": "unknown", "account_scope_id": "UNSCOPED"}

            # Risk analysis
            risks = analyze_trust_risks(
                classification=classification,
                trusted_principal=norm_res["native_id"] if norm_res["is_valid"] else raw_p,
                conditions=cond_res,
                statement=stmt,
                statement_index=idx,
            )
            all_risks.extend(risks)

            # Determine entity type for the trusted principal
            if classification == "THIRD_PARTY_FEDERATION":
                target_entity_type = "cloud-resource"
            else:
                target_entity_type = "cloud-principal"

            # Explainable condition description with organizational caveats
            cond_notes = []
            if cond_res["has_principal_org_id"]:
                cond_notes.append(
                    f"Organization boundary condition present ('{','.join(cond_res['principal_org_ids'])}'); "
                    "membership unverified without supporting organization directory evidence."
                )
            if cond_res["has_external_id"]:
                cond_notes.append(
                    f"ExternalId condition present ('{','.join(cond_res['external_ids'])}'); "
                    "external ID requirement narrows invocation but is not cryptographic proof of trust security."
                )

            trust_entry = {
                "statement_index": idx,
                "sid": stmt.get("Sid"),
                "effect": "Allow",
                "action": actions,
                "trusted_principal_raw": raw_p,
                "trusted_principal_normalized": norm_res["native_id"] if norm_res["is_valid"] else raw_p,
                "trusted_principal_type": norm_res.get("entity_subtype") or "generic-principal",
                "trusted_principal_scope": norm_res.get("account_scope_id") or "UNSCOPED",
                "trusted_principal_entity_type": target_entity_type,
                "is_cross_account": is_xacc,
                "classification": classification,
                "conditions": cond_res["parsed_conditions"],
                "condition_summary": cond_res["summary"],
                "condition_notes": cond_notes,
                "unresolved_conditions": cond_res["unresolved_conditions"],
                "risks": risks,
                "is_risky": len(risks) > 0,
                "statement_json": stmt,
            }
            all_trusts.append(trust_entry)

    # Classifications count
    class_counts: Dict[str, int] = {}
    for t in all_trusts:
        c = t["classification"]
        class_counts[c] = class_counts.get(c, 0) + 1

    summary = {
        "total_trust_statements": len(all_trusts),
        "classifications": class_counts,
        "total_risks": len(all_risks),
        "critical_risks": sum(1 for r in all_risks if r["severity"] == "CRITICAL"),
        "high_risks": sum(1 for r in all_risks if r["severity"] == "HIGH"),
        "medium_risks": sum(1 for r in all_risks if r["severity"] == "MEDIUM"),
        "unresolved_statements_count": len(unresolved_stmts),
        "is_permissive": class_counts.get("WILDCARD_PRINCIPAL_TRUST", 0) > 0 or any(r["severity"] == "CRITICAL" for r in all_risks),
        "is_restricted": all(t.get("conditions") for t in all_trusts if t["classification"] != "UNRESOLVED_TRUST"),
    }

    return {
        "is_valid": True,
        "role_arn": role_arn_or_id,
        "role_account_id": resolved_role_account,
        "policy_hash": pol_hash,
        "trusts": all_trusts,
        "unresolved_statements": unresolved_stmts,
        "all_risks": all_risks,
        "summary": summary,
        "policy_document": doc_dict,
    }


# ---------------------------------------------------------------------------
# Relationship Synchronization & Graph Persistence (Section 6)
# ---------------------------------------------------------------------------

def sync_role_trust_policy(
    graph_db: Any,
    role_arn: str,
    trust_policy_doc: Union[str, Dict[str, Any]],
    *,
    role_canonical_name: Optional[str] = None,
    source_id: str = "cloud-posture",
    observed_at: Optional[str] = None,
    published_at: Optional[str] = None,
    collected_at: Optional[str] = None,
    evidence_snippet: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Parse a trust policy document and synchronize its trust relationships (CAN_ASSUME)
    into CTIGraphDB (schema v9).
    Never creates runtime ASSUMED_IDENTITY relationships.
    Idempotent: updates existing edges and validity intervals without duplication.
    Preserves timestamp provenance without cross-field derivation or synthetic defaults.
    """
    analysis = parse_role_trust_policy(trust_policy_doc, role_arn)
    if not analysis["is_valid"]:
        raise ValueError(f"Failed to parse trust policy for role '{role_arn}': {analysis.get('rejection_reason')}")

    role_account = analysis["role_account_id"]

    # 1. Upsert target role entity in entities and cloud_metadata
    cname = role_canonical_name or (role_arn.split("role/", 1)[1] if "role/" in role_arn else role_arn)
    role_entity_id, _ = graph_db.upsert_entity(
        entity_type="cloud-principal",
        canonical_name=cname,
        source_id=source_id,
        provider="aws",
        account_scope_id=role_account,
        entity_subtype="iam-role",
        native_id=role_arn,
    )

    synced_relationships: List[str] = []

    # 2. Upsert trusted principals and CAN_ASSUME relationships
    for trust in analysis["trusts"]:
        if trust.get("effect") == "Deny":
            continue
        if trust["classification"] == "UNRESOLVED_TRUST":
            continue

        p_norm = trust["trusted_principal_normalized"]
        p_sub = trust["trusted_principal_type"]
        p_scope = trust["trusted_principal_scope"]
        p_etype = trust["trusted_principal_entity_type"]

        # Canonical name for trusted entity
        if p_norm == "*":
            trusted_name = "AWS:*"
        elif "role/" in p_norm:
            trusted_name = p_norm.split("role/", 1)[1]
        elif "user/" in p_norm:
            trusted_name = p_norm.split("user/", 1)[1]
        elif ":root" in p_norm:
            trusted_name = f"AccountRoot-{p_scope}"
        else:
            trusted_name = p_norm

        trusted_entity_id, _ = graph_db.upsert_entity(
            entity_type=p_etype,
            canonical_name=trusted_name,
            source_id=source_id,
            provider="aws",
            account_scope_id=p_scope,
            entity_subtype=p_sub,
            native_id=p_norm,
        )

        # Snippet details
        snippet = (
            evidence_snippet
            or f"IAM Trust Policy for {role_arn}: statement allows {p_norm} to assume role. "
               f"Classification: {trust['classification']}. Conditions: {trust['condition_summary']}."
        )

        rel_attrs = {
            "trust_classification": trust["classification"],
            "condition_summary": trust["condition_summary"],
            "conditions": trust["conditions"],
            "risks": trust["risks"],
            "is_risky": trust["is_risky"],
            "is_cross_account": trust["is_cross_account"],
            "policy_hash": analysis["policy_hash"],
            "sid": trust.get("sid"),
            "unresolved_conditions": trust.get("unresolved_conditions", []),
        }

        # Upsert CAN_ASSUME edge with strict timestamp provenance
        rel_id, _ = graph_db.upsert_relationship(
            source_id=trusted_entity_id,
            relationship_type="CAN_ASSUME",
            target_id=role_entity_id,
            evidence_source_id=source_id,
            evidence_snippet=snippet,
            cross_account=trust["is_cross_account"],
            observed_at=observed_at,
            published_at=published_at,
            collected_at=collected_at,
            relationship_attributes=rel_attrs,
        )
        synced_relationships.append(rel_id)

    return {
        "role_entity_id": role_entity_id,
        "role_arn": role_arn,
        "policy_hash": analysis["policy_hash"],
        "synced_relationships": synced_relationships,
        "total_trusts": len(synced_relationships),
        "analysis": analysis,
    }


# ---------------------------------------------------------------------------
# Historical Trust Policy Comparison (Section 7)
# ---------------------------------------------------------------------------

def compare_trust_policies(
    previous_policy: Optional[Union[str, Dict[str, Any]]],
    current_policy: Union[str, Dict[str, Any]],
    role_arn: str,
    *,
    previous_observed_at: Optional[str] = None,
    current_observed_at: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Compare two historical snapshots of an IAM role's trust policy.
    Identifies:
      - REMOVED_TRUST (previously trusted, now removed)
      - NEWLY_INTRODUCED_TRUST (newly added in current policy)
      - CURRENTLY_CONFIGURED (retained across policies)
      - MODIFIED_CONDITIONS (same principal, changed conditions/risks)
      - UNKNOWN_HISTORICAL_STATE (if previous snapshot is missing)
    """
    curr_analysis = parse_role_trust_policy(current_policy, role_arn)

    if previous_policy is None:
        return {
            "role_arn": role_arn,
            "status": "UNKNOWN_HISTORICAL_STATE",
            "previous_observed_at": None,
            "current_observed_at": current_observed_at,
            "removed_trusts": [],
            "newly_introduced_trusts": [t["trusted_principal_normalized"] for t in curr_analysis["trusts"]],
            "retained_trusts": [],
            "modified_trusts": [],
            "current_analysis": curr_analysis,
            "notes": "No prior policy observation available for historical comparison.",
        }

    prev_analysis = parse_role_trust_policy(previous_policy, role_arn)

    prev_map = {t["trusted_principal_normalized"]: t for t in prev_analysis["trusts"]}
    curr_map = {t["trusted_principal_normalized"]: t for t in curr_analysis["trusts"]}

    removed: List[Dict[str, Any]] = []
    newly_introduced: List[Dict[str, Any]] = []
    retained: List[Dict[str, Any]] = []
    modified: List[Dict[str, Any]] = []

    for p_norm, p_trust in prev_map.items():
        if p_norm not in curr_map:
            removed.append({
                "principal": p_norm,
                "classification": p_trust["classification"],
                "previous_conditions": p_trust["condition_summary"],
                "status": "REMOVED_TRUST",
            })
        else:
            c_trust = curr_map[p_norm]
            if (
                p_trust["condition_summary"] != c_trust["condition_summary"]
                or len(p_trust["risks"]) != len(c_trust["risks"])
            ):
                modified.append({
                    "principal": p_norm,
                    "previous_classification": p_trust["classification"],
                    "current_classification": c_trust["classification"],
                    "previous_conditions": p_trust["condition_summary"],
                    "current_conditions": c_trust["condition_summary"],
                    "previous_risks_count": len(p_trust["risks"]),
                    "current_risks_count": len(c_trust["risks"]),
                    "status": "MODIFIED_CONDITIONS",
                })
            else:
                retained.append({
                    "principal": p_norm,
                    "classification": c_trust["classification"],
                    "conditions": c_trust["condition_summary"],
                    "status": "CURRENTLY_CONFIGURED",
                })

    for p_norm, c_trust in curr_map.items():
        if p_norm not in prev_map:
            newly_introduced.append({
                "principal": p_norm,
                "classification": c_trust["classification"],
                "conditions": c_trust["condition_summary"],
                "risks": c_trust["risks"],
                "status": "NEWLY_INTRODUCED_TRUST",
            })

    return {
        "role_arn": role_arn,
        "status": "COMPARISON_COMPLETE",
        "previous_observed_at": previous_observed_at,
        "current_observed_at": current_observed_at,
        "removed_trusts": removed,
        "newly_introduced_trusts": newly_introduced,
        "retained_trusts": retained,
        "modified_trusts": modified,
        "risk_delta": {
            "previous_risks": len(prev_analysis["all_risks"]),
            "current_risks": len(curr_analysis["all_risks"]),
            "net_risk_change": len(curr_analysis["all_risks"]) - len(prev_analysis["all_risks"]),
        },
        "previous_analysis": prev_analysis,
        "current_analysis": curr_analysis,
    }
