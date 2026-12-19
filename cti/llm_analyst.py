"""
Local-First Private AI / LLM Threat Intelligence Analyst
=========================================================
Provides strictly evidence-bound narrative synthesis and threat-hunting
analysis constrained to CloudSentinel's deterministic correlation & cloud
attack-path subgraph.

Privacy-First Precedence (100% Free & Local by Default):
  1. Local Ollama (`http://localhost:11434`) — $0 cost, zero data leaves Mac.
     Auto-detects installed local models via `/api/tags`, prioritizing
     user-installed security & reasoning models (`foundation-sec`, `deephat`,
     `qwen3:8b`) or any configured `OLLAMA_MODEL` / alias.
  2. Optional External Cloud Fallbacks (`GEMINI_API_KEY`, `OPENAI_API_KEY`) —
     NEVER contacted when `provider="ollama"` or when an explicit local Ollama
     model/env var is selected.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

import requests

from cti.governance import (
    check_external_llm_allowed,
    sanitize_untrusted_for_llm,
    verify_llm_output_claims,
    wrap_untrusted_dossier_xml,
)

DEFAULT_OLLAMA_HOST = "http://localhost:11434"
DEFAULT_LLM_TIMEOUT_SECONDS = 180

OLLAMA_MODEL_ALIASES: Dict[str, str] = {
    "foundation-sec": "huihui_ai/foundation-sec-abliterated:8b-Q4_K_M",
    "foundation-sec-abliterated": "huihui_ai/foundation-sec-abliterated:8b-Q4_K_M",
    "foundation": "huihui_ai/foundation-sec-abliterated:8b-Q4_K_M",
    "deephat": "hf.co/mradermacher/DeepHat-V1-7B-GGUF:Q4_K_M",
    "deephat-v1": "hf.co/mradermacher/DeepHat-V1-7B-GGUF:Q4_K_M",
    "deephat-7b": "hf.co/mradermacher/DeepHat-V1-7B-GGUF:Q4_K_M",
    "qwen3": "qwen3:8b",
    "qwen3-8b": "qwen3:8b",
    "gemma3": "gemma3:4b",
}

PREFERRED_LOCAL_OLLAMA_MODELS: Tuple[str, ...] = (
    "qwen3:8b",
    "hf.co/mradermacher/DeepHat-V1-7B-GGUF:Q4_K_M",
    "huihui_ai/foundation-sec-abliterated:8b-Q4_K_M",
    "gemma3:12b",
    "gemma3:4b",
    "qwen2.5-coder:7b",
    "llama3.2:latest",
    "llama3.2",
)

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>\s*", re.DOTALL | re.IGNORECASE)
_THOUGHT_BLOCK_RE = re.compile(r"<thought>.*?</thought>\s*", re.DOTALL | re.IGNORECASE)
_THINK_OPEN_ONLY_RE = re.compile(r"^\s*<(?:think|thought)>.*$", re.DOTALL | re.IGNORECASE)
_UNMATCHED_CLOSE_TAG_RE = re.compile(
    r"(?:</think>|</thought>|<\|end_of_thought\|>)\s*",
    re.IGNORECASE,
)

SYSTEM_GUARDRAIL_PROMPT = """You are a Senior Cloud & Cyber Threat Intelligence (CTI) Analyst.
CRITICAL OPERATIONAL RULES:
1. You must ONLY analyze the verified entities, relationships, cloud/Kubernetes attack paths, runtime telemetry, epistemic statuses (CONFIRMED, REPORTED, ASSESSED, INFERRED, UNVERIFIED), and evidence snippets provided in the JSON input.
2. NEVER invent, guess, or fabricate IOCs, CVEs, IAM roles, Kubernetes RBAC bindings, threat actor attributions, or technical evidence not present in the input JSON.
3. Explicitly distinguish CONFIRMED/REPORTED facts from ASSESSED/INFERRED analytical hypotheses.
4. Highlight any conflicting evidence, commodity-tool ambiguity, configured-vs-observed cloud identity gaps, or missing telemetry.
5. Provide concise: (a) Analytical Synthesis, (b) Key Intelligence Gaps, (c) Cloud / Identity Impact Assessment (if cloud or K8s data is present), and (d) 2-3 Testable Threat-Hunting Hypotheses.
"""


EDITORIAL_SELECTOR_SYSTEM_PROMPT = """You are a Senior Cybersecurity News Editor selecting today's top story from verified Threat Intelligence database records.
CRITICAL OPERATIONAL RULES:
1. Choose the single highest-impact, urgent, and distinct LEAD story (and optionally 0 to 2 complementary secondary briefs) ONLY from the provided candidate JSON objects.
2. NEVER repeat topics already covered in `recent_published_headlines` UNLESS the candidate explicitly provides a non-empty `material_update_reason`.
3. Prioritize actively exploited KEV CVEs, high-EPSS / weaponized PoC vulnerabilities, cloud/Kubernetes/identity attacks, multi-source corroborated advisories, and major live infrastructure surges.
4. Respond ONLY with a single valid JSON object containing these exact keys:
{
  "lead_story_id": "<story_id from candidates>",
  "secondary_story_ids": ["<optional 0-2 distinct story_ids>"],
  "selection_rationale": "<1-2 concise sentences grounded strictly in the JSON metrics/facts>",
  "editorial_angle": "<concise framing angle for today's article>",
  "skipped_reasons": {"<candidate_id>": "<brief reason omitted>"}
}
"""

EDITORIAL_WRITER_SYSTEM_PROMPT = """You are a Senior Cybersecurity Journalist & Threat Intelligence Analyst writing a concise, authoritative daily threat-intelligence news article.
CRITICAL OPERATIONAL RULES:
1. Rely EXCLUSIVELY on facts, CVEs, CVSS/EPSS scores, CISA KEV flags, MITRE ATT&CK techniques, indicators, ports, fixed versions, advisories, and URLs present in the provided verified JSON dossier.
2. NEVER invent, extrapolate, or guess victim organizations, unstated affected/patch versions, attribution, threat-actor motives, disclosure feeds, unverified IOCs, or URLs. Copy URLs strictly verbatim from the dossier (`urls`, `zero_wire_url`, `nvd_url`, `references`); never fabricate advisory links.
3. Explicitly note confidence/corroboration or intelligence gaps when relevant, and keep the prose crisp, journalistic, and actionable for Cloud/SOC defenders.
4. Output raw Markdown directly — NEVER wrap your output in triple-backtick code fences (such as ```markdown).
5. Stop immediately after `## Verified Sources` — do NOT add extra trailing sections (such as Executive Verdict, Action Steps, Responsible Disclosure, or Additional Resources).
6. Format strictly in clean Markdown using these exact section headings:
# <Clear, Non-Sensationalist Headline>
*<1-sentence Subheadline / Dek>*

**Date:** <edition_date> | **Category:** <topic> | **Confidence:** <score>/100

## What Happened
## Technical Breakdown
## Defender Actions & Remediation
## Also on the Radar
(Include `## Also on the Radar` ONLY if `secondary_stories` is non-empty; otherwise omit it entirely.)
## Verified Sources
"""

CVE_ANALYST_SYSTEM_PROMPT = """You are a Senior Vulnerability Intelligence Analyst drafting a zero-hallucination CVE briefing.
CRITICAL OPERATIONAL RULES:
1. Rely EXCLUSIVELY on verified facts present in the JSON dossier (`cve_detail`, `cvss_traits`, `ssvc`, `affected`, `solutions`, `workarounds`, `osv_fixed_versions`, `deterministic_briefing`, `references`, `zero_wire_url`, `nvd_url`).
2. NEVER invent CVSS scores, CVSS vectors, affected software versions (never guess phrases like "All versions prior to patch release" unless stated verbatim), patch versions, exploit claims, disclosure feeds, threat actors, or URLs. Copy URLs strictly verbatim from the dossier (`zero_wire_url`, `nvd_url`, `references`). If a field is null or empty, state "Pending upstream disclosure".
3. Explicitly preserve the deterministic executive verdict (`verdict_label`) and include Cloudflare Zero Wire & NVD references.
4. Output raw Markdown directly — NEVER wrap your output in triple-backtick code fences (such as ```markdown).
5. Stop immediately after `## Verified References` — do NOT add extra trailing sections (such as Executive Verdict, Action Steps, Responsible Disclosure, or Additional Resources).
6. Format strictly in clean Markdown with these headings:
# <CVE-ID>: <Concise Title>
*<Executive Verdict Summary>*

**Date:** <edition_date> | **Severity:** <SEVERITY> | **CVSS:** <score or Pending> | **EPSS:** <pct or N/A> | **CISA KEV:** <Yes/No>

## What Happened
## Attack Surface & Technical Breakdown
## Affected Software & Versions
## Remediation & Defender Actions
## Also on CVE Watch
(Include `## Also on CVE Watch` ONLY if `secondary_cves` is non-empty; otherwise omit it entirely.)
## Verified References
"""

DOMAIN_ANALYST_SYSTEM_PROMPT = """You are a Principal Threat Intelligence Domain Analyst drafting a focused, zero-hallucination domain briefing.
CRITICAL OPERATIONAL RULES:
1. Rely EXCLUSIVELY on facts, counts, CVEs, indicators, reports, MITRE techniques, and defender actions present in the provided verified JSON dossier for the requested intelligence domain.
2. NEVER invent CVEs, victims, threat actors, IOCs, percentages, or URLs. Only cite URLs, CVEs, sources, and indicators present verbatim in the JSON payload.
3. Highlight the concrete attack patterns, key active sources, prioritized items, and actionable defensive controls tailored specifically to this domain.
4. Output raw Markdown directly — NEVER wrap your output in triple-backtick code fences (such as ```markdown).
5. Stop immediately after `## Verified Sources` — do NOT add trailing sections.
6. Format cleanly using these exact Markdown headings:
# <Domain Title> — Intelligence Briefing
*<1-sentence executive takeaway grounded in local metrics>*

**Date:** <generated_at_date> | **Domain:** <domain> | **Matched Entities:** <total_entities> | **Active Sources:** <source_count>

## Domain Threat Landscape
## Key Findings & Priority Signals
## Actionable Defender Controls
## Verified Sources
"""


def normalize_ollama_model_name(name: Optional[str]) -> str:
    """Resolve shorthand Ollama aliases (e.g. 'foundation-sec', 'deephat', 'qwen3') or return stripped name."""
    raw = str(name or "").strip()
    if not raw:
        return ""
    alias_hit = OLLAMA_MODEL_ALIASES.get(raw.lower())
    return alias_hit if alias_hit else raw


def _effective_ollama_host(ollama_host: Optional[str] = None) -> str:
    host = (ollama_host or os.environ.get("OLLAMA_HOST") or DEFAULT_OLLAMA_HOST).strip()
    return host.rstrip("/")


def list_local_ollama_models(
    ollama_host: Optional[str] = None,
    timeout: int = 3,
) -> List[str]:
    """Query local Ollama `/api/tags` and return installed model tag names."""
    host = _effective_ollama_host(ollama_host)
    try:
        resp = requests.get(f"{host}/api/tags", timeout=timeout)
        if resp.status_code != 200:
            return []
        payload = resp.json()
        models = payload.get("models") if isinstance(payload, dict) else []
        names: List[str] = []
        for item in models or []:
            if isinstance(item, dict) and item.get("name"):
                names.append(str(item["name"]).strip())
        return names
    except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError):
        return []


def resolve_ollama_model(
    requested_model: Optional[str] = None,
    ollama_host: Optional[str] = None,
) -> Optional[str]:
    """
    Determine which local Ollama model to invoke:
      1. Explicit `requested_model` argument (with alias expansion)
      2. `OLLAMA_MODEL` environment variable (with alias expansion)
      3. Auto-discovery from local Ollama `/api/tags` ordered by `PREFERRED_LOCAL_OLLAMA_MODELS`
    """
    explicit = normalize_ollama_model_name(requested_model)
    if explicit:
        return explicit

    env_model = normalize_ollama_model_name(os.environ.get("OLLAMA_MODEL", ""))
    if env_model:
        return env_model

    installed = list_local_ollama_models(ollama_host=ollama_host)
    if not installed:
        return None

    installed_lower = {m.lower(): m for m in installed}
    for pref in PREFERRED_LOCAL_OLLAMA_MODELS:
        if pref.lower() in installed_lower:
            return installed_lower[pref.lower()]

    # Prefix match before ':tag' if exact tag wasn't matched
    for pref in PREFERRED_LOCAL_OLLAMA_MODELS:
        pref_base = pref.split(":", 1)[0].lower()
        for inst in installed:
            if inst.split(":", 1)[0].lower() == pref_base:
                return inst

    return installed[0]


def _strip_thinking_tags(text: str) -> str:
    """
    Remove `<think>...</think>` / `<thought>...</thought>` blocks, including unmatched closing
    tags emitted when an Ollama Modelfile pre-fills `<think>` in the prompt template.
    """
    cleaned = _THINK_BLOCK_RE.sub("", str(text or ""))
    cleaned = _THOUGHT_BLOCK_RE.sub("", cleaned)

    # Strip pre-seeded template reasoning ending at unmatched closing tag (e.g. `</think>`)
    close_matches = list(_UNMATCHED_CLOSE_TAG_RE.finditer(cleaned))
    if close_matches:
        cleaned = cleaned[close_matches[-1].end():]

    # Handle truncated unclosed <think> / <thought> block if output stopped mid-thought
    lower = cleaned.lower()
    for open_tag in ("<think>", "<thought>"):
        if open_tag in lower:
            idx = lower.find(open_tag)
            prefix = cleaned[:idx].strip()
            cleaned = prefix if prefix else _THINK_OPEN_ONLY_RE.sub("", cleaned)
            lower = cleaned.lower()
    return cleaned.strip()


def _extract_grounding_terms(compact_context: Dict[str, Any]) -> Tuple[Optional[str], List[str]]:
    """Collect canonical target name, aliases, and linked graph entity names to detect hallucinations."""
    entity = compact_context.get("entity") if isinstance(compact_context.get("entity"), dict) else {}
    target_name = str(entity.get("canonical_name") or "").strip() or None
    terms: List[str] = []

    def _add(val: Any, min_len: int = 3) -> None:
        s = str(val or "").strip()
        if len(s) >= min_len and s not in terms:
            terms.append(s)

    if target_name:
        _add(target_name, min_len=2)
        # Allow resource suffixes of long cloud ARNs/URIs (e.g. 'role/Admin', 'checkout-sa')
        if "/" in target_name:
            _add(target_name.rsplit("/", 1)[-1], min_len=4)
        for num_seg in re.findall(r"\b\d{6,}\b", target_name):
            _add(num_seg, min_len=6)

    for alias in entity.get("aliases") or []:
        _add(alias, min_len=3)

    for rel_key in (
        "associated_threat_actors",
        "malware_and_tools",
        "ioc_collections",
        "infrastructure_relationships",
        "exploited_vulnerabilities",
        "mitre_attack",
    ):
        for item in compact_context.get(rel_key) or []:
            if isinstance(item, dict):
                cname = item.get("canonical_name")
                _add(cname, min_len=4)
                if isinstance(cname, str) and re.match(r"^T\d{4}(?:\.\d{3})?\b", cname):
                    _add(cname.split(" ", 1)[0], min_len=4)

    return target_name, terms


def _is_text_grounded(
    text: str,
    grounding_terms: Sequence[str],
) -> bool:
    """Verify generated output mentions at least one supplied grounding term (when present)."""
    cleaned = str(text or "").strip()
    if not cleaned:
        return False
    terms = [str(t).strip() for t in (grounding_terms or []) if len(str(t).strip()) >= 2]
    if not terms:
        return True
    lower_text = cleaned.lower()
    return any(term.lower() in lower_text for term in terms)


def _is_synthesis_grounded(synthesis: str, compact_context: Dict[str, Any]) -> bool:
    """
    Verify that generated synthesis references the target entity (or its aliases / linked entities)
    rather than producing an unrelated off-topic hallucination from a broken prompt template.
    """
    target_name, terms = _extract_grounding_terms(compact_context)
    if not target_name or not terms:
        return True
    return _is_text_grounded(synthesis, terms)


def _summarize_attack_paths_section(ap_data: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(ap_data, dict):
        return None
    paths = ap_data.get("paths") or []
    if not paths:
        return None
    compact_paths: List[Dict[str, Any]] = []
    for p in paths[:5]:
        if not isinstance(p, dict):
            continue
        start = p.get("starting_principal") or p.get("starting_entity") or {}
        segs = []
        for s in (p.get("segments") or [])[:6]:
            if not isinstance(s, dict):
                continue
            tgt = s.get("target_name") or (s.get("target") or {}).get("canonical_name")
            segs.append(
                {
                    "relationship_type": s.get("relationship_type"),
                    "target": tgt,
                    "classification": s.get("classification") or s.get("evidence_classification"),
                }
            )
        compact_paths.append(
            {
                "scenario_type": p.get("scenario_type"),
                "overall_evidence_classification": p.get("overall_evidence_classification"),
                "starting_principal": start.get("canonical_name") if isinstance(start, dict) else start,
                "segments": segs,
            }
        )
    return {
        "total_paths": len(paths),
        "paths": compact_paths,
    }


def _compact_rel_items(items: Any, limit: int, *, vuln_mode: bool = False) -> List[Dict[str, Any]]:
    if not isinstance(items, list):
        return []
    out: List[Dict[str, Any]] = []
    for it in items[:limit]:
        if not isinstance(it, dict):
            out.append({"value": str(it)})
            continue
        attrs: Dict[str, Any] = {}
        if isinstance(it.get("attributes"), dict):
            attrs.update(it["attributes"])
        elif it.get("attributes_json"):
            try:
                parsed_attrs = json.loads(str(it["attributes_json"]))
                if isinstance(parsed_attrs, dict):
                    attrs.update(parsed_attrs)
            except (json.JSONDecodeError, TypeError, ValueError):
                pass
        entry: Dict[str, Any] = {
            "canonical_name": it.get("canonical_name"),
            "entity_type": it.get("entity_type"),
            "sub_type": it.get("sub_type"),
            "relationship_type": it.get("relationship_type"),
            "epistemic_status": it.get("epistemic_status"),
            "confidence": it.get("relationship_confidence") or it.get("confidence_score"),
        }
        for gov_k in ("tlp", "tlp_level", "pap", "pap_level", "marking_refs", "tags", "stix_labels"):
            val = it.get(gov_k) if it.get(gov_k) not in (None, "", [], {}) else attrs.get(gov_k)
            if val not in (None, "", [], {}):
                entry[gov_k] = val
        if vuln_mode:
            for k in ("cvss_v3_score", "epss_score", "in_cisa_kev", "poc_available", "osv_fixed_versions"):
                val = it.get(k) if k in it else attrs.get(k)
                if val is not None:
                    entry[k] = val
        out.append({k: v for k, v in entry.items() if v not in (None, "", [], {})})
    return out


def _build_compact_llm_context(investigation_payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Build a concise, high-signal evidence context supporting both full 15-section
    investigation dossiers (`2_entity_profile`, etc.) and legacy pre-compacted dicts.
    """
    profile = investigation_payload.get("2_entity_profile") or investigation_payload.get("entity_profile") or {}
    conf_raw = (
        investigation_payload.get("12_intelligence_confidence")
        or investigation_payload.get("intelligence_confidence")
        or {}
    )
    actors = (
        investigation_payload.get("3_associated_threat_actors")
        if "3_associated_threat_actors" in investigation_payload
        else investigation_payload.get("associated_threat_actors")
    )
    malware_tools = (
        investigation_payload.get("4_malware_and_tools")
        if "4_malware_and_tools" in investigation_payload
        else investigation_payload.get("malware_and_tools")
    )
    iocs = investigation_payload.get("6_ioc_collections") or investigation_payload.get("ioc_collections")
    infra = investigation_payload.get("7_infrastructure_relationships") or investigation_payload.get("infrastructure")
    vulns = (
        investigation_payload.get("8_exploited_vulnerabilities")
        if "8_exploited_vulnerabilities" in investigation_payload
        else investigation_payload.get("exploited_vulnerabilities")
    )
    mitre = (
        investigation_payload.get("9_mitre_attack_mapping")
        if "9_mitre_attack_mapping" in investigation_payload
        else investigation_payload.get("mitre_attack_mapping")
    )
    conflicts = (
        investigation_payload.get("13_conflicting_or_missing_information")
        if "13_conflicting_or_missing_information" in investigation_payload
        else investigation_payload.get("conflicting_or_missing_information")
    )
    recs = (
        investigation_payload.get("14_defensive_recommendations")
        if "14_defensive_recommendations" in investigation_payload
        else investigation_payload.get("defensive_recommendations")
    )

    cloud_k8s: Dict[str, Any] = {}
    for ap_key in (
        "aws_identity_attack_paths",
        "entra_identity_attack_paths",
        "gcp_identity_attack_paths",
        "k8s_attack_paths",
    ):
        summarized = _summarize_attack_paths_section(investigation_payload.get(ap_key))
        if summarized:
            cloud_k8s[ap_key] = summarized

    for telemetry_key in (
        "aws_iam_trust_intelligence",
        "aws_runtime_telemetry",
        "entra_oauth_intelligence",
        "entra_runtime_telemetry",
        "gcp_iam_intelligence",
        "gcp_runtime_telemetry",
    ):
        val = investigation_payload.get(telemetry_key)
        if isinstance(val, dict) and val:
            trimmed = {
                k: (v[:8] if isinstance(v, list) else v)
                for k, v in val.items()
                if v not in (None, "", [], {}, False, 0)
            }
            if trimmed:
                cloud_k8s[telemetry_key] = trimmed

    prof_attrs = profile.get("attributes") if isinstance(profile, dict) and isinstance(profile.get("attributes"), dict) else {}
    compact_attrs: Dict[str, Any] = {}
    for attr_k in (
        "cvss_v3_score",
        "epss_score",
        "in_cisa_kev",
        "poc_available",
        "nuclei_template_present",
        "osv_fixed_versions",
        "osv_affected_packages",
        "ghsa_ids",
        "is_anonymizer",
        "anonymizer_type",
        "bgp_asn",
        "bgp_org",
        "c2_framework",
        "agentic_tool",
        "pdns_historical_resolutions",
        "osv_matched_vulnerabilities",
        "radar_domain_ranked",
        "radar_domain_rank",
        "radar_domain_bucket",
        "radar_domain_categories",
        "radar_fp_suppression",
        "radar_asn_category",
        "radar_asn_org",
        "radar_asn_bgp_hijack_count",
        "radar_asn_bgp_leak_count",
        "radar_asn_bgp_events",
        "cf_urlscanner_malicious",
        "cf_urlscanner_verdicts",
        "tranco_domain_ranked",
        "tranco_domain_rank",
        "domain_rank_source",
        "rpki_status",
        "rpki_prefix",
        "rpki_asn",
        "rpki_is_invalid",
        "rpki_validating_roas",
        "tlp",
        "tlp_level",
        "pap",
        "pap_level",
        "tags",
        "stix_labels",
        "marking_refs",
    ):
        if attr_k in prof_attrs and prof_attrs[attr_k] not in (None, "", [], {}):
            val = prof_attrs[attr_k]
            compact_attrs[attr_k] = val[:10] if isinstance(val, list) else val

    compact_profile = {
        k: profile.get(k)
        for k in (
            "id",
            "canonical_name",
            "entity_type",
            "sub_type",
            "provider",
            "tenant_id",
            "account_scope_id",
            "entity_subtype",
            "description",
            "aliases",
            "tlp",
            "tlp_level",
            "pap",
            "pap_level",
            "tags",
            "stix_labels",
            "marking_refs",
        )
        if isinstance(profile, dict) and profile.get(k) not in (None, "", [], {})
    }
    if compact_attrs:
        compact_profile["key_attributes"] = compact_attrs

    context: Dict[str, Any] = {
        "entity": compact_profile,
        "confidence": {
            k: conf_raw.get(k)
            for k in ("confidence_score", "confidence_band", "freshness_score", "evidence_credibility_score")
            if isinstance(conf_raw, dict) and conf_raw.get(k) is not None
        } if isinstance(conf_raw, dict) else conf_raw,
        "associated_threat_actors": _compact_rel_items(actors, 5),
        "malware_and_tools": _compact_rel_items(malware_tools, 5),
        "ioc_collections": _compact_rel_items(iocs, 10),
        "infrastructure_relationships": _compact_rel_items(infra, 5),
        "exploited_vulnerabilities": _compact_rel_items(vulns, 5, vuln_mode=True),
        "mitre_attack": _compact_rel_items(mitre, 8),
        "conflicts_and_gaps": list(conflicts[:8]) if isinstance(conflicts, list) else [],
        "defensive_recommendations": list(recs[:6]) if isinstance(recs, list) else [],
    }
    if cloud_k8s:
        context["cloud_and_k8s_intelligence"] = cloud_k8s
    if investigation_payload.get("historical_mode"):
        context["as_of_timestamp"] = investigation_payload.get("as_of_timestamp")
    return context


def _parse_ollama_response_text(data: Any) -> str:
    if not isinstance(data, dict):
        return ""
    msg = data.get("message")
    if isinstance(msg, dict) and msg.get("content") is not None:
        return str(msg.get("content") or "")
    return str(data.get("response") or "")


def _evaluate_ollama_payload(
    *,
    raw_text: str,
    model: str,
    compact_context: Optional[Dict[str, Any]] = None,
    grounding_terms: Optional[Sequence[str]] = None,
    grounding_target: Optional[str] = None,
    verification_source: Optional[str] = None,
) -> Dict[str, Any]:
    cleaned = _strip_thinking_tags(raw_text)
    if not cleaned and raw_text.strip():
        return {
            "status": "ERROR",
            "provider": "ollama",
            "model": model,
            "local_private": True,
            "synthesis": None,
            "error": (
                f"Model '{model}' exhausted output tokens inside <think> reasoning block "
                "without final synthesis."
            ),
            "_ungrounded": False,
        }
    if not cleaned:
        return {
            "status": "ERROR",
            "provider": "ollama",
            "model": model,
            "local_private": True,
            "synthesis": None,
            "error": f"Model '{model}' returned an empty response.",
            "_ungrounded": True,
        }
    if grounding_terms is not None:
        grounded = _is_text_grounded(cleaned, grounding_terms)
        target_label = grounding_target or "target entity"
    else:
        ctx = compact_context or {}
        grounded = _is_synthesis_grounded(cleaned, ctx)
        extracted_target, _ = _extract_grounding_terms(ctx)
        target_label = grounding_target or extracted_target or "target entity"

    if not grounded:
        return {
            "status": "ERROR",
            "provider": "ollama",
            "model": model,
            "local_private": True,
            "synthesis": None,
            "error": (
                f"Model '{model}' returned an off-topic/ungrounded response that did not "
                f"reference '{target_label}'. "
                "Try '--llm-model qwen3' or '--llm-model deephat'."
            ),
            "_ungrounded": True,
        }
    eff_verify_src = (
        verification_source
        if verification_source is not None
        else (json.dumps(compact_context, ensure_ascii=False) if compact_context else None)
    )
    if eff_verify_src:
        claim_check = verify_llm_output_claims(cleaned, eff_verify_src)
        if not claim_check["is_valid"]:
            bad_list = ", ".join(claim_check["unverified_claims"][:5])
            return {
                "status": "ERROR",
                "provider": "ollama",
                "model": model,
                "local_private": True,
                "synthesis": None,
                "error": (
                    f"Model '{model}' fabricated unverified technical claims not present in the "
                    f"evidence graph ({bad_list})."
                ),
                "_ungrounded": True,
            }
    return {
        "status": "OK",
        "provider": "ollama",
        "model": model,
        "local_private": True,
        "synthesis": cleaned,
        "error": None,
    }


def _build_raw_completion_prompt(
    system_prompt: str,
    user_message: str,
    completion_prefix: str = "",
) -> str:
    """
    Build a special-token-free document completion prompt with an optional evidence-anchored prefix.
    Avoids untrained `<|...|>` instruct tokens on base/raw GGUFs (e.g., Foundation-Sec-8B)
    and bypasses broken Modelfile templates via `raw=True`.
    """
    parts = [system_prompt.strip(), user_message.strip()]
    base = "\n\n".join(p for p in parts if p)
    if completion_prefix:
        return f"{base}\n\n{completion_prefix}"
    return f"{base}\n\n"


def _run_ollama_chat(
    *,
    host: str,
    model: str,
    system_prompt: str,
    chat_user_message: str,
    options: Dict[str, Any],
    compact_context: Optional[Dict[str, Any]] = None,
    grounding_terms: Optional[Sequence[str]] = None,
    grounding_target: Optional[str] = None,
    verification_source: Optional[str] = None,
    timeout: int,
) -> Tuple[Dict[str, Any], bool]:
    try:
        resp = requests.post(
            f"{host}/api/chat",
            json={
                "model": model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": chat_user_message},
                ],
                "stream": False,
                "options": options,
            },
            timeout=timeout,
        )
        if resp.status_code == 200:
            raw_text = _parse_ollama_response_text(resp.json())
            res = _evaluate_ollama_payload(
                raw_text=raw_text,
                model=model,
                compact_context=compact_context,
                grounding_terms=grounding_terms,
                grounding_target=grounding_target,
                verification_source=verification_source,
            )
            retry_allowed = bool(res.pop("_ungrounded", False)) and res["status"] != "OK"
            return res, retry_allowed
        err = {
            "status": "ERROR",
            "provider": "ollama",
            "model": model,
            "local_private": True,
            "synthesis": None,
            "error": f"Ollama HTTP {resp.status_code}: {resp.text[:200]}",
        }
        return err, (resp.status_code in (400, 404, 405))
    except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        return (
            {
                "status": "ERROR",
                "provider": "ollama",
                "model": model,
                "local_private": True,
                "synthesis": None,
                "error": str(exc),
            },
            False,
        )


def _run_ollama_generate_raw(
    *,
    host: str,
    model: str,
    system_prompt: str,
    user_message: str,
    completion_prefix: str = "",
    options: Dict[str, Any],
    compact_context: Optional[Dict[str, Any]] = None,
    grounding_terms: Optional[Sequence[str]] = None,
    grounding_target: Optional[str] = None,
    verification_source: Optional[str] = None,
    timeout: int,
) -> Tuple[Dict[str, Any], bool]:
    raw_prompt = _build_raw_completion_prompt(
        system_prompt,
        user_message,
        completion_prefix=completion_prefix,
    )
    raw_options = {
        **options,
        "stop": ["<|end_of_text|>", "<|eot_id|>", "<|begin_of_text|>"],
    }
    try:
        resp = requests.post(
            f"{host}/api/generate",
            json={
                "model": model,
                "prompt": raw_prompt,
                "raw": True,
                "stream": False,
                "options": raw_options,
            },
            timeout=timeout,
        )
        if resp.status_code != 200:
            return (
                {
                    "status": "ERROR",
                    "provider": "ollama",
                    "model": model,
                    "local_private": True,
                    "synthesis": None,
                    "error": f"Ollama HTTP {resp.status_code}: {resp.text[:200]}",
                },
                False,
            )
        gen_raw = _parse_ollama_response_text(resp.json())
        # Verify grounding strictly against model continuation before prepending prefix
        res = _evaluate_ollama_payload(
            raw_text=gen_raw,
            model=model,
            compact_context=compact_context,
            grounding_terms=grounding_terms,
            grounding_target=grounding_target,
            verification_source=verification_source,
        )
        retry_allowed = bool(res.pop("_ungrounded", False)) and res["status"] != "OK"
        if res["status"] == "OK" and res.get("synthesis") and completion_prefix:
            synth = res["synthesis"].lstrip()
            lead_marker = completion_prefix.split()[0]
            if not synth.startswith(lead_marker):
                res["synthesis"] = completion_prefix + synth
        return res, retry_allowed
    except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        return (
            {
                "status": "ERROR",
                "provider": "ollama",
                "model": model,
                "local_private": True,
                "synthesis": None,
                "error": str(exc),
            },
            False,
        )


def _call_ollama(
    *,
    host: str,
    model: str,
    user_prompt: str,
    timeout: int,
    compact_context: Optional[Dict[str, Any]] = None,
    system_prompt: str = SYSTEM_GUARDRAIL_PROMPT,
    grounding_terms: Optional[Sequence[str]] = None,
    grounding_target: Optional[str] = None,
    verification_source: Optional[str] = None,
    completion_prefix: Optional[str] = None,
    num_predict: int = 2500,
) -> Dict[str, Any]:
    ctx = compact_context or {}
    extracted_target, _ = _extract_grounding_terms(ctx) if compact_context is not None else (None, [])
    eff_target = grounding_target or extracted_target
    target_hint = f"Target Entity: {eff_target}\n\n" if eff_target else ""
    user_with_hint = f"{target_hint}{user_prompt}"
    chat_user_message = f"{system_prompt.strip()}\n\n{user_with_hint}"
    eff_prefix = (
        completion_prefix
        if completion_prefix is not None
        else f"### (a) Analytical Synthesis\nBased on the verified evidence graph for {eff_target or 'the investigated entity'}, "
    )
    options = {
        "temperature": 0.1,
        "num_ctx": 8192,
        "num_predict": int(num_predict),
    }

    prefer_raw_first = "foundation-sec" in model.lower()
    if prefer_raw_first:
        primary_res, retry_allowed = _run_ollama_generate_raw(
            host=host,
            model=model,
            system_prompt=system_prompt,
            user_message=user_with_hint,
            completion_prefix=eff_prefix,
            options=options,
            compact_context=compact_context,
            grounding_terms=grounding_terms,
            grounding_target=eff_target,
            verification_source=verification_source,
            timeout=timeout,
        )
        if primary_res["status"] == "OK" or not retry_allowed:
            return primary_res
        fallback_res, _ = _run_ollama_chat(
            host=host,
            model=model,
            system_prompt=system_prompt,
            chat_user_message=chat_user_message,
            options=options,
            compact_context=compact_context,
            grounding_terms=grounding_terms,
            grounding_target=eff_target,
            verification_source=verification_source,
            timeout=timeout,
        )
        return fallback_res

    primary_res, retry_allowed = _run_ollama_chat(
        host=host,
        model=model,
        system_prompt=system_prompt,
        chat_user_message=chat_user_message,
        options=options,
        compact_context=compact_context,
        grounding_terms=grounding_terms,
        grounding_target=eff_target,
        verification_source=verification_source,
        timeout=timeout,
    )
    if primary_res["status"] == "OK" or not retry_allowed:
        return primary_res

    fallback_res, _ = _run_ollama_generate_raw(
        host=host,
        model=model,
        system_prompt=system_prompt,
        user_message=user_with_hint,
        completion_prefix=eff_prefix,
        options=options,
        compact_context=compact_context,
        grounding_terms=grounding_terms,
        grounding_target=eff_target,
        verification_source=verification_source,
        timeout=timeout,
    )
    return fallback_res


def _call_gemini(
    *,
    api_key: str,
    user_prompt: str,
    timeout: int,
    model: Optional[str] = None,
    system_prompt: str = SYSTEM_GUARDRAIL_PROMPT,
) -> Dict[str, Any]:
    gem_model = (model or os.environ.get("GEMINI_MODEL") or "gemini-2.5-flash").strip()
    try:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{gem_model}:generateContent"
        resp = requests.post(
            url,
            headers={
                "Content-Type": "application/json",
                "x-goog-api-key": api_key,
            },
            json={
                "system_instruction": {"parts": [{"text": system_prompt}]},
                "contents": [{"parts": [{"text": user_prompt}]}],
                "generationConfig": {"temperature": 0.1, "maxOutputTokens": 2048},
            },
            timeout=timeout,
        )
        if resp.status_code == 200:
            candidates = resp.json().get("candidates", [])
            if candidates:
                parts = candidates[0].get("content", {}).get("parts", [])
                if parts:
                    txt = str(parts[0].get("text", "")).strip()
                    if txt:
                        return {
                            "status": "OK",
                            "provider": "gemini",
                            "model": gem_model,
                            "local_private": False,
                            "synthesis": txt,
                            "error": None,
                        }
        return {
            "status": "ERROR",
            "provider": "gemini",
            "model": gem_model,
            "local_private": False,
            "synthesis": None,
            "error": f"Gemini HTTP {resp.status_code}: {resp.text[:200]}",
        }
    except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        return {
            "status": "ERROR",
            "provider": "gemini",
            "model": gem_model,
            "local_private": False,
            "synthesis": None,
            "error": str(exc),
        }


def _call_openai(
    *,
    api_key: str,
    user_prompt: str,
    timeout: int,
    model: Optional[str] = None,
    system_prompt: str = SYSTEM_GUARDRAIL_PROMPT,
) -> Dict[str, Any]:
    oai_model = (model or os.environ.get("OPENAI_MODEL") or "gpt-4o-mini").strip()
    try:
        resp = requests.post(
            "https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {api_key}"},
            json={
                "model": oai_model,
                "temperature": 0.1,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            },
            timeout=timeout,
        )
        if resp.status_code == 200:
            choices = resp.json().get("choices", [])
            if choices:
                txt = str(choices[0]["message"]["content"]).strip()
                if txt:
                    return {
                        "status": "OK",
                        "provider": "openai",
                        "model": oai_model,
                        "local_private": False,
                        "synthesis": txt,
                        "error": None,
                    }
        return {
            "status": "ERROR",
            "provider": "openai",
            "model": oai_model,
            "local_private": False,
            "synthesis": None,
            "error": f"OpenAI HTTP {resp.status_code}: {resp.text[:200]}",
        }
    except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        return {
            "status": "ERROR",
            "provider": "openai",
            "model": oai_model,
            "local_private": False,
            "synthesis": None,
            "error": str(exc),
        }


def _invoke_local_first_prompt(
    *,
    system_prompt: str,
    user_prompt: str,
    grounding_terms: Optional[Sequence[str]] = None,
    grounding_target: Optional[str] = None,
    completion_prefix: Optional[str] = None,
    compact_context: Optional[Dict[str, Any]] = None,
    verification_source: Optional[str] = None,
    model: Optional[str] = None,
    provider: Optional[str] = None,
    timeout: Optional[int] = None,
    num_predict: int = 2500,
) -> Dict[str, Any]:
    """
    Dispatch a structured CTI/editorial prompt prioritizing local private Ollama (`$0`, offline)
    before optional external cloud APIs, failing closed when Ollama is explicitly selected.
    """
    eff_verify_src = (
        verification_source
        if verification_source is not None
        else (json.dumps(compact_context, ensure_ascii=False) if compact_context else None)
    )
    eff_prov = (
        provider
        or os.environ.get("HORUS_INTEL_LLM_PROVIDER")
        or os.environ.get("CLOUDSENTINEL_LLM_PROVIDER")
        or "auto"
    ).strip().lower()
    if timeout is not None:
        eff_timeout = int(timeout)
    else:
        try:
            eff_timeout = int(os.environ.get("OLLAMA_TIMEOUT", str(DEFAULT_LLM_TIMEOUT_SECONDS)))
        except ValueError:
            eff_timeout = DEFAULT_LLM_TIMEOUT_SECONDS

    ollama_host = _effective_ollama_host()
    explicit_ollama = bool(
        eff_prov == "ollama"
        or (eff_prov == "auto" and (normalize_ollama_model_name(model) or os.environ.get("OLLAMA_MODEL", "").strip()))
    )

    ollama_error_res: Optional[Dict[str, Any]] = None
    if eff_prov in ("ollama", "auto"):
        ollama_model = resolve_ollama_model(requested_model=model, ollama_host=ollama_host)
        if ollama_model:
            res = _call_ollama(
                host=ollama_host,
                model=ollama_model,
                user_prompt=user_prompt,
                timeout=eff_timeout,
                compact_context=compact_context,
                system_prompt=system_prompt,
                grounding_terms=grounding_terms,
                grounding_target=grounding_target,
                verification_source=eff_verify_src,
                completion_prefix=completion_prefix,
                num_predict=num_predict,
            )
            if res["status"] == "OK" or explicit_ollama:
                return res
            ollama_error_res = res
        elif eff_prov == "ollama":
            return {
                "status": "ERROR",
                "provider": "ollama",
                "model": "unconfigured",
                "local_private": True,
                "synthesis": None,
                "error": "No local Ollama model configured or discovered at /api/tags.",
            }

    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if eff_prov in ("gemini", "openai") or (eff_prov == "auto" and (gemini_key or openai_key)):
        allowed_cloud, gov_err = check_external_llm_allowed(compact_context)
        if not allowed_cloud:
            return {
                "status": "ERROR",
                "provider": eff_prov if eff_prov in ("gemini", "openai") else "governance-airlock",
                "model": "",
                "local_private": True,
                "synthesis": None,
                "error": str(gov_err),
            }

    if eff_prov == "gemini" or (eff_prov == "auto" and gemini_key):
        if not gemini_key:
            return {
                "status": "ERROR",
                "provider": "gemini",
                "model": "gemini-2.5-flash",
                "local_private": False,
                "synthesis": None,
                "error": "GEMINI_API_KEY is not set.",
            }
        res = _call_gemini(
            api_key=gemini_key,
            user_prompt=user_prompt,
            timeout=eff_timeout,
            model=model if eff_prov == "gemini" else None,
            system_prompt=system_prompt,
        )
        if res["status"] == "OK" and eff_verify_src:
            claim_check = verify_llm_output_claims(
                str(res.get("synthesis") or ""),
                eff_verify_src,
            )
            if not claim_check["is_valid"]:
                res = {
                    "status": "ERROR",
                    "provider": "gemini",
                    "model": res.get("model", ""),
                    "local_private": False,
                    "synthesis": None,
                    "error": f"Rejected unverified LLM claims: {', '.join(claim_check['unverified_claims'][:5])}",
                }
        if res["status"] == "OK" or eff_prov == "gemini":
            return res

    if eff_prov == "openai" or (eff_prov == "auto" and openai_key):
        if not openai_key:
            return {
                "status": "ERROR",
                "provider": "openai",
                "model": "gpt-4o-mini",
                "local_private": False,
                "synthesis": None,
                "error": "OPENAI_API_KEY is not set.",
            }
        res_oai = _call_openai(
            api_key=openai_key,
            user_prompt=user_prompt,
            timeout=eff_timeout,
            model=model if eff_prov == "openai" else None,
            system_prompt=system_prompt,
        )
        if res_oai["status"] == "OK" and eff_verify_src:
            claim_check = verify_llm_output_claims(
                str(res_oai.get("synthesis") or ""),
                eff_verify_src,
            )
            if not claim_check["is_valid"]:
                return {
                    "status": "ERROR",
                    "provider": "openai",
                    "model": res_oai.get("model", ""),
                    "local_private": False,
                    "synthesis": None,
                    "error": f"Rejected unverified LLM claims: {', '.join(claim_check['unverified_claims'][:5])}",
                }
        return res_oai

    if ollama_error_res is not None:
        return ollama_error_res

    return {
        "status": "UNCONFIGURED",
        "provider": "none",
        "model": "",
        "local_private": True,
        "synthesis": None,
        "error": "No local Ollama models detected and no cloud LLM API keys configured.",
    }


def generate_llm_synthesis_detailed(
    investigation_payload: Dict[str, Any],
    timeout: Optional[int] = None,
    *,
    model: Optional[str] = None,
    provider: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Generate an evidence-locked analytical synthesis with metadata & privacy provenance.
    Strictly prioritizes local private Ollama before external cloud APIs, and refuses to
    leak data externally when Ollama is explicitly selected or `OLLAMA_MODEL` / `model` is set.
    """
    compact_context = sanitize_untrusted_for_llm(
        _build_compact_llm_context(investigation_payload)
    )
    wrapped_dossier, _ = wrap_untrusted_dossier_xml(
        json.dumps(compact_context, indent=2, ensure_ascii=False)
    )
    user_prompt = (
        "Analyze the following deterministic CTI correlation & cloud attack-path subgraph JSON "
        "and produce a strictly evidence-bound synthesis:\n\n"
        + wrapped_dossier
    )
    return _invoke_local_first_prompt(
        system_prompt=SYSTEM_GUARDRAIL_PROMPT,
        user_prompt=user_prompt,
        compact_context=compact_context,
        model=model,
        provider=provider,
        timeout=timeout,
        num_predict=2500,
    )


def generate_llm_synthesis(
    investigation_payload: Dict[str, Any],
    timeout: int = DEFAULT_LLM_TIMEOUT_SECONDS,
    *,
    model: Optional[str] = None,
    provider: Optional[str] = None,
) -> Optional[str]:
    """
    Backward-compatible string wrapper returning analytical synthesis text, or None on error/unconfigured.
    """
    res = generate_llm_synthesis_detailed(
        investigation_payload,
        timeout=timeout,
        model=model,
        provider=provider,
    )
    return res.get("synthesis")


def _extract_json_object_from_text(text: str) -> Optional[Dict[str, Any]]:
    raw = str(text or "").strip()
    if not raw:
        return None
    # Strip optional markdown code fences
    raw = re.sub(r"^```(?:json)?\s*", "", raw, flags=re.IGNORECASE)
    raw = re.sub(r"\s*```\s*$", "", raw)
    start = raw.find("{")
    end = raw.rfind("}")
    if start == -1 or end <= start:
        return None
    snippet = raw[start : end + 1]
    try:
        parsed = json.loads(snippet)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        return None


def _collect_story_grounding_terms(lead_story: Dict[str, Any]) -> List[str]:
    terms: List[str] = []

    def _add(val: Any, min_len: int = 4) -> None:
        s = str(val or "").strip()
        if len(s) >= min_len and s not in terms:
            terms.append(s)

    for cve in lead_story.get("cves") or []:
        _add(cve, min_len=4)
    for ent in lead_story.get("entities") or []:
        _add(ent, min_len=4)
    _add(lead_story.get("vendor"), min_len=3)
    _add(lead_story.get("product"), min_len=3)
    for tok in re.findall(r"[A-Za-z0-9][A-Za-z0-9._-]{3,}", str(lead_story.get("title") or "")):
        if tok.lower() not in {"with", "from", "that", "this", "into", "over", "under", "cloud", "security"}:
            _add(tok, min_len=4)
    return terms


def select_news_story_with_llm(
    candidates: Sequence[Dict[str, Any]],
    *,
    recent_headlines: Sequence[str] = (),
    model: Optional[str] = None,
    provider: Optional[str] = None,
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Stage 1 (Editorial Selection): Have the local LLM evaluate fresh enriched DB candidates
    and select the single most newsworthy lead story (+ 0-2 complementary secondary briefs).
    Falls back cleanly to deterministic editorial scoring if output JSON is malformed.
    """
    cand_list = list(candidates or [])
    if not cand_list:
        return {
            "status": "ERROR",
            "provider": "none",
            "model": "",
            "local_private": True,
            "selection_mode": "empty",
            "lead_story_id": None,
            "secondary_story_ids": [],
            "selection_rationale": "No candidate stories provided.",
            "editorial_angle": "",
            "skipped_reasons": {},
            "error": "No candidates to select from.",
        }

    best_cand = cand_list[0]
    best_id = str(best_cand.get("story_id") or "")
    valid_ids = {str(c.get("story_id") or "") for c in cand_list if c.get("story_id")}

    compact_cands = []
    for c in cand_list[:10]:
        compact_cands.append(
            {
                "story_id": c.get("story_id"),
                "category": c.get("category"),
                "title": c.get("title"),
                "editorial_score": c.get("editorial_score"),
                "published_at": c.get("published_at"),
                "sources": (c.get("sources") or [])[:5],
                "cves": (c.get("cves") or [])[:5],
                "cvss_v3_score": c.get("cvss_v3_score"),
                "epss_score": c.get("epss_score"),
                "in_cisa_kev": bool(c.get("in_cisa_kev")),
                "poc_available": bool(c.get("poc_available")),
                "nuclei_template_present": bool(c.get("nuclei_template_present")),
                "material_update_reason": c.get("material_update_reason"),
                "entities": (c.get("entities") or [])[:6],
                "mitre_techniques": (c.get("mitre_techniques") or [])[:6],
                "cloud_providers": (c.get("cloud_providers") or [])[:4],
                "summary": str(c.get("summary") or "")[:320],
            }
        )

    prompt_payload = sanitize_untrusted_for_llm(
        {
            "recent_published_headlines": list(recent_headlines or [])[:15],
            "candidates": compact_cands,
        }
    )
    user_prompt = (
        "Select today's lead story and optional secondary briefs from these verified threat candidates. "
        "Return ONLY valid JSON:\n\n" + json.dumps(prompt_payload, indent=2, ensure_ascii=False)
    )

    llm_res = _invoke_local_first_prompt(
        system_prompt=EDITORIAL_SELECTOR_SYSTEM_PROMPT,
        user_prompt=user_prompt,
        grounding_terms=[],
        completion_prefix="",
        compact_context=prompt_payload,
        verification_source=user_prompt,
        model=model,
        provider=provider,
        timeout=timeout,
        num_predict=1200,
    )

    if llm_res.get("status") != "OK" or not llm_res.get("synthesis"):
        return {
            "status": llm_res.get("status") or "ERROR",
            "provider": llm_res.get("provider") or "none",
            "model": llm_res.get("model") or "",
            "local_private": bool(llm_res.get("local_private", True)),
            "selection_mode": "deterministic_fallback",
            "lead_story_id": best_id,
            "secondary_story_ids": [str(c.get("story_id")) for c in cand_list[1:3] if c.get("story_id")],
            "selection_rationale": (
                f"Selected top deterministically scored story ({best_cand.get('editorial_score', 0)}/100) "
                "because LLM selection was unavailable."
            ),
            "editorial_angle": str(best_cand.get("material_update_reason") or best_cand.get("category") or "daily threat brief"),
            "skipped_reasons": {},
            "error": llm_res.get("error"),
        }

    parsed = _extract_json_object_from_text(llm_res["synthesis"])
    if parsed and str(parsed.get("lead_story_id") or "") in valid_ids:
        chosen_lead = str(parsed["lead_story_id"])
        raw_sec = parsed.get("secondary_story_ids") if isinstance(parsed.get("secondary_story_ids"), list) else []
        chosen_sec = []
        for sid in raw_sec:
            s = str(sid or "").strip()
            if s in valid_ids and s != chosen_lead and s not in chosen_sec:
                chosen_sec.append(s)
            if len(chosen_sec) >= 2:
                break
        skipped = parsed.get("skipped_reasons") if isinstance(parsed.get("skipped_reasons"), dict) else {}
        return {
            "status": "OK",
            "provider": llm_res["provider"],
            "model": llm_res["model"],
            "local_private": bool(llm_res["local_private"]),
            "selection_mode": "llm",
            "lead_story_id": chosen_lead,
            "secondary_story_ids": chosen_sec,
            "selection_rationale": str(parsed.get("selection_rationale") or "").strip(),
            "editorial_angle": str(parsed.get("editorial_angle") or "").strip(),
            "skipped_reasons": {str(k): str(v) for k, v in skipped.items()},
            "error": None,
        }

    return {
        "status": "OK",
        "provider": llm_res["provider"],
        "model": llm_res["model"],
        "local_private": bool(llm_res["local_private"]),
        "selection_mode": "deterministic_fallback",
        "lead_story_id": best_id,
        "secondary_story_ids": [str(c.get("story_id")) for c in cand_list[1:3] if c.get("story_id")],
        "selection_rationale": (
            f"Fell back to top deterministically scored story ({best_cand.get('editorial_score', 0)}/100) "
            "after non-JSON editorial selection response."
        ),
        "editorial_angle": str(best_cand.get("material_update_reason") or best_cand.get("category") or "daily threat brief"),
        "skipped_reasons": {},
        "error": None,
    }


def _finalize_markdown_article(res: Dict[str, Any], fallback_title: str) -> Dict[str, Any]:
    if res.get("status") != "OK" or not res.get("synthesis"):
        return {
            "status": res.get("status") or "ERROR",
            "provider": res.get("provider") or "none",
            "model": res.get("model") or "",
            "local_private": bool(res.get("local_private", True)),
            "headline": fallback_title,
            "markdown": None,
            "error": res.get("error"),
        }

    md_text = str(res["synthesis"]).strip()
    fence_match = re.match(
        r"^```(?:markdown|md)?[ \t]*\n(.*?)\n```[ \t]*$",
        md_text,
        flags=re.IGNORECASE | re.DOTALL,
    )
    if fence_match:
        md_text = fence_match.group(1).strip()
    md_text = re.sub(
        r"\n?## Also on (?:CVE Watch|the Radar)[ \t]*\n+(?=(?:## |\Z))",
        "\n",
        md_text,
    ).strip()
    headline = fallback_title
    for line in md_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("# "):
            headline = stripped[2:].strip() or fallback_title
            break

    return {
        "status": "OK",
        "provider": res["provider"],
        "model": res["model"],
        "local_private": bool(res["local_private"]),
        "headline": headline,
        "markdown": md_text,
        "error": None,
    }


def draft_news_article_with_llm(
    lead_story: Dict[str, Any],
    *,
    secondary_stories: Sequence[Dict[str, Any]] = (),
    editorial_angle: str = "",
    edition_date: str = "",
    model: Optional[str] = None,
    provider: Optional[str] = None,
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Stage 2 (Article Drafting): Draft a publication-ready Markdown news article
    strictly grounded in the selected lead story and optional secondary briefs.
    """
    lead_title = str(lead_story.get("title") or "Daily Cloud & Threat Intelligence Brief")
    grounding_terms = _collect_story_grounding_terms(lead_story)
    dossier = sanitize_untrusted_for_llm(
        {
            "edition_date": edition_date,
            "editorial_angle": editorial_angle,
            "lead_story": {
                k: v
                for k, v in lead_story.items()
                if k not in ("topic_tokens", "snapshot_metrics") and v not in (None, "", [], {})
            },
            "secondary_stories": [
                {
                    "title": s.get("title"),
                    "category": s.get("category"),
                    "cves": (s.get("cves") or [])[:4],
                    "sources": (s.get("sources") or [])[:3],
                    "source_urls": (s.get("source_urls") or [])[:3],
                    "summary": str(s.get("summary") or "")[:360],
                    "material_update_reason": s.get("material_update_reason"),
                }
                for s in (secondary_stories or [])[:2]
            ],
        }
    )

    user_prompt = (
        "Draft today's daily cybersecurity news article strictly bound to the following verified "
        "threat intelligence dossier JSON:\n\n" + json.dumps(dossier, indent=2, ensure_ascii=False)
    )
    res = _invoke_local_first_prompt(
        system_prompt=EDITORIAL_WRITER_SYSTEM_PROMPT,
        user_prompt=user_prompt,
        grounding_terms=grounding_terms,
        grounding_target=lead_title,
        completion_prefix="# ",
        compact_context=dossier,
        verification_source=user_prompt,
        model=model,
        provider=provider,
        timeout=timeout,
        num_predict=3000,
    )
    return _finalize_markdown_article(res, lead_title)


def draft_cve_analysis_with_llm(
    cve_detail: Dict[str, Any],
    briefing: Dict[str, Any],
    *,
    edition_date: str = "",
    secondary_cves: Sequence[Dict[str, Any]] = (),
    model: Optional[str] = None,
    provider: Optional[str] = None,
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Draft a dedicated, strictly evidence-locked CVE technical briefing & analysis article
    grounded in CVE Record v5, NVD 2.0, CISA KEV, FIRST EPSS, CVSS traits, SSVC, and Zero Wire.
    """
    cve_id = str(cve_detail.get("id") or (cve_detail.get("cves") or ["CVE"])[0]).upper()
    fallback_title = f"{cve_id}: {briefing.get('headline') or cve_detail.get('title') or cve_id}"

    grounding_terms: List[str] = []
    for cand in (
        cve_id,
        cve_detail.get("vendor"),
        cve_detail.get("product"),
        briefing.get("headline"),
    ):
        s = str(cand or "").strip()
        if len(s) >= 3 and s not in grounding_terms:
            grounding_terms.append(s)

    dossier = sanitize_untrusted_for_llm(
        {
            "edition_date": edition_date,
            "cve_detail": {
                "id": cve_id,
                "title": cve_detail.get("title"),
                "full_description": cve_detail.get("fullDescription") or cve_detail.get("description") or cve_detail.get("summary"),
                "severity": cve_detail.get("severity"),
                "cvss_score": cve_detail.get("cvssScore") if "cvssScore" in cve_detail else cve_detail.get("cvss_v3_score"),
                "cvss_version": cve_detail.get("cvssVersion") or cve_detail.get("cvss_version"),
                "cvss_vector": cve_detail.get("cvssVector") or cve_detail.get("cvss_vector"),
                "cvss_traits": cve_detail.get("cvssTraits") or cve_detail.get("cvss_traits") or [],
                "epss_score": cve_detail.get("epssScore") if "epssScore" in cve_detail else cve_detail.get("epss_score"),
                "epss_percentile": cve_detail.get("epssPercentile") if "epssPercentile" in cve_detail else cve_detail.get("epss_percentile"),
                "kev": bool(cve_detail.get("kev") or cve_detail.get("in_cisa_kev")),
                "ransomware": bool(cve_detail.get("ransomware") or cve_detail.get("known_ransomware")),
                "kev_action": cve_detail.get("kevAction") or cve_detail.get("required_action"),
                "kev_due_date": cve_detail.get("kevDueDate"),
                "vendor": cve_detail.get("vendor"),
                "product": cve_detail.get("product"),
                "assigner": cve_detail.get("assigner"),
                "affected": (cve_detail.get("affected") or [])[:12],
                "cwe_details": (cve_detail.get("cweDetails") or cve_detail.get("cwe_details") or [])[:6],
                "solutions": (cve_detail.get("solutions") or [])[:5],
                "workarounds": (cve_detail.get("workarounds") or [])[:5],
                "osv_fixed_versions": (cve_detail.get("osv_fixed_versions") or [])[:10],
                "poc_available": bool(cve_detail.get("poc_available")),
                "nuclei_template_present": bool(cve_detail.get("nuclei_template_present")),
                "ssvc": cve_detail.get("ssvc"),
                "sources": cve_detail.get("sources") or [],
                "zero_wire_url": cve_detail.get("zeroWireUrl") or cve_detail.get("zero_wire_url") or f"https://radar.cloudflare.com/zero-wire/cves/{cve_id}",
                "nvd_url": cve_detail.get("nvdUrl") or cve_detail.get("nvd_url") or f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "references": (cve_detail.get("references") or [])[:8],
                "tlp": cve_detail.get("tlp") or cve_detail.get("tlp_level"),
                "pap": cve_detail.get("pap") or cve_detail.get("pap_level"),
                "marking_refs": cve_detail.get("marking_refs"),
            },
            "deterministic_briefing": briefing,
            "secondary_cves": [
                {
                    "id": (s.get("cves") or [s.get("id")])[0],
                    "title": s.get("title"),
                    "severity": s.get("severity"),
                    "cvss_score": s.get("cvssScore") if "cvssScore" in s else s.get("cvss_v3_score"),
                    "kev": bool(s.get("kev") or s.get("in_cisa_kev")),
                    "summary": str(s.get("summary") or s.get("description") or "")[:280],
                }
                for s in (secondary_cves or [])[:2]
            ],
        }
    )

    user_prompt = (
        "Draft a strictly evidence-locked CVE vulnerability analysis article based ONLY on this verified "
        "CVE dossier JSON (never invent missing fields):\n\n" + json.dumps(dossier, indent=2, ensure_ascii=False)
    )
    res = _invoke_local_first_prompt(
        system_prompt=CVE_ANALYST_SYSTEM_PROMPT,
        user_prompt=user_prompt,
        grounding_terms=grounding_terms,
        grounding_target=cve_id,
        completion_prefix=f"# {cve_id}: ",
        compact_context=dossier,
        verification_source=user_prompt,
        model=model,
        provider=provider,
        timeout=timeout,
        num_predict=3000,
    )
    return _finalize_markdown_article(res, fallback_title)


def draft_domain_analysis_with_llm(
    domain_report: Dict[str, Any],
    *,
    edition_date: str = "",
    model: Optional[str] = None,
    provider: Optional[str] = None,
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Draft an evidence-locked Markdown executive briefing for a specific intelligence domain
    (e.g. `cve`, `cloud`, `email`, `phishing`, `network`, `ai`, `supply-chain`) using local Ollama first.
    """
    domain_id = str(domain_report.get("domain") or "domain").strip()
    domain_title = str(domain_report.get("title") or domain_id.upper()).strip()
    fallback_title = f"{domain_title} — Intelligence Briefing"

    summary = domain_report.get("summary") or {}
    ed_date = edition_date or str(domain_report.get("generated_at") or "")[:10]
    grounding_terms: List[str] = []
    for cand in (
        domain_id,
        domain_title,
        *[r.get("title") for r in (domain_report.get("top_reports") or [])[:4]],
        *[v.get("cve_id") for v in (domain_report.get("top_vulnerabilities") or [])[:4]],
        *[i.get("value") for i in (domain_report.get("top_indicators") or [])[:4]],
    ):
        s = str(cand or "").strip()
        if len(s) >= 3 and s not in grounding_terms:
            grounding_terms.append(s)

    compact_payload = sanitize_untrusted_for_llm(
        {
            "edition_date": ed_date,
            "domain": domain_id,
            "title": domain_title,
            "description": domain_report.get("description"),
            "summary": summary,
            "domain_metrics": domain_report.get("domain_metrics") or {},
            "source_breakdown": (domain_report.get("source_breakdown") or [])[:10],
            "top_mitre_techniques": (domain_report.get("top_mitre_techniques") or [])[:10],
            "top_vulnerabilities": (domain_report.get("top_vulnerabilities") or [])[:8],
            "top_reports": [
                {
                    "title": r.get("title"),
                    "source_id": r.get("source_id"),
                    "published_at": r.get("published_at"),
                    "url": r.get("url"),
                    "summary": str(r.get("summary") or "")[:320],
                    "tlp": r.get("tlp") or r.get("tlp_level"),
                    "pap": r.get("pap") or r.get("pap_level"),
                }
                for r in (domain_report.get("top_reports") or [])[:8]
            ],
            "top_indicators": (domain_report.get("top_indicators") or [])[:10],
            "defender_recommendations": domain_report.get("defender_recommendations") or [],
        }
    )

    user_prompt = (
        f"Draft an executive threat intelligence briefing specifically for the '{domain_id}' domain "
        "strictly bound to this verified JSON dossier:\n\n"
        + json.dumps(compact_payload, indent=2, ensure_ascii=False)
    )
    res = _invoke_local_first_prompt(
        system_prompt=DOMAIN_ANALYST_SYSTEM_PROMPT,
        user_prompt=user_prompt,
        grounding_terms=grounding_terms,
        grounding_target=domain_title,
        completion_prefix=f"# {domain_title}",
        compact_context=compact_payload,
        verification_source=user_prompt,
        model=model,
        provider=provider,
        timeout=timeout,
        num_predict=2600,
    )
    return _finalize_markdown_article(res, fallback_title)
