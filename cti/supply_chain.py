"""
Enterprise Software Supply-Chain, SBOM, Lockfile, OpenVEX & CI Workflow Scanner
===============================================================================
Zero-dependency multi-ecosystem supply-chain analyzer supporting:
  - CycloneDX (1.4–1.6 JSON) & SPDX (2.2–2.3 JSON) SBOM ingestion
  - Native Lockfiles & Manifests: `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`,
    `requirements.txt`, `poetry.lock`, `uv.lock`, `Cargo.lock`, `go.mod`, `go.sum`, `pom.xml`
  - Package URL (`pkg:...`) canonicalization & parsing
  - OpenVEX / CycloneDX VEX `not_affected` exploitability suppression
  - GitHub Actions `.github/workflows/*.yml` mutable-tag (`@v4` vs 40-SHA) CI supply-chain audit
  - Hybrid offline Horus-Intel graph (`ghsa-malware`, `openssf-malicious-packages`, `ox-radar`)
    + batched OSV `/v1/querybatch` correlation
"""

from __future__ import annotations

import json
import sqlite3
import requests
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote, unquote

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
DEPS_DEV_PACKAGE_URL = "https://api.deps.dev/v3/systems/{system}/packages/{package}"
DEPS_DEV_VERSION_URL = "https://api.deps.dev/v3/systems/{system}/packages/{package}/versions/{version}"
DEPS_DEV_PROJECT_URL = "https://api.deps.dev/v3/projects/{project_id}"

_DEPS_DEV_SYSTEMS: Dict[str, str] = {
    "npm": "npm",
    "pypi": "pypi",
    "go": "go",
    "golang": "go",
    "crates.io": "cargo",
    "cargo": "cargo",
    "maven": "maven",
    "nuget": "nuget",
}

_PURL_TYPE_TO_ECOSYSTEM: Dict[str, str] = {
    "npm": "npm",
    "pypi": "PyPI",
    "golang": "Go",
    "go": "Go",
    "cargo": "crates.io",
    "crates": "crates.io",
    "maven": "Maven",
    "nuget": "NuGet",
    "gem": "RubyGems",
}

_ECOSYSTEM_TO_PURL_TYPE: Dict[str, str] = {
    "npm": "npm",
    "pypi": "pypi",
    "go": "golang",
    "golang": "golang",
    "crates.io": "cargo",
    "cargo": "cargo",
    "maven": "maven",
    "nuget": "nuget",
    "rubygems": "gem",
}

_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_GHA_USES_RE = re.compile(r"^\s*(?:-\s*)?uses\s*:\s*['\"]?([^'\"#\s]+)['\"]?", re.IGNORECASE)
_REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]+\])?\s*(?:==|===|~=>=|<=|>=)\s*([A-Za-z0-9_.\-+!]+)")
_TOML_PKG_BLOCK_RE = re.compile(r"\[\[package\]\](.*?)(?=\n\[\[|\Z)", re.DOTALL)
_TOML_KV_RE = re.compile(r'^\s*(name|version)\s*=\s*"([^"]+)"', re.MULTILINE)
_YARN_HEADER_RE = re.compile(r'^"?(@?[^@\s",]+)@[^":\n]+"?:?\s*$')
_YARN_VERSION_RE = re.compile(r'^\s+version\s+"?([^"\s]+)"?\s*$')
_PNPM_PKG_RE = re.compile(r"^\s{2,4}'?/?(@?[^@'(/\s]+)@([0-9][^'(:;\s]*)'?:")
_GO_REQ_RE = re.compile(r"^\s*([A-Za-z0-9_.\-/]+\.[A-Za-z0-9_.\-/]+)\s+v([0-9][^\s/+]+)")
_VER_SPLIT_RE = re.compile(r"[.\-_+]")


def parse_version_tuple(version_str: str) -> Tuple[Tuple[int, ...], str]:
    """Parse SemVer / PEP 440 version string into `(numeric_parts, prerelease_tag)`."""
    raw = str(version_str or "").strip().lstrip("vV")
    if not raw:
        return (0,), ""
    core = raw
    pre = ""
    if "-" in raw:
        core_part, pre_part = raw.split("-", 1)
        if re.match(r"^[0-9]+(?:\.[0-9]+)*$", core_part):
            core, pre = core_part, pre_part.lower()
    nums: List[int] = []
    for seg in _VER_SPLIT_RE.split(core):
        if not seg:
            continue
        m_num = re.match(r"^(\d+)(.*)$", seg)
        if m_num:
            nums.append(int(m_num.group(1)))
            if m_num.group(2) and not pre:
                pre = m_num.group(2).lower()
        else:
            if not pre:
                pre = seg.lower()
    return (tuple(nums) if nums else (0,), pre)


def compare_versions(a: str, b: str) -> int:
    """Compare two version strings cleanly without external deps: `-1` (a < b), `0`, `1` (a > b)."""
    na, pre_a = parse_version_tuple(a)
    nb, pre_b = parse_version_tuple(b)
    max_len = max(len(na), len(nb))
    pa = na + (0,) * (max_len - len(na))
    pb = nb + (0,) * (max_len - len(nb))
    if pa < pb:
        return -1
    if pa > pb:
        return 1
    if not pre_a and pre_b:
        return 1
    if pre_a and not pre_b:
        return -1
    if pre_a < pre_b:
        return -1
    if pre_a > pre_b:
        return 1
    return 0


def is_version_vulnerable(
    installed_ver: str,
    *,
    fixed_versions: Sequence[str] = (),
    affected_ranges: Sequence[Dict[str, Any]] = (),
) -> Tuple[bool, Optional[str]]:
    """
    Determine whether `installed_ver` falls within any vulnerable range or below a fixed release.
    Returns `(is_vulnerable, rationale)`.
    """
    ver = str(installed_ver or "").strip()
    if not ver:
        return False, None

    for rng in affected_ranges or ():
        if not isinstance(rng, dict):
            continue
        exact_v = str(rng.get("version") or "").strip()
        less_than = str(
            rng.get("lessThan") or rng.get("lt") or rng.get("versionEndExcluding") or ""
        ).strip()
        less_eq = str(
            rng.get("lessThanOrEqual") or rng.get("lte") or rng.get("versionEndIncluding") or ""
        ).strip()
        ge_v = str(
            rng.get("greaterThanOrEqual") or rng.get("gte") or rng.get("versionStartIncluding") or ""
        ).strip()
        gt_v = str(
            rng.get("greaterThan") or rng.get("gt") or rng.get("versionStartExcluding") or ""
        ).strip()
        status = str(rng.get("status") or "affected").strip().lower()
        if status in ("unaffected", "fixed"):
            continue
        if ge_v and compare_versions(ver, ge_v) < 0:
            continue
        if gt_v and compare_versions(ver, gt_v) <= 0:
            continue
        if less_than:
            if compare_versions(ver, less_than) < 0:
                return True, f"{ver} < fixed {less_than}"
            continue
        if less_eq:
            if compare_versions(ver, less_eq) <= 0:
                return True, f"{ver} <= vulnerable {less_eq}"
            continue
        if exact_v and exact_v not in ("0", "*") and compare_versions(ver, exact_v) == 0:
            return True, f"{ver} == affected {exact_v}"
        if ge_v or gt_v:
            bound = f">={ge_v}" if ge_v else f">{gt_v}"
            return True, f"{ver} matches open-ended range {bound}"

    clean_fixed = [str(f).strip() for f in (fixed_versions or ()) if str(f or "").strip()]
    if clean_fixed:
        inst_major = parse_version_tuple(ver)[0][0]
        same_major = [f for f in clean_fixed if parse_version_tuple(f)[0][0] == inst_major]
        candidates = same_major or [min(clean_fixed, key=lambda x: parse_version_tuple(x))]
        for fix_v in sorted(candidates, key=lambda x: parse_version_tuple(x)):
            if compare_versions(ver, fix_v) < 0:
                return True, f"{ver} < fixed {fix_v}"
        return False, None

    return False, None


def _extract_cpe_package_specs(vattrs: Dict[str, Any]) -> List[Tuple[str, List[Dict[str, Any]]]]:
    """Extract package names and NVD 2.0 CPE version ranges from `cpe_matches` or `configurations`."""
    raw_matches: List[Dict[str, Any]] = []
    for item in vattrs.get("cpe_matches") or []:
        if isinstance(item, dict):
            raw_matches.append(item)
    for cfg in vattrs.get("configurations") or []:
        if not isinstance(cfg, dict):
            continue
        for node in cfg.get("nodes") or []:
            if not isinstance(node, dict):
                continue
            for cm in node.get("cpeMatch") or []:
                if isinstance(cm, dict):
                    raw_matches.append(cm)

    specs: List[Tuple[str, List[Dict[str, Any]]]] = []
    for cm in raw_matches:
        if cm.get("vulnerable") is False:
            continue
        crit = str(cm.get("criteria") or "").strip()
        if not crit.lower().startswith("cpe:2.3:"):
            continue
        parts = crit.split(":")
        if len(parts) < 6:
            continue
        product = parts[4].strip().lower()
        cpe_ver = parts[5].strip()
        if not product or product in ("*", "-"):
            continue
        rng: Dict[str, Any] = {}
        for k in (
            "versionStartIncluding",
            "versionStartExcluding",
            "versionEndExcluding",
            "versionEndIncluding",
        ):
            if cm.get(k):
                rng[k] = str(cm[k]).strip()
        if not rng and cpe_ver not in ("", "*", "-"):
            rng["version"] = cpe_ver
        if rng:
            specs.append((product, [rng]))
    return specs


def normalize_ecosystem(raw: str) -> str:
    low = str(raw or "").strip().lower()
    return _PURL_TYPE_TO_ECOSYSTEM.get(low, str(raw or "PyPI").strip())


def build_purl(ecosystem: str, name: str, version: str = "") -> str:
    """Build a canonical Package URL (`pkg:type/namespace/name@version`)."""
    ptype = _ECOSYSTEM_TO_PURL_TYPE.get(ecosystem.strip().lower(), ecosystem.strip().lower() or "generic")
    clean_name = name.strip()
    if ptype == "pypi":
        clean_name = re.sub(r"[-_.]+", "-", clean_name).lower()
    if ptype == "maven" and ":" in clean_name:
        group_id, artifact_id = clean_name.split(":", 1)
        path = f"{quote(group_id, safe='')}/{quote(artifact_id, safe='')}"
    elif ptype == "npm" and clean_name.startswith("@") and "/" in clean_name:
        scope, pkg = clean_name.split("/", 1)
        path = f"{quote(scope, safe='')}/{quote(pkg, safe='')}"
    else:
        path = "/".join(quote(seg, safe="") for seg in clean_name.split("/"))
    ver_sfx = f"@{quote(version.strip(), safe='')}" if str(version or "").strip() else ""
    return f"pkg:{ptype}/{path}{ver_sfx}"


def parse_purl(purl: str) -> Optional[Dict[str, str]]:
    """Parse `pkg:type/[namespace/]name[@version]` into `(ecosystem, name, version, purl)`."""
    raw = str(purl or "").strip()
    if not raw.startswith("pkg:"):
        return None
    body = raw[4:].split("#", 1)[0].split("?", 1)[0]
    if "/" not in body:
        return None
    ptype, rest = body.split("/", 1)
    ver = ""
    if "@" in rest:
        pkg_part, ver_part = rest.rsplit("@", 1)
        ver = unquote(ver_part)
    else:
        pkg_part = rest
    decoded = unquote(pkg_part).lstrip("/")
    eco = normalize_ecosystem(ptype)
    if ptype.lower() == "maven" and "/" in decoded:
        ns, art = decoded.rsplit("/", 1)
        pkg_name = f"{ns}:{art}"
    else:
        pkg_name = decoded
    return {
        "ecosystem": eco,
        "name": pkg_name,
        "version": ver,
        "purl": build_purl(eco, pkg_name, ver),
    }


def _dedup_packages(items: Sequence[Dict[str, str]]) -> List[Dict[str, str]]:
    seen: Set[Tuple[str, str, str]] = set()
    out: List[Dict[str, str]] = []
    for it in items:
        eco = normalize_ecosystem(it.get("ecosystem") or "")
        name = str(it.get("name") or "").strip()
        ver = str(it.get("version") or "").strip()
        if not name:
            continue
        key = (eco.lower(), name.lower(), ver)
        if key in seen:
            continue
        seen.add(key)
        out.append(
            {
                "ecosystem": eco,
                "name": name,
                "version": ver,
                "purl": it.get("purl") or build_purl(eco, name, ver),
                "source_file": str(it.get("source_file") or ""),
            }
        )
    return out


def parse_openvex_suppressions(vex_data: Any) -> Set[Tuple[str, str]]:
    """
    Extract `(normalized_pkg_or_purl, UPPER_VULN_ID)` pairs marked `not_affected` or `fixed`
    from an OpenVEX or CycloneDX `vulnerabilities` document.
    """
    suppressed: Set[Tuple[str, str]] = set()
    if not isinstance(vex_data, dict):
        return suppressed

    # 1. OpenVEX statements
    for stmt in vex_data.get("statements") or []:
        if not isinstance(stmt, dict):
            continue
        status = str(stmt.get("status") or "").strip().lower()
        if status not in ("not_affected", "fixed"):
            continue
        vuln_obj = stmt.get("vulnerability")
        vid = (
            str(vuln_obj.get("name") or vuln_obj.get("@id") or "")
            if isinstance(vuln_obj, dict)
            else str(vuln_obj or "")
        ).strip().upper()
        if not vid:
            continue
        products = stmt.get("products") or []
        if not products:
            # Reject unscoped wildcard suppressions (every VEX statement must bind explicit product(s))
            continue
        for prod in products:
            pid = str(prod.get("@id") or "") if isinstance(prod, dict) else str(prod or "")
            pid_clean = pid.strip()
            if pid_clean:
                suppressed.add((pid_clean.lower(), vid))
                parsed_p = parse_purl(pid_clean)
                if parsed_p:
                    suppressed.add((f"{parsed_p['ecosystem'].lower()}:{parsed_p['name'].lower()}", vid))

    # 2. CycloneDX embedded VEX analysis
    for vuln in vex_data.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        vid = str(vuln.get("id") or "").strip().upper()
        raw_analysis = vuln.get("analysis")
        analysis: Dict[str, Any] = raw_analysis if isinstance(raw_analysis, dict) else {}
        state = str(analysis.get("state") or "").strip().lower()
        if vid and state in ("not_affected", "false_positive", "resolved"):
            affects = vuln.get("affects") or []
            if not affects:
                # Reject unscoped wildcard suppressions
                continue
            for aff in affects:
                ref = str(aff.get("ref") or "").strip() if isinstance(aff, dict) else ""
                if ref:
                    suppressed.add((ref.lower(), vid))
                    parsed_p = parse_purl(ref)
                    if parsed_p:
                        suppressed.add((f"{parsed_p['ecosystem'].lower()}:{parsed_p['name'].lower()}", vid))
    return suppressed


def parse_manifest_file(
    file_path: Path,
    *,
    max_bytes: int = 10 * 1024 * 1024,
) -> Tuple[List[Dict[str, str]], Set[Tuple[str, str]]]:
    """Parse a single SBOM or lockfile into `(packages, vex_suppressions)` with size bounds."""
    fname = file_path.name
    fname_low = fname.lower()
    rel_label = str(file_path)
    f_size = file_path.stat().st_size
    if f_size > max_bytes:
        raise ValueError(f"Manifest file '{fname}' ({f_size} bytes) exceeds limit ({max_bytes} bytes)")
    raw_text = file_path.read_text(encoding="utf-8", errors="replace")
    pkgs: List[Dict[str, str]] = []
    vex: Set[Tuple[str, str]] = set()

    # JSON formats: CycloneDX, SPDX, OpenVEX, package-lock.json
    if fname_low.endswith(".json"):
        data = json.loads(raw_text)
        if isinstance(data, dict):
            vex.update(parse_openvex_suppressions(data))
            if str(data.get("bomFormat") or "").lower() == "cyclonedx" or "components" in data:
                for comp in data.get("components") or []:
                    if not isinstance(comp, dict):
                        continue
                    purl_str = str(comp.get("purl") or "").strip()
                    parsed_p = parse_purl(purl_str) if purl_str else None
                    if parsed_p:
                        pkgs.append({**parsed_p, "source_file": rel_label})
                    else:
                        grp = str(comp.get("group") or "").strip()
                        nm = str(comp.get("name") or "").strip()
                        ver = str(comp.get("version") or "").strip()
                        full_nm = f"{grp}:{nm}" if (grp and not nm.startswith("@")) else (f"{grp}/{nm}" if grp else nm)
                        if full_nm:
                            eco = "Maven" if ":" in full_nm else ("npm" if full_nm.startswith("@") else "PyPI")
                            pkgs.append({"ecosystem": eco, "name": full_nm, "version": ver, "source_file": rel_label})
                return _dedup_packages(pkgs), vex

            if "spdxVersion" in data and isinstance(data.get("packages"), list):
                for sp in data.get("packages") or []:
                    if not isinstance(sp, dict):
                        continue
                    found_purl = None
                    for er in sp.get("externalRefs") or []:
                        if isinstance(er, dict) and str(er.get("referenceType") or "").lower() == "purl":
                            found_purl = parse_purl(str(er.get("referenceLocator") or ""))
                            if found_purl:
                                break
                    if found_purl:
                        pkgs.append({**found_purl, "source_file": rel_label})
                    elif sp.get("name"):
                        pkgs.append(
                            {
                                "ecosystem": "PyPI",
                                "name": str(sp["name"]).strip(),
                                "version": str(sp.get("versionInfo") or "").strip(),
                                "source_file": rel_label,
                            }
                        )
                return _dedup_packages(pkgs), vex

            if fname_low == "package-lock.json" or "lockfileVersion" in data:
                for p_key, p_meta in (data.get("packages") or {}).items():
                    if not p_key or not isinstance(p_meta, dict) or "node_modules/" not in p_key:
                        continue
                    nm = p_key.rsplit("node_modules/", 1)[-1].strip("/")
                    ver = str(p_meta.get("version") or "").strip()
                    if nm:
                        pkgs.append({"ecosystem": "npm", "name": nm, "version": ver, "source_file": rel_label})
                for d_name, d_meta in (data.get("dependencies") or {}).items():
                    if isinstance(d_meta, dict):
                        pkgs.append(
                            {
                                "ecosystem": "npm",
                                "name": str(d_name).strip(),
                                "version": str(d_meta.get("version") or "").strip(),
                                "source_file": rel_label,
                            }
                        )
                return _dedup_packages(pkgs), vex
        return _dedup_packages(pkgs), vex

    # requirements*.txt
    if fname_low.startswith("requirements") and fname_low.endswith(".txt"):
        for line in raw_text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "-")):
                continue
            m = _REQ_LINE_RE.match(stripped)
            if m:
                pkgs.append({"ecosystem": "PyPI", "name": m.group(1), "version": m.group(2), "source_file": rel_label})
            else:
                bare = re.split(r"[<>=!~;\s\[]", stripped, maxsplit=1)[0].strip()
                if bare:
                    pkgs.append({"ecosystem": "PyPI", "name": bare, "version": "", "source_file": rel_label})
        return _dedup_packages(pkgs), vex

    # poetry.lock / uv.lock / Cargo.lock
    if fname_low in ("poetry.lock", "uv.lock", "cargo.lock"):
        eco = "crates.io" if fname_low == "cargo.lock" else "PyPI"
        for block in _TOML_PKG_BLOCK_RE.findall(raw_text):
            kvs = dict(_TOML_KV_RE.findall(block))
            if kvs.get("name"):
                pkgs.append(
                    {
                        "ecosystem": eco,
                        "name": kvs["name"],
                        "version": kvs.get("version", ""),
                        "source_file": rel_label,
                    }
                )
        return _dedup_packages(pkgs), vex

    # yarn.lock
    if fname_low == "yarn.lock":
        cur_name = ""
        for line in raw_text.splitlines():
            mh = _YARN_HEADER_RE.match(line)
            if mh:
                cur_name = mh.group(1).strip()
                continue
            if cur_name:
                mv = _YARN_VERSION_RE.match(line)
                if mv:
                    pkgs.append({"ecosystem": "npm", "name": cur_name, "version": mv.group(1), "source_file": rel_label})
                    cur_name = ""
        return _dedup_packages(pkgs), vex

    # pnpm-lock.yaml
    if fname_low == "pnpm-lock.yaml":
        for line in raw_text.splitlines():
            mp = _PNPM_PKG_RE.match(line)
            if mp:
                pkgs.append({"ecosystem": "npm", "name": mp.group(1), "version": mp.group(2), "source_file": rel_label})
        return _dedup_packages(pkgs), vex

    # go.mod / go.sum
    if fname_low in ("go.mod", "go.sum"):
        for line in raw_text.splitlines():
            mg = _GO_REQ_RE.match(line)
            if mg:
                pkgs.append({"ecosystem": "Go", "name": mg.group(1), "version": mg.group(2), "source_file": rel_label})
        return _dedup_packages(pkgs), vex

    # pom.xml (defused against entity expansion; ElementTree ignores external DTDs by default)
    if fname_low == "pom.xml":
        if "<!ENTITY" in raw_text.upper():
            raise ValueError("Rejected XML containing DOCTYPE ENTITY declarations")
        root = ET.fromstring(raw_text)
        for dep in root.iter():
            if dep.tag.endswith("dependency"):
                gid = aid = ver = ""
                for child in dep:
                    if child.tag.endswith("groupId") and child.text:
                        gid = child.text.strip()
                    elif child.tag.endswith("artifactId") and child.text:
                        aid = child.text.strip()
                    elif child.tag.endswith("version") and child.text and not child.text.strip().startswith("${"):
                        ver = child.text.strip()
                if gid and aid:
                    pkgs.append(
                        {
                            "ecosystem": "Maven",
                            "name": f"{gid}:{aid}",
                            "version": ver,
                            "source_file": rel_label,
                        }
                    )
        return _dedup_packages(pkgs), vex

    return _dedup_packages(pkgs), vex


def audit_github_workflows(target_path: Path) -> List[Dict[str, Any]]:
    """
    Scan `.github/workflows/*.yml` (or a direct workflow YAML file) for unpinned third-party
    GitHub Actions (`uses: owner/repo@v4` instead of an immutable 40-char commit SHA).
    """
    workflow_files: List[Path] = []
    if target_path.is_file() and target_path.suffix.lower() in (".yml", ".yaml"):
        workflow_files.append(target_path)
    elif target_path.is_dir():
        wf_dir = target_path / ".github" / "workflows"
        if wf_dir.is_dir():
            workflow_files.extend(sorted(wf_dir.glob("*.yml")) + sorted(wf_dir.glob("*.yaml")))

    findings: List[Dict[str, Any]] = []
    for wf in workflow_files:
        for line_no, line in enumerate(wf.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            m = _GHA_USES_RE.match(line)
            if not m:
                continue
            ref_spec = m.group(1).strip()
            if ref_spec.startswith(("./", ".\\", "docker://")) or "@" not in ref_spec:
                continue
            action_repo, ref = ref_spec.rsplit("@", 1)
            if _SHA40_RE.fullmatch(ref):
                continue
            findings.append(
                {
                    "workflow_file": str(wf),
                    "line": line_no,
                    "action": action_repo,
                    "mutable_ref": ref,
                    "severity": "MEDIUM" if action_repo.startswith("actions/") else "HIGH",
                    "recommendation": f"Pin '{action_repo}@{ref}' to an immutable 40-character commit SHA.",
                }
            )
    return findings


_DISCOVERABLE_MANIFEST_NAMES = frozenset({
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "requirements.txt",
    "poetry.lock",
    "uv.lock",
    "cargo.lock",
    "go.mod",
    "go.sum",
    "pom.xml",
    "bom.json",
    "sbom.json",
    "cyclonedx.json",
    "spdx.json",
})


MAX_MANIFEST_BYTES = 10 * 1024 * 1024


def discover_supply_chain_files(target_path: Path) -> List[Path]:
    if target_path.is_file():
        if target_path.is_symlink():
            try:
                if not target_path.resolve().is_relative_to(target_path.parent.resolve()):
                    return []
            except OSError:
                return []
        return [target_path]
    root_resolved = target_path.resolve()
    found: List[Path] = []
    for p in sorted(target_path.rglob("*")):
        if not p.is_file():
            continue
        if p.is_symlink():
            try:
                if not p.resolve().is_relative_to(root_resolved):
                    continue
            except OSError:
                continue
        parts = set(p.parts)
        if parts & {".git", ".venv", "venv", "node_modules", "__pycache__"}:
            continue
        low = p.name.lower()
        if (
            low in _DISCOVERABLE_MANIFEST_NAMES
            or (low.startswith("requirements") and low.endswith(".txt"))
            or low.endswith((".cdx.json", ".spdx.json", ".openvex.json"))
        ):
            found.append(p)
    return found


def scan_supply_chain_path(
    db: Any,
    target_path: Path,
    *,
    http: Optional[Any] = None,
    vex_path: Optional[Path] = None,
    trust_repo_vex: bool = False,
    offline: bool = False,
    resource_canonical_name: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Scan a manifest, lockfile, CycloneDX/SPDX SBOM, or project directory against:
      1. Local Horus-Intel malicious-package & advisory graph (`ghsa-malware`, `openssf-malicious-packages`, `ox-radar`)
      2. Optional OpenVEX / CycloneDX VEX suppression rules (explicit `--vex` only unless `trust_repo_vex=True`)
      3. Optional live batched OSV.dev `/v1/querybatch` vulnerability/malware API
      4. GitHub Actions `.github/workflows` commit-SHA pinning audit
    """
    p = Path(target_path)
    if not p.exists():
        raise FileNotFoundError(f"Supply-chain target path not found: {p}")

    manifest_files = discover_supply_chain_files(p)
    all_pkgs: List[Dict[str, str]] = []
    vex_suppressions: Set[Tuple[str, str]] = set()
    parse_errors: List[str] = []

    for mf in manifest_files:
        try:
            pkgs, v_set = parse_manifest_file(mf)
            all_pkgs.extend(pkgs)
            if trust_repo_vex:
                vex_suppressions.update(v_set)
        except (requests.RequestException, OSError, sqlite3.Error, json.JSONDecodeError, ValueError, TypeError, KeyError, LookupError) as exc:
            parse_errors.append(f"{mf.name}: {exc}")

    if vex_path and Path(vex_path).exists():
        try:
            vp = Path(vex_path)
            if vp.stat().st_size > MAX_MANIFEST_BYTES:
                raise ValueError(f"VEX file '{vp.name}' exceeds limit ({MAX_MANIFEST_BYTES} bytes)")
            vex_doc = json.loads(vp.read_text(encoding="utf-8"))
            vex_suppressions.update(parse_openvex_suppressions(vex_doc))
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            parse_errors.append(f"VEX {vex_path}: {exc}")

    deduped_pkgs = _dedup_packages(all_pkgs)
    workflow_findings = audit_github_workflows(p)

    findings: List[Dict[str, Any]] = []
    suppressed_findings: List[Dict[str, Any]] = []

    def _is_vex_suppressed(eco: str, pkg_name: str, purl: str, vuln_id: str) -> bool:
        vid_u = vuln_id.strip().upper()
        if not vid_u:
            return False
        keys = {
            (purl.lower(), vid_u),
            (f"{eco.lower()}:{pkg_name.lower()}", vid_u),
        }
        return bool(keys & vex_suppressions)

    # 1. Local Horus-Intel CTI Graph Matching (`malware` & `vulnerability` linked advisories)
    for pkg in deduped_pkgs:
        eco = pkg["ecosystem"]
        nm = pkg["name"]
        ver = pkg["version"]
        purl = pkg["purl"]
        canon_mw = f"{eco.lower()}:{nm}"
        row = db.conn.execute(
            """
            SELECT id, canonical_name, confidence_score, description, attributes_json
            FROM entities
            WHERE entity_type = 'malware' AND LOWER(canonical_name) = LOWER(?)
            LIMIT 1
            """,
            (canon_mw,),
        ).fetchone()
        if row:
            try:
                attrs = json.loads(row["attributes_json"] or "{}")
            except (json.JSONDecodeError, TypeError, ValueError):
                attrs = {}
            adv_id = str(attrs.get("osv_id") or attrs.get("ghsa_id") or (attrs.get("cve_ids") or [""])[0] or row["canonical_name"])
            aff_vers = attrs.get("affected_versions") or []
            if isinstance(aff_vers, list) and aff_vers and ver and ver not in [str(v) for v in aff_vers]:
                continue
            rec = {
                "package": nm,
                "ecosystem": eco,
                "version": ver,
                "purl": purl,
                "advisory_id": adv_id,
                "finding_type": "MALICIOUS_PACKAGE",
                "severity": "CRITICAL",
                "confidence": round(float(row["confidence_score"] or 85.0), 1),
                "summary": str(row["description"] or "")[:240],
                "source": "local-cti-graph",
                "source_file": pkg.get("source_file", ""),
            }
            if _is_vex_suppressed(eco, nm, purl, adv_id):
                rec["status"] = "VEX_NOT_AFFECTED"
                suppressed_findings.append(rec)
            else:
                findings.append(rec)

    # 1B. Offline Local Vulnerability CVE SemVer Matching (`vulnerability` entities)
    vuln_rows = db.conn.execute(
        """
        SELECT id, canonical_name, confidence_score, description, attributes_json
        FROM entities
        WHERE entity_type = 'vulnerability' AND UPPER(canonical_name) LIKE 'CVE-%'
        LIMIT 2500
        """
    ).fetchall()
    if vuln_rows and deduped_pkgs:
        pkg_by_lower: Dict[str, List[Dict[str, str]]] = {}
        for pkg in deduped_pkgs:
            p_low = pkg["name"].lower()
            pkg_by_lower.setdefault(p_low, []).append(pkg)
            if ":" in p_low:
                pkg_by_lower.setdefault(p_low.split(":", 1)[-1], []).append(pkg)

        for vrow in vuln_rows:
            try:
                vattrs = json.loads(vrow["attributes_json"] or "{}")
            except (json.JSONDecodeError, TypeError, ValueError):
                vattrs = {}
            cve_id = str(vrow["canonical_name"]).upper()
            fixed_list = vattrs.get("osv_fixed_versions") or []
            if isinstance(fixed_list, str):
                fixed_list = [x.strip() for x in fixed_list.split(",") if x.strip()]

            matched_pkg_specs: List[Tuple[str, Sequence[Dict[str, Any]]]] = []
            for p_item in vattrs.get("osv_affected_packages") or vattrs.get("packages") or []:
                if isinstance(p_item, str) and p_item.strip():
                    p_tok = p_item.strip().split(":", 1)[-1].lower()
                    matched_pkg_specs.append((p_tok, ()))
                elif isinstance(p_item, dict):
                    p_nm = str(p_item.get("name") or p_item.get("packageName") or "").strip().lower()
                    if p_nm:
                        matched_pkg_specs.append((p_nm, p_item.get("versions") or p_item.get("ranges") or ()))

            for aff in vattrs.get("affected") or []:
                if not isinstance(aff, dict):
                    continue
                for key_cand in ("packageName", "product"):
                    val_cand = str(aff.get(key_cand) or "").strip().lower()
                    if val_cand:
                        matched_pkg_specs.append((val_cand, aff.get("versions") or ()))

            prod_s = str(vattrs.get("product") or "").strip().lower()
            if prod_s and fixed_list:
                matched_pkg_specs.append((prod_s, ()))

            matched_pkg_specs.extend(_extract_cpe_package_specs(vattrs))

            for spec_name, spec_ranges in matched_pkg_specs:
                for cand_pkg in pkg_by_lower.get(spec_name, []):
                    if not cand_pkg["version"]:
                        continue
                    vuln_hit, why_str = is_version_vulnerable(
                        cand_pkg["version"],
                        fixed_versions=fixed_list,
                        affected_ranges=spec_ranges,
                    )
                    if not vuln_hit:
                        continue
                    rec = {
                        "package": cand_pkg["name"],
                        "ecosystem": cand_pkg["ecosystem"],
                        "version": cand_pkg["version"],
                        "purl": cand_pkg["purl"],
                        "advisory_id": cve_id,
                        "finding_type": "VULNERABILITY",
                        "severity": str(vattrs.get("severity") or "HIGH").upper(),
                        "confidence": round(float(vrow["confidence_score"] or 80.0), 1),
                        "fixed_versions": list(fixed_list)[:10],
                        "version_match_reason": why_str,
                        "summary": str(vrow["description"] or f"{cve_id} affects {cand_pkg['purl']}")[:240],
                        "source": "local-cve-semver",
                        "source_file": cand_pkg.get("source_file", ""),
                    }
                    if _is_vex_suppressed(cand_pkg["ecosystem"], cand_pkg["name"], cand_pkg["purl"], cve_id):
                        rec["status"] = "VEX_NOT_AFFECTED"
                        suppressed_findings.append(rec)
                    elif not any(
                        f["purl"] == rec["purl"] and f["advisory_id"].upper() == cve_id
                        for f in findings
                    ):
                        findings.append(rec)

    # 2. Live OSV `/v1/querybatch` (single batched HTTP call per 500 packages)
    if http is not None and not offline and deduped_pkgs:
        for start in range(0, len(deduped_pkgs), 500):
            chunk = deduped_pkgs[start : start + 500]
            queries = []
            for pkg in chunk:
                q_obj: Dict[str, Any] = {"package": {"name": pkg["name"], "ecosystem": pkg["ecosystem"]}}
                if pkg["version"]:
                    q_obj["version"] = pkg["version"]
                queries.append(q_obj)
            try:
                status, body, _ = http.get_cached_or_fetch(
                    OSV_QUERYBATCH_URL,
                    method="POST",
                    headers={"Content-Type": "application/json", "Accept": "application/json"},
                    json_payload={"queries": queries},
                    ttl_seconds=3600,
                    source_id="osv-dev",
                )
                if status == 200 and body:
                    results = (json.loads(body) or {}).get("results") or []
                    for pkg, res_item in zip(chunk, results, strict=False):
                        vulns = res_item.get("vulns") if isinstance(res_item, dict) else None
                        for v in vulns or []:
                            if not isinstance(v, dict) or not v.get("id"):
                                continue
                            vid = str(v["id"]).strip()
                            is_mal = vid.upper().startswith("MAL-")
                            rec = {
                                "package": pkg["name"],
                                "ecosystem": pkg["ecosystem"],
                                "version": pkg["version"],
                                "purl": pkg["purl"],
                                "advisory_id": vid,
                                "finding_type": "MALICIOUS_PACKAGE" if is_mal else "VULNERABILITY",
                                "severity": "CRITICAL" if is_mal else "HIGH",
                                "confidence": 90.0 if is_mal else 80.0,
                                "summary": f"OSV batch advisory {vid} matched {pkg['purl']}",
                                "source": "osv-querybatch",
                                "source_file": pkg.get("source_file", ""),
                            }
                            if _is_vex_suppressed(pkg["ecosystem"], pkg["name"], pkg["purl"], vid):
                                rec["status"] = "VEX_NOT_AFFECTED"
                                suppressed_findings.append(rec)
                            elif not any(
                                f["purl"] == rec["purl"] and f["advisory_id"].upper() == vid.upper()
                                for f in findings
                            ):
                                findings.append(rec)
            except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
                parse_errors.append(f"OSV querybatch: {exc}")

    # Optional linkage to a cloud workload resource (`--scope`)
    if resource_canonical_name and findings:
        res_ent = db.find_entity(resource_canonical_name)
        if res_ent:
            sid = db.register_source(
                source_id="sbom-scanner",
                name="Horus-Intel SBOM & Lockfile Scanner",
                admiralty_reliability="A",
                source_type="supply-chain-scan",
            )
            for f in findings[:50]:
                adv = f["advisory_id"]
                if adv.upper().startswith("CVE-"):
                    vid_db, _ = db.upsert_entity(
                        entity_type="vulnerability",
                        canonical_name=adv.upper(),
                        sub_type="cve",
                        source_id=sid,
                        attributes={"intel_domains": ["supply-chain", "cve"], "primary_domain": "supply-chain"},
                    )
                    db.upsert_relationship(
                        source_id=res_ent["id"],
                        relationship_type="TARGETS",
                        target_id=vid_db,
                        evidence_source_id=sid,
                        epistemic_claim="CONFIRMED",
                        evidence_snippet=f"Workload {resource_canonical_name} depends on vulnerable package {f['purl']} ({adv}).",
                        evidence_grade=5,
                    )

    from cti.pir import evaluate_pir_match, load_org_profile

    org_profile = load_org_profile(db.conn)
    org_stack_impact_count = 0
    if org_profile:
        for f in findings:
            pm = evaluate_pir_match(
                org_profile,
                text=f"{f['package']} {f['advisory_id']} {f.get('summary') or ''}",
                packages=[f["package"], f["purl"]],
            )
            if pm["matched"]:
                f["impacts_org_stack"] = True
                f["stack_matched_terms"] = pm["matched_terms"]
                org_stack_impact_count += 1

    mal_count = sum(1 for f in findings if f["finding_type"] == "MALICIOUS_PACKAGE")
    vuln_count = sum(1 for f in findings if f["finding_type"] != "MALICIOUS_PACKAGE")
    return {
        "target_path": str(p),
        "manifests_scanned": [str(m) for m in manifest_files],
        "packages_discovered": len(deduped_pkgs),
        "malicious_packages_matched": mal_count,
        "vulnerabilities_matched": vuln_count,
        "vex_suppressed_count": len(suppressed_findings),
        "org_stack_impact_count": org_stack_impact_count,
        "unpinned_workflow_actions": len(workflow_findings),
        "findings": findings,
        "vex_suppressed": suppressed_findings,
        "workflow_findings": workflow_findings,
        "packages": deduped_pkgs[:200],
        "errors": parse_errors,
    }


def query_deps_dev_package(
    http: Any,
    ecosystem: str,
    package_name: str,
    version: Optional[str] = None,
    *,
    ttl_seconds: int = 24 * 3600,
) -> Dict[str, Any]:
    """
    Query Google's keyless deps.dev v3 API for open-source package metadata,
    source repository links, advisory IDs, and OpenSSF Scorecard rating.
    """
    sys_key = _DEPS_DEV_SYSTEMS.get(str(ecosystem or "").strip().lower(), "")
    pkg = str(package_name or "").strip()
    ver = str(version or "").strip() if version else ""
    out: Dict[str, Any] = {
        "source": "deps-dev",
        "found": False,
        "ecosystem": ecosystem,
        "package": pkg,
        "version": ver or None,
        "advisory_ids": [],
        "source_repo": None,
        "scorecard_score": None,
        "stars": None,
        "error": None,
    }
    if not sys_key or not pkg:
        out["error"] = f"Unsupported ecosystem or empty package: {ecosystem!r} / {pkg!r}"
        return out

    encoded_pkg = quote(pkg, safe="")
    if ver:
        url = DEPS_DEV_VERSION_URL.format(
            system=sys_key,
            package=encoded_pkg,
            version=quote(ver, safe=""),
        )
    else:
        url = DEPS_DEV_PACKAGE_URL.format(system=sys_key, package=encoded_pkg)

    try:
        res = http.get_cached_or_fetch(
            url,
            headers={"Accept": "application/json"},
            ttl_seconds=ttl_seconds,
            source_id="deps-dev",
        )
        if isinstance(res, tuple):
            status, body = int(res[0]), str(res[1] or "")
        else:
            status = int(getattr(res, "status_code", 0))
            body = str(getattr(res, "text", "") or "")
        if status != 200 or not body:
            out["error"] = f"HTTP {status}"
            return out

        data = json.loads(body)
        if not isinstance(data, dict):
            out["error"] = "Unexpected deps.dev JSON response"
            return out
        out["found"] = True

        # Extract advisories (version response uses advisoryKeys; package response may expose versions[])
        adv_ids: List[str] = []
        for ak in data.get("advisoryKeys") or []:
            if isinstance(ak, dict) and ak.get("id"):
                aid = str(ak["id"]).strip()
                if aid and aid not in adv_ids:
                    adv_ids.append(aid)
        out["advisory_ids"] = adv_ids

        # Extract source repository link & related OpenSSF project key
        source_repo: Optional[str] = None
        for link in data.get("links") or []:
            if isinstance(link, dict) and str(link.get("label") or "").upper() == "SOURCE_REPO":
                source_repo = str(link.get("url") or "").strip() or None
                break
        out["source_repo"] = source_repo

        project_id: Optional[str] = None
        for rp in data.get("relatedProjects") or []:
            if isinstance(rp, dict):
                pkey = rp.get("projectKey")
                if isinstance(pkey, dict) and pkey.get("id"):
                    project_id = str(pkey["id"]).strip()
                    break

        if project_id:
            proj_url = DEPS_DEV_PROJECT_URL.format(project_id=quote(project_id, safe=""))
            p_res = http.get_cached_or_fetch(
                proj_url,
                headers={"Accept": "application/json"},
                ttl_seconds=ttl_seconds,
                source_id="deps-dev",
            )
            if isinstance(p_res, tuple):
                p_status, p_body = int(p_res[0]), str(p_res[1] or "")
            else:
                p_status = int(getattr(p_res, "status_code", 0))
                p_body = str(getattr(p_res, "text", "") or "")
            if p_status == 200 and p_body:
                pdata = json.loads(p_body)
                if isinstance(pdata, dict):
                    sc = pdata.get("scorecard") or {}
                    if isinstance(sc, dict) and sc.get("overallScore") is not None:
                        out["scorecard_score"] = float(sc["overallScore"])
                    if pdata.get("starsCount") is not None:
                        out["stars"] = int(pdata["starsCount"])
        return out
    except (requests.RequestException, OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        out["error"] = str(exc)
        return out
