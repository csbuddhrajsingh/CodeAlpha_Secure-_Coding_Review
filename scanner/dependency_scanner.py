"""Safe pip-audit dependency vulnerability scanner + offline advisory fallback.

Never installs or executes uploaded packages. Only parses dependency specs and
invokes ``pip-audit -r <requirements> --format json`` when installed.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from packaging.version import InvalidVersion, Version

from scanner.categorizer import enrich_finding
from utils.security_utils import resolve_executable, run_sandboxed_subprocess, safe_relative_path

_REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(==|~=|<=|<|>=)?\s*([A-Za-z0-9.*+\-]+)?")

# Curated offline advisory table used strictly as a clearly-labeled supplement
# when live pip-audit is unavailable (does NOT replace live OSV/PyPI scanning).
_OFFLINE_ADVISORIES: list[dict[str, str]] = [
    {
        "package": "flask",
        "fixed": "2.3.3",
        "id": "GHSA-m2qf-hxjv-5gpq",
        "severity": "High",
        "desc": "Older Flask versions may expose sensitive session cookies under cross-domain redirects or lack modern security defaults.",
    },
    {
        "package": "werkzeug",
        "fixed": "3.0.3",
        "id": "CVE-2024-34069",
        "severity": "High",
        "desc": "Vulnerable Werkzeug versions suffer from remote code execution via the debugger and DoS via multipart parsing.",
    },
    {
        "package": "jinja2",
        "fixed": "3.1.4",
        "id": "CVE-2024-34064",
        "severity": "Medium",
        "desc": "Cross-site scripting (XSS) vulnerability in Jinja2 xmlattr filter when handling untrusted attribute keys.",
    },
    {
        "package": "requests",
        "fixed": "2.32.2",
        "id": "CVE-2024-35195",
        "severity": "Medium",
        "desc": "Older requests versions can bypass TLS certificate verification on subsequent requests to the same host.",
    },
    {
        "package": "pyyaml",
        "fixed": "5.4",
        "id": "CVE-2020-14343",
        "severity": "Critical",
        "desc": "Arbitrary code execution in PyYAML via unsafe full_load()/load() parsing of untrusted YAML documents.",
    },
    {
        "package": "django",
        "fixed": "4.2.14",
        "id": "CVE-2024-39330",
        "severity": "High",
        "desc": "Outdated Django versions contain multiple published SQLi, XSS, and directory traversal vulnerabilities.",
    },
    {
        "package": "urllib3",
        "fixed": "2.0.7",
        "id": "CVE-2023-45803",
        "severity": "Medium",
        "desc": "Older urllib3 versions may leak request bodies or Authorization headers across cross-origin redirects.",
    },
    {
        "package": "cryptography",
        "fixed": "42.0.5",
        "id": "CVE-2024-26130",
        "severity": "High",
        "desc": "Outdated cryptography library contains NULL pointer dereference and PKCS12/OpenSSL security fixes.",
    },
    {
        "package": "pillow",
        "fixed": "10.3.0",
        "id": "CVE-2024-28219",
        "severity": "Critical",
        "desc": "Buffer overflow and arbitrary code execution vulnerabilities in older Pillow image processing builds.",
    },
    {
        "package": "sqlparse",
        "fixed": "0.5.0",
        "id": "CVE-2024-4340",
        "severity": "High",
        "desc": "Denial of service via deeply nested SQL expressions triggering RecursionError.",
    },
    {
        "package": "paramiko",
        "fixed": "3.4.0",
        "id": "CVE-2023-48795",
        "severity": "Medium",
        "desc": "Terrapin SSH prefix truncation vulnerability affecting older Paramiko releases.",
    },
    {
        "package": "pyjwt",
        "fixed": "2.4.0",
        "id": "CVE-2022-29217",
        "severity": "High",
        "desc": "Algorithm confusion vulnerability allowing forged JWT signatures with older PyJWT releases.",
    },
]


def find_requirements_files(target_dir: str) -> list[Path]:
    """Locate requirement manifest files safely without following symlinks."""
    base = Path(target_dir).resolve()
    found: list[Path] = []
    for root, dirs, files in os.walk(base, followlinks=False):
        dirs[:] = [d for d in dirs if d not in ("__pycache__", ".git", "venv", ".venv")]
        for fname in sorted(files):
            lower = fname.lower()
            if lower in ("requirements.txt", "requirements-dev.txt", "requirements-prod.txt") or (
                lower.startswith("requirements") and lower.endswith(".txt")
            ):
                p = Path(root) / fname
                if not p.is_symlink() and p.resolve().is_relative_to(base):
                    found.append(p)
    return found[:10]


def _run_offline_advisory_check(req_files: list[Path], target_dir: str) -> list[dict[str, Any]]:
    """Parse pinned requirements against the curated offline CVE table."""
    findings: list[dict[str, Any]] = []
    advisory_map = {adv["package"]: adv for adv in _OFFLINE_ADVISORIES}

    for req_file in req_files:
        rel_path = safe_relative_path(str(req_file), target_dir)
        try:
            text = req_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        for line_idx, raw_line in enumerate(text.splitlines(), start=1):
            stripped = raw_line.split("#", 1)[0].strip()
            if not stripped or stripped.startswith("-"):
                continue
            match = _REQ_LINE_RE.match(stripped)
            if not match:
                continue
            pkg_raw, operator, ver_raw = match.group(1), match.group(2) or "", match.group(3) or ""
            pkg_norm = pkg_raw.lower().replace("_", "-")
            adv = advisory_map.get(pkg_norm)
            if not adv or not ver_raw or operator not in ("==", "<=", "<", "~="):
                continue

            # Strip trailing wildcard for safe Version comparison
            clean_ver = ver_raw.rstrip(".*")
            try:
                installed_v = Version(clean_ver)
                fixed_v = Version(adv["fixed"])
            except InvalidVersion:
                continue

            is_vulnerable = installed_v < fixed_v if operator in ("==", "~=", "<=") else installed_v <= fixed_v
            if is_vulnerable:
                findings.append(
                    enrich_finding(
                        {
                            "title": f"Vulnerable Dependency: {pkg_raw} {ver_raw} ({adv['id']})",
                            "category": "Insecure Dependencies",
                            "severity": adv["severity"],
                            "confidence": "High",
                            "scanner": "Built-in Advisory Check",
                            "rule_id": adv["id"],
                            "cwe": "CWE-1104",
                            "file_path": rel_path,
                            "line_number": line_idx,
                            "code_snippet": stripped,
                            "description": adv["desc"],
                            "remediation": (
                                f"Upgrade `{pkg_raw}` from `{ver_raw}` to `{adv['fixed']}` or newer "
                                f"(`pip install --upgrade \"{pkg_raw}>={adv['fixed']}\"`). "
                                "Note: Run live `pip-audit` for complete up-to-date OSV/PyPI advisory coverage."
                            ),
                            "package_name": pkg_raw,
                            "installed_version": ver_raw,
                            "fixed_version": adv["fixed"],
                        }
                    )
                )
    return findings


def run_dependency_scan(
    target_dir: str,
    *,
    pip_audit_bin: str = "pip-audit",
    timeout_seconds: int = 90,
    max_output_bytes: int = 5 * 1024 * 1024,
    memory_limit_mb: int = 768,
    cpu_limit_seconds: int = 45,
    enable_offline_fallback: bool = True,
) -> dict[str, Any]:
    """Scan Python requirement files via pip-audit (or transparent offline fallback)."""
    req_files = find_requirements_files(target_dir)
    if not req_files:
        return {
            "tool": "pip-audit",
            "status": "skipped",
            "duration_ms": 0,
            "finding_count": 0,
            "findings": [],
            "message": "No requirements.txt manifest found in the uploaded project.",
        }

    executable = resolve_executable(pip_audit_bin)
    if executable is None:
        fallback_findings = _run_offline_advisory_check(req_files, target_dir) if enable_offline_fallback else []
        return {
            "tool": "pip-audit",
            "status": "not_installed",
            "duration_ms": 0,
            "finding_count": len(fallback_findings),
            "findings": fallback_findings,
            "message": (
                "pip-audit is not installed (install with: pip install pip-audit). "
                + (
                    f"Ran curated offline advisory check on {len(req_files)} manifest(s) "
                    f"({len(fallback_findings)} match(es) found)."
                    if enable_offline_fallback
                    else "Dependency vulnerability check skipped."
                )
            ),
        }

    all_findings: list[dict[str, Any]] = []
    total_ms = 0
    errors: list[str] = []

    for req_file in req_files:
        rel_req = safe_relative_path(str(req_file), target_dir)
        args = [
            executable,
            "-r",
            str(req_file),
            "--format",
            "json",
            "--progress-spinner",
            "off",
        ]
        res = run_sandboxed_subprocess(
            args,
            cwd=target_dir,
            timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes,
            memory_limit_mb=memory_limit_mb,
            cpu_limit_seconds=cpu_limit_seconds,
        )
        total_ms += res.duration_ms

        if res.status != "ok":
            errors.append(f"{rel_req}: {res.error_message or res.status}")
            continue

        raw_stdout = res.stdout.strip()
        if not raw_stdout:
            if res.returncode not in (0, None):
                err_txt = (res.stderr or "").strip().splitlines()
                summary = err_txt[-1][:180] if err_txt else f"exit code {res.returncode}"
                errors.append(f"{rel_req}: pip-audit failed ({summary})")
            continue

        try:
            payload = json.loads(raw_stdout)
            deps = payload.get("dependencies", []) if isinstance(payload, dict) else payload
            if not isinstance(deps, list):
                raise ValueError("Unexpected pip-audit JSON structure.")
        except (json.JSONDecodeError, ValueError) as exc:
            errors.append(f"{rel_req}: invalid JSON ({exc})")
            continue

        for dep in deps:
            if not isinstance(dep, dict):
                continue
            pkg_name = str(dep.get("name", "unknown"))
            pkg_version = str(dep.get("version", ""))
            vulns = dep.get("vulns", [])
            if not isinstance(vulns, list):
                continue
            for vuln in vulns:
                if not isinstance(vuln, dict):
                    continue
                vuln_id = str(vuln.get("id", "ADVISORY"))
                vuln_desc = str(vuln.get("description", f"Known vulnerability in {pkg_name} {pkg_version}."))
                fix_versions = vuln.get("fix_versions", [])
                fixed_str = ", ".join(str(v) for v in fix_versions) if isinstance(fix_versions, list) else ""
                severity = "High"
                desc_lower = vuln_desc.lower()
                if any(w in desc_lower for w in ("remote code execution", "arbitrary code", "critical", "rce")):
                    severity = "Critical"
                elif any(w in desc_lower for w in ("denial of service", "dos", "low severity")):
                    severity = "Medium"

                remediation = (
                    f"Upgrade `{pkg_name}` from `{pkg_version}` to `{fixed_str}` or newer."
                    if fixed_str
                    else f"Check upstream advisory {vuln_id} for `{pkg_name}` and apply vendor mitigation or replace the package."
                )

                all_findings.append(
                    enrich_finding(
                        {
                            "title": f"Vulnerable Dependency: {pkg_name} {pkg_version} ({vuln_id})",
                            "category": "Insecure Dependencies",
                            "severity": severity,
                            "confidence": "High",
                            "scanner": "pip-audit",
                            "rule_id": vuln_id,
                            "cwe": "CWE-1104",
                            "file_path": rel_req,
                            "line_number": 0,
                            "code_snippet": f"{pkg_name}=={pkg_version}",
                            "description": vuln_desc,
                            "remediation": remediation,
                            "package_name": pkg_name,
                            "installed_version": pkg_version,
                            "fixed_version": fixed_str,
                        }
                    )
                )

    if errors and not all_findings and enable_offline_fallback:
        fallback_findings = _run_offline_advisory_check(req_files, target_dir)
        all_findings.extend(fallback_findings)
        return {
            "tool": "pip-audit",
            "status": "error",
            "duration_ms": total_ms,
            "finding_count": len(all_findings),
            "findings": all_findings,
            "message": (
                f"pip-audit could not complete live scan ({'; '.join(errors[:2])}). "
                f"Ran curated offline advisory check ({len(fallback_findings)} match(es))."
            ),
        }

    status = "executed" if not errors else ("executed" if all_findings else "error")
    msg = f"pip-audit scanned {len(req_files)} manifest(s) ({len(all_findings)} finding(s))."
    if errors:
        msg += " Warnings: " + "; ".join(errors[:2])

    return {
        "tool": "pip-audit",
        "status": status,
        "duration_ms": total_ms,
        "finding_count": len(all_findings),
        "findings": all_findings,
        "message": msg,
    }
