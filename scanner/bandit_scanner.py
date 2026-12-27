"""Safe Bandit CLI integration for Python static security analysis."""

from __future__ import annotations

import json
from typing import Any

from scanner.categorizer import enrich_finding
from utils.security_utils import (
    resolve_executable,
    run_sandboxed_subprocess,
    safe_relative_path,
    sanitize_code_snippet,
)

# High-impact Bandit test IDs promoted to Critical
_CRITICAL_BANDIT_IDS = frozenset({"B102", "B301", "B302", "B506", "B602", "B605"})


def run_bandit_scan(
    target_dir: str,
    *,
    bandit_bin: str = "bandit",
    timeout_seconds: int = 60,
    max_output_bytes: int = 5 * 1024 * 1024,
    memory_limit_mb: int = 768,
    cpu_limit_seconds: int = 45,
) -> dict[str, Any]:
    """Run Bandit against ``target_dir`` in a sandboxed subprocess and parse JSON findings."""
    executable = resolve_executable(bandit_bin)
    if executable is None:
        return {
            "tool": "Bandit",
            "status": "not_installed",
            "duration_ms": 0,
            "finding_count": 0,
            "findings": [],
            "message": (
                "Bandit is not installed in the current environment. "
                "Install it with: pip install bandit"
            ),
        }

    args = [
        executable,
        "-r",
        target_dir,
        "-f",
        "json",
        "-q",
        "--exit-zero",
        "--skip",
        "B101",  # Skip benign assert warnings unless reviewed separately
    ]
    res = run_sandboxed_subprocess(
        args,
        cwd=target_dir,
        timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes,
        memory_limit_mb=memory_limit_mb,
        cpu_limit_seconds=cpu_limit_seconds,
    )

    if res.status != "ok":
        return {
            "tool": "Bandit",
            "status": res.status,
            "duration_ms": res.duration_ms,
            "finding_count": 0,
            "findings": [],
            "message": res.error_message or "Bandit execution failed.",
        }

    raw_stdout = res.stdout.strip()
    if not raw_stdout:
        return {
            "tool": "Bandit",
            "status": "executed",
            "duration_ms": res.duration_ms,
            "finding_count": 0,
            "findings": [],
            "message": "Bandit completed with no JSON findings reported.",
        }

    try:
        payload = json.loads(raw_stdout)
        if not isinstance(payload, dict):
            raise ValueError("Bandit output root is not a JSON object.")
    except (json.JSONDecodeError, ValueError) as exc:
        return {
            "tool": "Bandit",
            "status": "error",
            "duration_ms": res.duration_ms,
            "finding_count": 0,
            "findings": [],
            "message": f"Failed to parse Bandit JSON output: {exc}",
        }

    results = payload.get("results", [])
    if not isinstance(results, list):
        results = []

    findings: list[dict[str, Any]] = []
    for item in results[:500]:
        if not isinstance(item, dict):
            continue
        test_id = str(item.get("test_id", ""))
        raw_sev = str(item.get("issue_severity", "LOW")).upper()
        confidence = str(item.get("issue_confidence", "MEDIUM")).title()

        # Promote well-known high-confidence RCE / shell injection tests to Critical
        if raw_sev == "HIGH" and test_id in _CRITICAL_BANDIT_IDS and confidence == "High":
            severity = "Critical"
        else:
            severity = raw_sev

        cwe_obj = item.get("issue_cwe")
        cwe_str = ""
        if isinstance(cwe_obj, dict) and cwe_obj.get("id"):
            cwe_str = f"CWE-{cwe_obj['id']}"

        test_name = str(item.get("test_name", test_id or "Bandit Security Issue")).replace("_", " ").title()
        issue_text = str(item.get("issue_text", ""))
        more_info = str(item.get("more_info", ""))
        code_snippet = sanitize_code_snippet(str(item.get("code", "")))

        rel_file = safe_relative_path(str(item.get("filename", "")), target_dir)
        line_no = int(item.get("line_number", 0) or 0)

        remediation = ""
        if more_info.startswith("https://"):
            remediation = f"Review Bandit guidance for {test_id} ({more_info}). "

        findings.append(
            enrich_finding(
                {
                    "title": f"{test_name} ({test_id})" if test_id else test_name,
                    "severity": severity,
                    "confidence": confidence,
                    "scanner": "Bandit",
                    "rule_id": test_id,
                    "cwe": cwe_str,
                    "file_path": rel_file,
                    "line_number": line_no,
                    "code_snippet": code_snippet,
                    "description": issue_text,
                    "remediation": remediation or None,
                }
            )
        )

    errors_count = len(payload.get("errors", [])) if isinstance(payload.get("errors"), list) else 0
    msg = f"Bandit completed cleanly ({len(findings)} finding(s))."
    if errors_count:
        msg += f" {errors_count} file(s) had syntax/parse warnings."

    return {
        "tool": "Bandit",
        "status": "executed",
        "duration_ms": res.duration_ms,
        "finding_count": len(findings),
        "findings": findings,
        "message": msg,
    }
