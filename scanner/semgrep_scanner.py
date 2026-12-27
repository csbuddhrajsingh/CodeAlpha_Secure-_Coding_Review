"""Safe Semgrep CLI integration using offline local security rules.

Fixes two real-world Semgrep OSS behaviors on locked-down Linux systems:
- Points ``XDG_CONFIG_HOME`` and ``SEMGREP_SETTINGS_FILE`` to ``/tmp`` so
  read-only home directories never crash Semgrep startup.
- Extracts actual source context lines safely from disk when Semgrep OSS
  returns ``"requires login"`` in ``extra.lines``.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from scanner.categorizer import enrich_finding
from utils.security_utils import (
    resolve_executable,
    run_sandboxed_subprocess,
    safe_relative_path,
    sanitize_code_snippet,
)


def _read_snippet_from_source(base_dir: str, rel_file: str, line_no: int) -> str:
    """Safely read a 3-line source excerpt without executing target code."""
    if line_no <= 0 or not rel_file:
        return ""
    try:
        root = Path(base_dir).resolve()
        candidate = (root / rel_file).resolve()
        if not candidate.is_relative_to(root) or not candidate.is_file() or candidate.is_symlink():
            return ""
        lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
        start = max(0, line_no - 2)
        end = min(len(lines), line_no + 1)
        excerpt = [f"{i + 1}: {lines[i]}" for i in range(start, end)]
        return sanitize_code_snippet("\n".join(excerpt))
    except OSError:
        return ""


def run_semgrep_scan(
    target_dir: str,
    *,
    semgrep_bin: str = "semgrep",
    rules_path: str = "",
    timeout_seconds: int = 90,
    max_output_bytes: int = 5 * 1024 * 1024,
    memory_limit_mb: int = 0,  # 0 skips strict RLIMIT_AS for Semgrep's OCaml runtime
    cpu_limit_seconds: int = 60,
) -> dict[str, Any]:
    """Run Semgrep offline against ``target_dir`` with local YAML security rules."""
    executable = resolve_executable(semgrep_bin)
    if executable is None:
        return {
            "tool": "Semgrep",
            "status": "not_installed",
            "duration_ms": 0,
            "finding_count": 0,
            "findings": [],
            "message": (
                "Semgrep is not installed in the current environment. "
                "Install it with: pip install semgrep"
            ),
        }

    config_arg = rules_path if (rules_path and os.path.isfile(rules_path)) else "auto"
    args = [
        executable,
        "--config",
        config_arg,
        "--json",
        "--quiet",
        "--no-git-ignore",
        "--metrics=off",
        target_dir,
    ]
    res = run_sandboxed_subprocess(
        args,
        cwd=target_dir,
        timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes,
        memory_limit_mb=memory_limit_mb,
        cpu_limit_seconds=cpu_limit_seconds,
        extra_env={
            "XDG_CONFIG_HOME": "/tmp",
            "SEMGREP_SETTINGS_FILE": "/tmp/semgrep_settings.yml",
            "SEMGREP_SEND_METRICS": "off",
            "SEMGREP_ENABLE_VERSION_CHECK": "0",
        },
    )

    if res.status != "ok":
        return {
            "tool": "Semgrep",
            "status": res.status,
            "duration_ms": res.duration_ms,
            "finding_count": 0,
            "findings": [],
            "message": res.error_message or "Semgrep execution failed.",
        }

    raw_stdout = res.stdout.strip()
    if not raw_stdout:
        err_preview = (res.stderr or "").strip()[:240]
        status = "error" if (res.returncode not in (0, 1) and err_preview) else "executed"
        return {
            "tool": "Semgrep",
            "status": status,
            "duration_ms": res.duration_ms,
            "finding_count": 0,
            "findings": [],
            "message": err_preview or "Semgrep completed with no findings.",
        }

    try:
        payload = json.loads(raw_stdout)
        if not isinstance(payload, dict):
            raise ValueError("Semgrep output root is not a JSON object.")
    except (json.JSONDecodeError, ValueError) as exc:
        return {
            "tool": "Semgrep",
            "status": "error",
            "duration_ms": res.duration_ms,
            "finding_count": 0,
            "findings": [],
            "message": f"Failed to parse Semgrep JSON output: {exc}",
        }

    results = payload.get("results", [])
    if not isinstance(results, list):
        results = []

    findings: list[dict[str, Any]] = []
    for item in results[:500]:
        if not isinstance(item, dict):
            continue
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        start_obj = item.get("start") if isinstance(item.get("start"), dict) else {}

        check_id = str(item.get("check_id", "semgrep-rule"))
        short_rule = check_id.split(".")[-1]
        message = str(extra.get("message", short_rule))
        raw_sev = str(extra.get("severity", "WARNING")).upper()
        sev_map = {"ERROR": "High", "WARNING": "Medium", "INFO": "Informational"}
        severity = sev_map.get(raw_sev, raw_sev)

        cwe_val = metadata.get("cwe", "")
        cwe_str = str(cwe_val[0]) if isinstance(cwe_val, list) and cwe_val else str(cwe_val or "")

        owasp_val = metadata.get("owasp", "")
        owasp_str = str(owasp_val[0]) if isinstance(owasp_val, list) and owasp_val else str(owasp_val or "")

        rel_file = safe_relative_path(str(item.get("path", "")), target_dir)
        line_no = int(start_obj.get("line", 0) or 0)

        raw_lines = str(extra.get("lines", "")).strip()
        if not raw_lines or raw_lines.lower() == "requires login":
            snippet = _read_snippet_from_source(target_dir, rel_file, line_no)
        else:
            snippet = sanitize_code_snippet(raw_lines)

        remediation = str(metadata.get("remediation", "")) or None

        findings.append(
            enrich_finding(
                {
                    "title": short_rule.replace("-", " ").replace("_", " ").title(),
                    "category": metadata.get("category"),
                    "severity": severity,
                    "confidence": str(metadata.get("confidence", "High")).title(),
                    "scanner": "Semgrep",
                    "rule_id": short_rule,
                    "cwe": cwe_str,
                    "owasp": owasp_str,
                    "file_path": rel_file,
                    "line_number": line_no,
                    "code_snippet": snippet,
                    "description": message,
                    "remediation": remediation,
                }
            )
        )

    return {
        "tool": "Semgrep",
        "status": "executed",
        "duration_ms": res.duration_ms,
        "finding_count": len(findings),
        "findings": findings,
        "message": f"Semgrep completed using {'local rules' if config_arg != 'auto' else 'auto rules'} ({len(findings)} finding(s)).",
    }
