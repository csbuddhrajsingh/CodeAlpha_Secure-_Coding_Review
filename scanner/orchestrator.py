"""Centralized ScanEngine orchestrating Bandit, Semgrep, pip-audit, and AST Analyzer.

Features:
- Runs every scanner independently inside a temporary read-only isolated copy
- Reports real step-by-step progress callbacks (used by UI progress bar polling)
- Handles per-scanner errors and timeouts gracefully without aborting the whole audit
- Deduplicates cross-scanner findings using deterministic SHA-256 fingerprints while
  recording ``also_detected_by`` and ``duplicate_count``
- Computes real scan coverage percentage and indicative risk score
"""

from __future__ import annotations

import shutil
import time
from datetime import datetime, timezone
from typing import Any, Callable

from scanner.bandit_scanner import run_bandit_scan
from scanner.builtin_scanner import run_builtin_ast_scan
from scanner.categorizer import SEVERITY_ORDER, compute_security_score
from scanner.dependency_scanner import find_requirements_files, run_dependency_scan
from scanner.semgrep_scanner import run_semgrep_scan
from utils.file_validator import isolated_scan_copy
from utils.security_utils import resolve_executable

_SEVERITY_RANK = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}
_EXTERNAL_TOOLS = frozenset({"Bandit", "Semgrep", "pip-audit"})

ProgressCallback = Callable[[int, str], None]


def get_scanner_health(config: dict[str, Any]) -> list[dict[str, str]]:
    """Report live installation availability of each configured security tool."""
    checks = [
        ("Bandit", config.get("BANDIT_BIN", "bandit"), "pip install bandit", "Python SAST (insecure patterns & secrets)"),
        ("Semgrep", config.get("SEMGREP_BIN", "semgrep"), "pip install semgrep", "Multi-rule semantic security analysis"),
        ("pip-audit", config.get("PIP_AUDIT_BIN", "pip-audit"), "pip install pip-audit", "PyPI / OSV dependency CVE scanner"),
        ("Built-in AST Analyzer", "python3", "Included", "Offline pure-AST fallback analyzer"),
    ]
    report: list[dict[str, str]] = []
    for name, binary, install_cmd, purpose in checks:
        if name == "Built-in AST Analyzer":
            available = bool(config.get("ENABLE_BUILTIN_FALLBACK", True))
            path = "built-in" if available else ""
        else:
            path = resolve_executable(str(binary)) or ""
            available = bool(path)
        report.append(
            {
                "name": name,
                "available": "yes" if available else "no",
                "path": path,
                "install_cmd": install_cmd,
                "purpose": purpose,
            }
        )
    return report


def deduplicate_findings(findings: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Deduplicate findings sharing the same fingerprint, preserving provenance.

    Returns ``(deduplicated_findings, duplicate_count_merged)``.
    External tool findings (Bandit/Semgrep/pip-audit) are preferred over Built-in AST
    findings when multiple tools report the same issue.
    """
    best: dict[str, dict[str, Any]] = {}
    seen_scanners: dict[str, set[str]] = {}
    merged_dupes = 0

    for item in findings:
        fp = str(
            item.get("fingerprint")
            or f"{item.get('file_path', '')}|{item.get('line_number', 0)}|{item.get('category', '')}"
        )
        scanner_name = str(item.get("scanner", "Unknown"))

        if fp not in best:
            best[fp] = dict(item, fingerprint=fp)
            seen_scanners[fp] = {scanner_name}
            continue

        merged_dupes += 1
        seen_scanners[fp].add(scanner_name)
        existing = best[fp]

        cur_ext = scanner_name in _EXTERNAL_TOOLS
        prev_ext = existing.get("scanner") in _EXTERNAL_TOOLS
        cur_rank = _SEVERITY_RANK.get(str(item.get("severity", "Low")), 4)
        prev_rank = _SEVERITY_RANK.get(str(existing.get("severity", "Low")), 4)

        if cur_ext and not prev_ext:
            winner = dict(item, fingerprint=fp)
            if prev_rank < cur_rank:
                winner["severity"] = existing["severity"]
            # Prefer real snippet over empty
            if not winner.get("code_snippet") and existing.get("code_snippet"):
                winner["code_snippet"] = existing["code_snippet"]
            best[fp] = winner
        elif cur_ext == prev_ext and cur_rank < prev_rank:
            winner = dict(item, fingerprint=fp)
            if not winner.get("code_snippet") and existing.get("code_snippet"):
                winner["code_snippet"] = existing["code_snippet"]
            best[fp] = winner
        elif not existing.get("code_snippet") and item.get("code_snippet"):
            existing["code_snippet"] = item["code_snippet"]

    for fp, item in best.items():
        all_tools = sorted(seen_scanners[fp])
        item["duplicate_count"] = len(all_tools)
        others = [t for t in all_tools if t != item.get("scanner")]
        item["also_detected_by"] = ", ".join(others)

    deduped = list(best.values())
    deduped.sort(
        key=lambda f: (
            _SEVERITY_RANK.get(str(f.get("severity", "Low")), 4),
            str(f.get("file_path", "")),
            int(f.get("line_number", 0) or 0),
        )
    )
    return deduped, merged_dupes


class ScanEngine:
    """Centralized security scanning engine with isolated working copies & progress."""

    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config
        self.timeout_s = int(config.get("SCANNER_TIMEOUT_SECONDS", 60))
        self.max_out = int(config.get("SCANNER_MAX_OUTPUT_BYTES", 5 * 1024 * 1024))
        self.mem_mb = int(config.get("SCANNER_MEMORY_LIMIT_MB", 768))
        self.cpu_s = int(config.get("SCANNER_CPU_LIMIT_SECONDS", 45))
        self.enable_fallback = bool(config.get("ENABLE_BUILTIN_FALLBACK", True))

    def _emit(self, cb: ProgressCallback | None, pct: int, stage: str) -> None:
        if cb is not None:
            try:
                cb(pct, stage)
            except Exception:
                pass

    def run(
        self,
        target_dir: str,
        *,
        progress_cb: ProgressCallback | None = None,
    ) -> dict[str, Any]:
        started_dt = datetime.now(timezone.utc)
        t0 = time.monotonic()

        tools_summary: dict[str, dict[str, Any]] = {}
        combined: list[dict[str, Any]] = []

        self._emit(progress_cb, 12, "Creating isolated read-only scan workspace")
        with isolated_scan_copy(target_dir) as isolated_dir:
            has_reqs = bool(find_requirements_files(isolated_dir))

            # 1. Bandit
            self._emit(progress_cb, 25, "Running Bandit (Python SAST)")
            try:
                bandit_res = run_bandit_scan(
                    isolated_dir,
                    bandit_bin=str(self.config.get("BANDIT_BIN", "bandit")),
                    timeout_seconds=self.timeout_s,
                    max_output_bytes=self.max_out,
                    memory_limit_mb=self.mem_mb,
                    cpu_limit_seconds=self.cpu_s,
                )
            except Exception as exc:
                bandit_res = {
                    "tool": "Bandit",
                    "status": "error",
                    "duration_ms": 0,
                    "finding_count": 0,
                    "findings": [],
                    "message": f"Unexpected Bandit error: {exc}",
                }
            tools_summary["Bandit"] = {
                k: bandit_res[k] for k in ("status", "duration_ms", "finding_count", "message")
            }
            combined.extend(bandit_res["findings"])

            # 2. Semgrep
            self._emit(progress_cb, 48, "Running Semgrep (semantic pattern rules)")
            try:
                semgrep_res = run_semgrep_scan(
                    isolated_dir,
                    semgrep_bin=str(self.config.get("SEMGREP_BIN", "semgrep")),
                    rules_path=str(self.config.get("SEMGREP_RULES_PATH", "")),
                    timeout_seconds=self.timeout_s,
                    max_output_bytes=self.max_out,
                    memory_limit_mb=0,  # OCaml runtime requires virtual address headroom
                    cpu_limit_seconds=self.cpu_s,
                )
            except Exception as exc:
                semgrep_res = {
                    "tool": "Semgrep",
                    "status": "error",
                    "duration_ms": 0,
                    "finding_count": 0,
                    "findings": [],
                    "message": f"Unexpected Semgrep error: {exc}",
                }
            tools_summary["Semgrep"] = {
                k: semgrep_res[k] for k in ("status", "duration_ms", "finding_count", "message")
            }
            combined.extend(semgrep_res["findings"])

            # 3. pip-audit
            self._emit(progress_cb, 70, "Running pip-audit (dependency vulnerabilities)")
            try:
                dep_res = run_dependency_scan(
                    isolated_dir,
                    pip_audit_bin=str(self.config.get("PIP_AUDIT_BIN", "pip-audit")),
                    timeout_seconds=self.timeout_s,
                    max_output_bytes=self.max_out,
                    memory_limit_mb=self.mem_mb,
                    cpu_limit_seconds=self.cpu_s,
                    enable_offline_fallback=self.enable_fallback,
                )
            except Exception as exc:
                dep_res = {
                    "tool": "pip-audit",
                    "status": "error",
                    "duration_ms": 0,
                    "finding_count": 0,
                    "findings": [],
                    "message": f"Unexpected pip-audit error: {exc}",
                }
            tools_summary["pip-audit"] = {
                k: dep_res[k] for k in ("status", "duration_ms", "finding_count", "message")
            }
            combined.extend(dep_res["findings"])

            # 4. Built-in AST Analyzer (explicitly labeled supplemental/offline analyzer)
            if self.enable_fallback:
                self._emit(progress_cb, 84, "Running Built-in AST Analyzer")
                ast_res = run_builtin_ast_scan(isolated_dir)
                tools_summary["Built-in AST Analyzer"] = {
                    k: ast_res[k] for k in ("status", "duration_ms", "finding_count", "message")
                }
                combined.extend(ast_res["findings"])

        self._emit(progress_cb, 94, "Deduplicating findings and calculating risk score")
        final_findings, duplicate_count = deduplicate_findings(combined)

        # Coverage calculation: Bandit + Semgrep (+ pip-audit if requirements manifest present)
        applicable = ["Bandit", "Semgrep"] + (["pip-audit"] if has_reqs else [])
        executed_applicable = sum(
            1 for name in applicable if tools_summary.get(name, {}).get("status") == "executed"
        )
        coverage_pct = round((executed_applicable / len(applicable)) * 100) if applicable else 100
        # Credit partial coverage (40% max) when only Built-in AST ran offline
        if coverage_pct == 0 and tools_summary.get("Built-in AST Analyzer", {}).get("status") == "executed":
            coverage_pct = 35

        score_info = compute_security_score(final_findings, coverage_pct=coverage_pct)
        duration_ms = int((time.monotonic() - t0) * 1000)
        completed_dt = datetime.now(timezone.utc)

        any_executed = any(t["status"] == "executed" for t in tools_summary.values())
        status = "completed" if any_executed else "partial"

        return {
            "status": status,
            "started_at": started_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "completed_at": completed_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "duration_ms": duration_ms,
            "coverage_pct": coverage_pct,
            "duplicate_count": duplicate_count,
            "security_score": score_info["score"],
            "grade": score_info["grade"],
            "risk_rating": score_info["risk_rating"],
            "severity_counts": score_info["counts"],
            "deductions": score_info["deductions"],
            "scoring_details": score_info["details"],
            "tools_summary": tools_summary,
            "findings": final_findings,
            "pdf_engine": "ReportLab" if _has_reportlab() else "Built-in PDF 1.4 Engine",
        }


def execute_security_audit(
    target_dir: str,
    config: dict[str, Any],
    *,
    progress_cb: ProgressCallback | None = None,
) -> dict[str, Any]:
    """Convenience wrapper executing the centralized ``ScanEngine``."""
    return ScanEngine(config).run(target_dir, progress_cb=progress_cb)


def _has_reportlab() -> bool:
    try:
        import reportlab  # noqa: F401
        return True
    except ImportError:
        return False


def has_disk_space(path: str, min_mb: int = 50) -> bool:
    try:
        usage = shutil.disk_usage(path)
        return usage.free >= min_mb * 1024 * 1024
    except OSError:
        return True
