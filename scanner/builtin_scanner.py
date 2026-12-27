"""Built-in Python AST + static pattern security analyzer.

Explicitly identified as ``Built-in AST Analyzer`` in all scan results and
reports. Never executes, imports, or evaluates uploaded source code.
"""

from __future__ import annotations

import ast
import os
import re
import time
from pathlib import Path
from typing import Any

from scanner.categorizer import enrich_finding
from utils.security_utils import safe_relative_path, sanitize_code_snippet

_SECRET_VAR_RE = re.compile(
    r"(password|passwd|pwd|secret|secret_key|api_key|apikey|access_token|auth_token|"
    r"private_key|db_pass|db_password|aws_secret|jwt_secret|client_secret)",
    re.IGNORECASE,
)
_SQL_KEYWORDS_RE = re.compile(
    r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|UNION|WHERE)\b", re.IGNORECASE
)
_PLACEHOLDER_SECRETS = frozenset(
    {
        "",
        "changeme",
        "your-secret-here",
        "example",
        "placeholder",
        "none",
        "null",
        "test",
        "dummy",
    }
)
_SQL_EXEC_METHODS = frozenset({"execute", "executemany", "raw", "executescript"})


def _get_call_name(node: ast.Call) -> str:
    """Resolve dotted attribute name of an AST Call node."""
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        parts = [func.attr]
        cur = func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _snippet_around(lines: list[str], line_no: int) -> str:
    """Extract a 3-line code window around ``line_no``."""
    if not lines or line_no <= 0:
        return ""
    start = max(0, line_no - 2)
    end = min(len(lines), line_no + 1)
    formatted = [f"{idx + 1}: {lines[idx]}" for idx in range(start, end)]
    return sanitize_code_snippet("\n".join(formatted))


def _is_dynamic_sql_arg(node: ast.AST) -> bool:
    """Detect f-strings, %, .format(), or + concatenation containing SQL keywords."""
    if isinstance(node, ast.JoinedStr):
        literal_text = "".join(
            part.value for part in node.values if isinstance(part, ast.Constant) and isinstance(part.value, str)
        )
        return bool(_SQL_KEYWORDS_RE.search(literal_text))
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
        if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
            return bool(_SQL_KEYWORDS_RE.search(node.left.value))
        if isinstance(node.right, ast.Constant) and isinstance(node.right.value, str):
            return bool(_SQL_KEYWORDS_RE.search(node.right.value))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        if isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str):
            return bool(_SQL_KEYWORDS_RE.search(node.func.value.value))
    return False


class _SecurityASTVisitor(ast.NodeVisitor):
    """AST visitor detecting common Python security anti-patterns."""

    def __init__(self, rel_path: str, lines: list[str]) -> None:
        self.rel_path = rel_path
        self.lines = lines
        self.findings: list[dict[str, Any]] = []

    def _add(
        self,
        *,
        title: str,
        category: str,
        severity: str,
        rule_id: str,
        cwe: str,
        line_no: int,
        description: str,
        confidence: str = "High",
        remediation: str | None = None,
    ) -> None:
        self.findings.append(
            enrich_finding(
                {
                    "title": title,
                    "category": category,
                    "severity": severity,
                    "confidence": confidence,
                    "scanner": "Built-in AST Analyzer",
                    "rule_id": rule_id,
                    "cwe": cwe,
                    "file_path": self.rel_path,
                    "line_number": line_no,
                    "code_snippet": _snippet_around(self.lines, line_no),
                    "description": description,
                    "remediation": remediation,
                }
            )
        )

    def _check_secret_assignment(self, name: str, value_node: ast.AST, line_no: int) -> None:
        if not _SECRET_VAR_RE.search(name):
            return
        if isinstance(value_node, ast.Constant) and isinstance(value_node.value, str):
            val = value_node.value.strip()
            if len(val) >= 4 and val.lower() not in _PLACEHOLDER_SECRETS:
                # Avoid flagging obvious error/UI strings or regexes
                if " " in val and len(val) > 40:
                    return
                if name.lower().endswith("_regex") or name.lower().endswith("_msg"):
                    return
                self._add(
                    title=f"Hardcoded Secret Assigned to '{name}'",
                    category="Hardcoded Credentials",
                    severity="High" if "secret" in name.lower() or "key" in name.lower() else "Critical",
                    rule_id="AST-CRED-001",
                    cwe="CWE-798",
                    line_no=line_no,
                    description=(
                        f"A literal credential or secret value appears to be hardcoded in `{name}`."
                    ),
                )

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                self._check_secret_assignment(target.id, node.value, node.lineno)
                if target.id.upper() == "SESSION_COOKIE_SECURE" and isinstance(node.value, ast.Constant) and node.value.value is False:
                    self._add(
                        title="Insecure Session Cookie (Secure=False)",
                        category="Insecure Authentication",
                        severity="Medium",
                        rule_id="AST-AUTH-002",
                        cwe="CWE-614",
                        line_no=node.lineno,
                        description="SESSION_COOKIE_SECURE is explicitly disabled, allowing cookies over plain HTTP.",
                    )
                if target.id.upper() == "SESSION_COOKIE_HTTPONLY" and isinstance(node.value, ast.Constant) and node.value.value is False:
                    self._add(
                        title="Insecure Session Cookie (HttpOnly=False)",
                        category="Insecure Authentication",
                        severity="High",
                        rule_id="AST-AUTH-003",
                        cwe="CWE-1004",
                        line_no=node.lineno,
                        description="SESSION_COOKIE_HTTPONLY is False, allowing JavaScript (XSS) to steal session cookies.",
                    )
            elif isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) and isinstance(target.slice.value, str):
                key_name = target.slice.value
                self._check_secret_assignment(key_name, node.value, node.lineno)
                if key_name.upper() == "SESSION_COOKIE_HTTPONLY" and isinstance(node.value, ast.Constant) and node.value.value is False:
                    self._add(
                        title="Insecure Flask Cookie Config (HttpOnly=False)",
                        category="Insecure Authentication",
                        severity="High",
                        rule_id="AST-AUTH-003",
                        cwe="CWE-1004",
                        line_no=node.lineno,
                        description="Disabling HttpOnly exposes session identifiers to client-side scripts.",
                    )
                if key_name.upper() == "SESSION_COOKIE_SECURE" and isinstance(node.value, ast.Constant) and node.value.value is False:
                    self._add(
                        title="Insecure Flask Cookie Config (Secure=False)",
                        category="Insecure Authentication",
                        severity="Medium",
                        rule_id="AST-AUTH-002",
                        cwe="CWE-614",
                        line_no=node.lineno,
                        description="Disabling Secure allows session cookies to travel over unencrypted HTTP.",
                    )
                if key_name.upper() == "WTF_CSRF_ENABLED" and isinstance(node.value, ast.Constant) and node.value.value is False:
                    self._add(
                        title="CSRF Protection Explicitly Disabled",
                        category="Insecure Authentication",
                        severity="High",
                        rule_id="AST-AUTH-004",
                        cwe="CWE-352",
                        line_no=node.lineno,
                        description="CSRF protection is disabled via WTF_CSRF_ENABLED=False.",
                    )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = _get_call_name(node)
        short = name.split(".")[-1]
        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}

        # 1. SQL Injection
        if short in _SQL_EXEC_METHODS and node.args and _is_dynamic_sql_arg(node.args[0]):
            self._add(
                title="Potential SQL Injection in Dynamic Query",
                category="SQL Injection",
                severity="Critical",
                rule_id="AST-SQLI-001",
                cwe="CWE-89",
                line_no=node.lineno,
                description=(
                    f"`{name}()` receives a dynamically formatted/concatenated SQL string "
                    "instead of a parameterized query."
                ),
            )

        # 2. Command Injection
        if name in ("os.system", "os.popen") or short in ("system", "popen") and name.startswith("os."):
            self._add(
                title=f"OS Command Execution via {name}()",
                category="Command Injection",
                severity="Critical",
                rule_id="AST-CMD-001",
                cwe="CWE-78",
                line_no=node.lineno,
                description=f"`{name}()` invokes a system shell and risks command injection if any input is dynamic.",
            )
        if name.startswith("subprocess.") and "shell" in kw_map:
            shell_val = kw_map["shell"]
            if isinstance(shell_val, ast.Constant) and shell_val.value is True:
                self._add(
                    title=f"Subprocess Invocation with shell=True ({name})",
                    category="Command Injection",
                    severity="Critical",
                    rule_id="AST-CMD-002",
                    cwe="CWE-78",
                    line_no=node.lineno,
                    description="Using `shell=True` allows shell metacharacter injection and arbitrary command execution.",
                )

        # 3. Cross-Site Scripting (XSS)
        if short == "render_template_string" and node.args and not isinstance(node.args[0], ast.Constant):
            self._add(
                title="Dynamic render_template_string() (XSS / SSTI Risk)",
                category="Cross-Site Scripting (XSS)",
                severity="Critical",
                rule_id="AST-XSS-001",
                cwe="CWE-79",
                line_no=node.lineno,
                description=(
                    "Passing non-constant input to `render_template_string()` enables Cross-Site Scripting "
                    "and Server-Side Template Injection (SSTI)."
                ),
            )
        elif short == "Markup" and node.args and not isinstance(node.args[0], ast.Constant):
            self._add(
                title="Unsafe Markup() Bypasses Autoescaping",
                category="Cross-Site Scripting (XSS)",
                severity="High",
                rule_id="AST-XSS-002",
                cwe="CWE-79",
                line_no=node.lineno,
                description="Wrapping dynamic content in `Markup()` disables Jinja2 HTML escaping.",
            )

        # 4. Weak Password Practices
        if name in ("hashlib.md5", "hashlib.sha1"):
            self._add(
                title=f"Weak Cryptographic Hash ({name})",
                category="Weak Password Practices",
                severity="High",
                rule_id="AST-PW-001",
                cwe="CWE-916",
                line_no=node.lineno,
                description=(
                    f"`{name}()` is cryptographically weak and unsuitable for password storage, "
                    "digital signatures, or security-sensitive digests."
                ),
            )

        # 5. Insecure File Handling & Deserialization
        if name in ("pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads"):
            self._add(
                title=f"Unsafe Deserialization ({name})",
                category="Insecure File Handling",
                severity="Critical",
                rule_id="AST-FILE-001",
                cwe="CWE-502",
                line_no=node.lineno,
                description=f"`{name}()` can execute arbitrary code when deserializing untrusted input.",
            )
        if name == "yaml.load" and "Loader" not in kw_map:
            self._add(
                title="Unsafe yaml.load() Without SafeLoader",
                category="Insecure File Handling",
                severity="High",
                rule_id="AST-FILE-002",
                cwe="CWE-502",
                line_no=node.lineno,
                description="Calling `yaml.load()` without `Loader=yaml.SafeLoader` permits arbitrary object execution.",
            )
        if short == "extractall" and "filter" not in kw_map:
            self._add(
                title="Unvalidated Archive Extraction (extractall)",
                category="Insecure File Handling",
                severity="High",
                rule_id="AST-FILE-003",
                cwe="CWE-22",
                line_no=node.lineno,
                description=(
                    "Calling `extractall()` without validating member paths exposes applications to "
                    "ZIP Slip / tar path traversal overwrites."
                ),
            )
        if short == "open" and node.args and isinstance(node.args[0], (ast.JoinedStr, ast.BinOp)):
            self._add(
                title="Dynamic File Path Passed to open()",
                category="Insecure File Handling",
                severity="Medium",
                confidence="Medium",
                rule_id="AST-FILE-004",
                cwe="CWE-22",
                line_no=node.lineno,
                description=(
                    "Dynamically constructed path passed to `open()`. Verify path traversal "
                    "protection using `Path.resolve().is_relative_to()`."
                ),
            )

        # 6. Insecure Authentication / Debug Mode
        if short == "run" and "debug" in kw_map:
            dbg = kw_map["debug"]
            if isinstance(dbg, ast.Constant) and dbg.value is True:
                self._add(
                    title="Application Debug Mode Enabled (debug=True)",
                    category="Insecure Authentication",
                    severity="High",
                    rule_id="AST-AUTH-001",
                    cwe="CWE-489",
                    line_no=node.lineno,
                    description=(
                        "Running a web framework with `debug=True` exposes stack traces and "
                        "interactive debug consoles allowing remote code execution."
                    ),
                )

        # 7. Sensitive Data Exposure
        if name.startswith("requests.") and "verify" in kw_map:
            ver = kw_map["verify"]
            if isinstance(ver, ast.Constant) and ver.value is False:
                self._add(
                    title="TLS Certificate Verification Disabled (verify=False)",
                    category="Sensitive Data Exposure",
                    severity="High",
                    rule_id="AST-DATA-001",
                    cwe="CWE-295",
                    line_no=node.lineno,
                    description="Setting `verify=False` disables TLS validation and enables MITM interception.",
                )
        if short in ("info", "debug", "warning", "error") and name.startswith(("logging.", "logger.", "app.logger.")):
            for arg in node.args:
                if isinstance(arg, ast.JoinedStr):
                    src = ast.unparse(arg) if hasattr(ast, "unparse") else ""
                    if _SECRET_VAR_RE.search(src):
                        self._add(
                            title="Potential Secret Written to Application Logs",
                            category="Sensitive Data Exposure",
                            severity="Medium",
                            rule_id="AST-DATA-002",
                            cwe="CWE-532",
                            line_no=node.lineno,
                            description="A sensitive variable name appears inside a formatted log statement.",
                        )

        # 8. Improper Input Validation (eval/exec/compile/XML/open redirect)
        if name in ("eval", "exec"):
            self._add(
                title=f"Dangerous Dynamic Code Execution via {name}()",
                category="Improper Input Validation",
                severity="Critical",
                rule_id="AST-VAL-001",
                cwe="CWE-94",
                line_no=node.lineno,
                description=f"`{name}()` executes arbitrary Python code and is critical if reachable with user input.",
            )
        if name in ("xml.etree.ElementTree.fromstring", "xml.etree.ElementTree.parse", "ET.fromstring", "ET.parse"):
            self._add(
                title=f"Unsafe XML Parsing ({name})",
                category="Improper Input Validation",
                severity="Medium",
                rule_id="AST-VAL-002",
                cwe="CWE-611",
                line_no=node.lineno,
                description="Standard `xml.etree` parsers are vulnerable to XML entity expansion attacks; use `defusedxml`.",
            )
        if short == "redirect" and node.args and isinstance(node.args[0], ast.Call):
            arg_call = _get_call_name(node.args[0])
            if "request." in arg_call:
                self._add(
                    title="Potential Open Redirect from Request Input",
                    category="Improper Input Validation",
                    severity="Medium",
                    rule_id="AST-VAL-003",
                    cwe="CWE-601",
                    line_no=node.lineno,
                    description="Redirecting directly to a request parameter without host validation enables phishing attacks.",
                )

        # Weak PRNG check
        if name in ("random.random", "random.randint", "random.choice") and any(
            k in "\n".join(self.lines[max(0, node.lineno - 2): node.lineno]).lower()
            for k in ("token", "secret", "otp", "password", "key", "session")
        ):
            self._add(
                title="Predictable PRNG Used in Security Context",
                category="Weak Password Practices",
                severity="Medium",
                rule_id="AST-PW-002",
                cwe="CWE-338",
                line_no=node.lineno,
                description="`random` is not cryptographically secure. Use `secrets` for tokens, OTPs, and passwords.",
            )

        self.generic_visit(node)


def run_builtin_ast_scan(target_dir: str, max_files: int = 250) -> dict[str, Any]:
    """Scan Python source files under ``target_dir`` using pure AST parsing (no execution)."""
    start = time.monotonic()
    base = Path(target_dir).resolve()
    findings: list[dict[str, Any]] = []
    scanned_files = 0
    parse_errors = 0

    for root, dirs, files in os.walk(base, followlinks=False):
        dirs[:] = [d for d in dirs if d not in ("__pycache__", ".git", "venv", ".venv")]
        for fname in sorted(files):
            if scanned_files >= max_files:
                break
            path = Path(root) / fname
            if path.is_symlink() or path.suffix.lower() not in (".py", ".pyw"):
                continue
            if not path.resolve().is_relative_to(base):
                continue

            scanned_files += 1
            rel_path = safe_relative_path(str(path), str(base))
            try:
                source = path.read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(source, filename=rel_path)
            except SyntaxError:
                parse_errors += 1
                continue
            except OSError:
                continue

            visitor = _SecurityASTVisitor(rel_path, source.splitlines())
            visitor.visit(tree)
            findings.extend(visitor.findings)

            # Lightweight pattern check for insecure bind-all (0.0.0.0) & HTTP sensitive URLs
            for idx, line in enumerate(source.splitlines(), start=1):
                if "0.0.0.0" in line and ("host" in line.lower() or "run(" in line.lower()):
                    findings.append(
                        enrich_finding(
                            {
                                "title": "Server Bound to All Network Interfaces (0.0.0.0)",
                                "category": "Sensitive Data Exposure",
                                "severity": "Low",
                                "confidence": "Medium",
                                "scanner": "Built-in AST Analyzer",
                                "rule_id": "AST-DATA-003",
                                "cwe": "CWE-605",
                                "file_path": rel_path,
                                "line_number": idx,
                                "code_snippet": _snippet_around(source.splitlines(), idx),
                                "description": (
                                    "Binding directly to `0.0.0.0` exposes the service on all network interfaces. "
                                    "Prefer `127.0.0.1` behind a hardened reverse proxy in production."
                                ),
                            }
                        )
                    )

    duration_ms = int((time.monotonic() - start) * 1000)
    msg = f"Built-in AST Analyzer inspected {scanned_files} Python file(s) ({len(findings)} finding(s))."
    if parse_errors:
        msg += f" {parse_errors} file(s) could not be parsed due to syntax errors."

    return {
        "tool": "Built-in AST Analyzer",
        "status": "executed",
        "duration_ms": duration_ms,
        "finding_count": len(findings),
        "findings": findings,
        "message": msg,
    }
