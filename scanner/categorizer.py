"""Vulnerability categorization, fingerprinting, diff guidance, and risk scoring.

Documented Risk Scoring Methodology (0-100 Indicative Metric):
- Baseline score is 100.
- Each finding incurs a deduction based on:
    1. Severity base weight (Critical=20, High=11, Medium=5, Low=2, Info=0)
    2. Category risk multiplier (1.00x - 1.25x reflecting exploitability & blast radius)
    3. Number of findings (per-severity caps prevent single-rule noise from hiding other tiers)
    4. Scan coverage factor (reported explicitly; scores below 100% coverage carry a
       coverage penalty warning noting unexecuted scanners)
- IMPORTANT: This score is an indicative project metric derived from automated
  analysis. It is NOT a formal security certification or penetration test result.
"""

from __future__ import annotations

import hashlib
from typing import Any

SCORE_DISCLAIMER = (
    "This risk score is an indicative project metric derived from automated static "
    "and dependency analysis—it is NOT a formal security certification."
)

CANONICAL_CATEGORIES: tuple[str, ...] = (
    "SQL Injection",
    "Cross-Site Scripting (XSS)",
    "Command Injection",
    "Hardcoded Credentials",
    "Weak Password Practices",
    "Insecure File Handling",
    "Insecure Authentication",
    "Sensitive Data Exposure",
    "Insecure Dependencies",
    "Improper Input Validation",
)

SEVERITY_ORDER: tuple[str, ...] = ("Critical", "High", "Medium", "Low", "Informational")

SEVERITY_WEIGHTS: dict[str, tuple[int, int]] = {
    # severity -> (points per finding, max base deduction for that tier)
    "Critical": (22, 66),
    "High": (12, 48),
    "Medium": (6, 30),
    "Low": (2, 14),
    "Informational": (0, 0),
}

CATEGORY_RISK_MULTIPLIERS: dict[str, float] = {
    "SQL Injection": 1.25,
    "Command Injection": 1.25,
    "Hardcoded Credentials": 1.20,
    "Cross-Site Scripting (XSS)": 1.15,
    "Insecure Authentication": 1.15,
    "Weak Password Practices": 1.10,
    "Insecure File Handling": 1.15,
    "Sensitive Data Exposure": 1.05,
    "Insecure Dependencies": 1.05,
    "Improper Input Validation": 1.00,
}

CATEGORY_DIFF_EXAMPLES: dict[str, dict[str, str]] = {
    "SQL Injection": {
        "insecure": 'cur.execute(f"SELECT * FROM users WHERE username = \'{user}\'")',
        "secure": 'cur.execute("SELECT * FROM users WHERE username = ?", (user,))',
    },
    "Cross-Site Scripting (XSS)": {
        "insecure": 'return render_template_string(f"<h1>Hello {name}</h1>")',
        "secure": 'return render_template("welcome.html", name=name)  # autoescaped',
    },
    "Command Injection": {
        "insecure": 'subprocess.run(f"ping -c 1 {host}", shell=True)',
        "secure": 'subprocess.run(["ping", "-c", "1", validated_host], shell=False, timeout=5)',
    },
    "Hardcoded Credentials": {
        "insecure": 'app.config["SECRET_KEY"] = "hardcoded-secret-123"',
        "secure": 'app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]',
    },
    "Weak Password Practices": {
        "insecure": 'pw_hash = hashlib.md5(password.encode()).hexdigest()',
        "secure": 'pw_hash = PasswordHasher().hash(password)  # Argon2id',
    },
    "Insecure File Handling": {
        "insecure": 'data = pickle.loads(untrusted_bytes)\nconfig = yaml.load(raw)',
        "secure": 'data = json.loads(untrusted_text)\nconfig = yaml.safe_load(raw)',
    },
    "Insecure Authentication": {
        "insecure": 'app.config["SESSION_COOKIE_HTTPONLY"] = False\napp.run(debug=True)',
        "secure": 'app.config["SESSION_COOKIE_HTTPONLY"] = True\napp.run(debug=False)',
    },
    "Sensitive Data Exposure": {
        "insecure": 'resp = requests.get("https://api.example.com", verify=False)',
        "secure": 'resp = requests.get("https://api.example.com", verify=True, timeout=10)',
    },
    "Insecure Dependencies": {
        "insecure": 'PyYAML==5.3.1\nrequests==2.25.1',
        "secure": 'PyYAML>=6.0.2\nrequests>=2.32.3  # verified via pip-audit',
    },
    "Improper Input Validation": {
        "insecure": 'value = eval(request.args.get("expr", "0"))',
        "secure": 'value = ast.literal_eval(validated_literal)',
    },
}

CATEGORY_GUIDANCE: dict[str, dict[str, str]] = {
    "SQL Injection": {
        "cwe": "CWE-89",
        "owasp": "A03:2021 - Injection",
        "impact": (
            "Attackers may read, modify, or delete arbitrary database records, "
            "bypass authentication, or in severe configurations achieve remote code execution."
        ),
        "remediation": (
            "Use parameterized queries (prepared statements) with placeholders (`?` or `%s`) "
            "or a safe ORM query builder. Never concatenate, f-string, or `.format()` untrusted "
            "input into SQL statements. Apply least-privilege database accounts."
        ),
    },
    "Cross-Site Scripting (XSS)": {
        "cwe": "CWE-79",
        "owasp": "A03:2021 - Injection",
        "impact": (
            "Malicious JavaScript executed in victims' browsers can hijack sessions, "
            "steal CSRF tokens, impersonate users, or manipulate page content."
        ),
        "remediation": (
            "Rely on Jinja2 contextual autoescaping. Avoid `Markup()`, `|safe`, and "
            "`render_template_string()` with user data. Enforce a strict Content-Security-Policy "
            "(CSP) header and mark session cookies `HttpOnly`."
        ),
    },
    "Command Injection": {
        "cwe": "CWE-78",
        "owasp": "A03:2021 - Injection",
        "impact": (
            "Untrusted input passed to a system shell allows attackers to execute arbitrary "
            "operating system commands with the privileges of the running application."
        ),
        "remediation": (
            "Pass command arguments as a list with `shell=False` instead of invoking a shell. "
            "Prefer native Python libraries over shelling out. Strictly allowlist any dynamic "
            "arguments and run subprocesses with minimal privileges and timeouts."
        ),
    },
    "Hardcoded Credentials": {
        "cwe": "CWE-798",
        "owasp": "A07:2021 - Identification and Authentication Failures",
        "impact": (
            "Hardcoded passwords, API keys, or secret keys committed to source code expose "
            "critical systems to anyone with repository, backup, or artifact access."
        ),
        "remediation": (
            "Remove all embedded secrets immediately and rotate compromised credentials. "
            "Load secrets from environment variables or a dedicated secrets manager (e.g. Vault). "
            "Add secret-scanning pre-commit hooks."
        ),
    },
    "Weak Password Practices": {
        "cwe": "CWE-916",
        "owasp": "A02:2021 - Cryptographic Failures",
        "impact": (
            "Fast unsalted hashes (MD5, SHA-1, plain SHA-256) or weak passwords enable "
            "attackers to crack leaked password databases rapidly using GPUs or rainbow tables."
        ),
        "remediation": (
            "Hash passwords with a memory-hard adaptive KDF such as Argon2id (`argon2-cffi`) "
            "or `bcrypt` with an appropriate work factor. Enforce strong password length/complexity "
            "policies and avoid reversible encryption for passwords."
        ),
    },
    "Insecure File Handling": {
        "cwe": "CWE-22 / CWE-502",
        "owasp": "A01:2021 - Broken Access Control",
        "impact": (
            "Improper file paths, unsafe archive extraction, or unsafe deserialization can lead "
            "to arbitrary file overwrite, sensitive file disclosure, or remote code execution."
        ),
        "remediation": (
            "Validate filenames with allowlists, resolve paths with `Path.resolve()`, and verify "
            "containment via `is_relative_to()`. Never use `pickle` or `yaml.load()` on untrusted "
            "data; use `json` or `yaml.safe_load()`. Guard ZIP/tar extraction against traversal and bombs."
        ),
    },
    "Insecure Authentication": {
        "cwe": "CWE-287 / CWE-614",
        "owasp": "A07:2021 - Identification and Authentication Failures",
        "impact": (
            "Weak session cookies, missing CSRF checks, debug consoles, or broken auth flows "
            "enable session hijacking, account takeover, or unauthorized privilege escalation."
        ),
        "remediation": (
            "Disable Flask `debug=True` in production. Configure `SESSION_COOKIE_HTTPONLY=True`, "
            "`SESSION_COOKIE_SAMESITE='Lax'` or `'Strict'`, and `SESSION_COOKIE_SECURE=True` over HTTPS. "
            "Regenerate sessions on login, enforce CSRF tokens, and rate-limit login attempts."
        ),
    },
    "Sensitive Data Exposure": {
        "cwe": "CWE-319 / CWE-532",
        "owasp": "A02:2021 - Cryptographic Failures",
        "impact": (
            "Disabled TLS verification, insecure HTTP transport, weak ciphers, or logging secrets "
            "exposes credentials, tokens, and personal data to interception or unauthorized disclosure."
        ),
        "remediation": (
            "Enforce HTTPS/TLS everywhere and never set `verify=False`. Use modern TLS 1.2+ ciphers, "
            "avoid deprecated protocols (SSLv3/TLS 1.0/1.1), and scrub passwords, tokens, and PII "
            "from application logs and error responses."
        ),
    },
    "Insecure Dependencies": {
        "cwe": "CWE-1104",
        "owasp": "A06:2021 - Vulnerable and Outdated Components",
        "impact": (
            "Known CVEs in third-party libraries expose the application to publicly documented "
            "exploits ranging from denial of service to full remote code execution."
        ),
        "remediation": (
            "Upgrade affected packages to the minimum patched version or newer, re-test your "
            "application, and pin verified dependencies in lockfiles. Run `pip-audit` regularly "
            "in CI/CD pipelines."
        ),
    },
    "Improper Input Validation": {
        "cwe": "CWE-20",
        "owasp": "A03:2021 - Injection",
        "impact": (
            "Missing validation on external inputs allows unexpected code execution (`eval`/`exec`), "
            "XML entity expansion, open redirects, logic bypasses, or denial of service."
        ),
        "remediation": (
            "Validate all untrusted inputs server-side using strict allowlists for type, format, "
            "length, and range. Eliminate `eval()`, `exec()`, and dynamic imports. Use `defusedxml` "
            "for XML parsing and validate redirect targets against same-origin hosts."
        ),
    },
}

RECOMMENDATIONS_CATALOG: list[dict[str, str]] = [
    {
        "title": "Parameterized SQL Queries",
        "category": "SQL Injection",
        "priority": "Critical",
        "bad_example": 'cursor.execute(f"SELECT * FROM users WHERE username = \'{user}\'")',
        "good_example": 'cursor.execute("SELECT * FROM users WHERE username = ?", (user,))',
        "summary": "Separate SQL structure from untrusted data so input is never interpreted as SQL commands.",
    },
    {
        "title": "Secure Password Hashing (Argon2id / bcrypt)",
        "category": "Weak Password Practices",
        "priority": "Critical",
        "bad_example": "password_hash = hashlib.md5(password.encode()).hexdigest()",
        "good_example": "from argon2 import PasswordHasher\nph = PasswordHasher()\npassword_hash = ph.hash(password)",
        "summary": "Use memory-hard Argon2id (preferred) or bcrypt with unique random salts per password.",
    },
    {
        "title": "Strict Server-Side Input Validation",
        "category": "Improper Input Validation",
        "priority": "High",
        "bad_example": "result = eval(request.form['expression'])",
        "good_example": "if not re.fullmatch(r'[A-Za-z0-9_.-]{3,32}', username):\n    abort(400)",
        "summary": "Allowlist expected types, formats, ranges, and lengths on the server—never rely on client checks alone.",
    },
    {
        "title": "Contextual Output Encoding & CSP",
        "category": "Cross-Site Scripting (XSS)",
        "priority": "High",
        "bad_example": "return render_template_string(f'<h1>Hello {name}</h1>')",
        "good_example": "return render_template('welcome.html', name=name)  # autoescaped",
        "summary": "Use template autoescaping, avoid unsafe raw HTML rendering, and deploy a strict Content-Security-Policy.",
    },
    {
        "title": "Hardened Session & Cookie Configuration",
        "category": "Insecure Authentication",
        "priority": "High",
        "bad_example": "app.config['SESSION_COOKIE_HTTPONLY'] = False\napp.run(debug=True)",
        "good_example": "SESSION_COOKIE_HTTPONLY = True\nSESSION_COOKIE_SAMESITE = 'Lax'\nSESSION_COOKIE_SECURE = True",
        "summary": "Protect session tokens from XSS theft, CSRF abuse, and plaintext interception; regenerate on login.",
    },
    {
        "title": "Environment Variables for Secrets",
        "category": "Hardcoded Credentials",
        "priority": "Critical",
        "bad_example": "SECRET_KEY = 'super-secret-dev-key-123'",
        "good_example": "SECRET_KEY = os.environ['SECRET_KEY']",
        "summary": "Keep API keys, DB credentials, and signing keys outside source control using env vars or a vault.",
    },
    {
        "title": "Continuous Dependency Updates",
        "category": "Insecure Dependencies",
        "priority": "High",
        "bad_example": "Flask==2.0.1\nrequests==2.25.0",
        "good_example": "Flask>=3.1.0,<4.0.0\nrequests>=2.32.3,<3.0.0  # verified with pip-audit",
        "summary": "Monitor CVEs continuously with pip-audit and upgrade third-party libraries promptly.",
    },
    {
        "title": "Proper Authentication & Authorization",
        "category": "Insecure Authentication",
        "priority": "Critical",
        "bad_example": "SELECT * FROM projects WHERE id = ?",
        "good_example": "SELECT * FROM projects WHERE id = ? AND user_id = ?",
        "summary": "Enforce object-level ownership checks on every route, rotate tokens, and lock out brute-force attempts.",
    },
]

STATIC_ANALYSIS_LIMITATIONS: list[dict[str, str]] = [
    {
        "title": "Business Logic & Authorization Flaws",
        "detail": (
            "Automated SAST tools cannot reliably understand domain-specific rules, such as whether "
            "a user should be allowed to approve their own refund or skip a multi-step checkout workflow."
        ),
    },
    {
        "title": "False Positives & False Negatives",
        "detail": (
            "Pattern-based analyzers may flag safe code (false positives) or miss obfuscated, indirect, "
            "or dynamically constructed vulnerabilities (false negatives)."
        ),
    },
    {
        "title": "Runtime, Infrastructure & Config Exposure",
        "detail": (
            "Static analysis inspects code at rest—it cannot detect misconfigured firewalls, reverse "
            "proxies, cloud IAM policies, TLS termination issues, or live database permissions."
        ),
    },
    {
        "title": "Inter-File & Framework Magic Dataflows",
        "detail": (
            "Complex multi-module taint flows, dynamic metaprogramming, reflection, and third-party "
            "middleware behavior often require human review or dynamic testing (DAST)."
        ),
    },
]

MANUAL_REVIEW_CHECKLIST: list[str] = [
    "Verify every state-changing endpoint enforces authentication, CSRF validation, and object-level ownership.",
    "Trace untrusted inputs across files and helper functions into SQL, shell, template, and file sinks.",
    "Audit cryptographic design: key rotation, CSPRNG usage (`secrets`), Argon2id/bcrypt parameters, and TLS config.",
    "Inspect production deployment settings: reverse proxy headers, HTTPS enforcement, debug disabled, least-privilege OS user.",
    "Review error handling and logs to confirm stack traces, tokens, and personal data are never exposed.",
    "Complement static audits with dynamic testing (DAST), unit/integration security tests, and periodic penetration testing.",
]


def normalize_severity(raw: str) -> str:
    val = (raw or "").strip().upper()
    if val in ("CRITICAL", "CRIT", "SEVERE", "P0"):
        return "Critical"
    if val in ("HIGH", "ERROR", "MAJOR", "P1"):
        return "High"
    if val in ("MEDIUM", "MODERATE", "WARNING", "WARN", "P2"):
        return "Medium"
    if val in ("LOW", "MINOR", "P3"):
        return "Low"
    if val in ("INFO", "INFORMATIONAL", "NOTE", "STYLE", "UNDEFINED", "P4"):
        return "Informational"
    return "Low"


def classify_category(title: str, description: str, rule_id: str = "", cwe: str = "", scanner: str = "") -> str:
    if scanner.lower() in ("pip-audit", "built-in advisory check") or "cve-" in rule_id.lower() or "ghsa-" in rule_id.lower():
        return "Insecure Dependencies"

    haystack = f"{title} {description} {rule_id} {cwe}".lower()

    if any(k in haystack for k in ("cwe-89", "sql injection", "sqli", "b608", "hardcoded_sql_expressions")):
        return "SQL Injection"
    if any(k in haystack for k in ("cwe-79", "xss", "cross-site scripting", "mark_safe", "render_template_string", "autoescape", "b701", "b702", "b703")):
        return "Cross-Site Scripting (XSS)"
    if any(k in haystack for k in ("cwe-78", "command injection", "os.system", "shell=true", "b602", "b603", "b604", "b605", "b606", "b607", "popen", "subprocess_popen_with_shell")):
        return "Command Injection"
    if any(k in haystack for k in ("cwe-798", "hardcoded", "hard-coded", "b105", "b106", "b107", "secret_key", "api_key", "private key", "aws_access_key", "credential")):
        return "Hardcoded Credentials"
    if any(k in haystack for k in ("cwe-916", "cwe-327", "cwe-328", "md5", "sha1", "sha-1", "weak hash", "weak password", "password hash", "b303", "b324")):
        return "Weak Password Practices"
    if any(k in haystack for k in ("cwe-22", "cwe-502", "path traversal", "zip slip", "tarfile", "pickle", "b301", "b403", "yaml.load", "b506", "marshal", "tempfile", "b108", "arbitrary file", "extractall", "insecure file")):
        return "Insecure File Handling"
    if any(k in haystack for k in ("cwe-287", "cwe-352", "cwe-614", "cwe-489", "flask_debug", "b201", "csrf", "session_cookie", "httponly", "samesite", "jwt", "authentication", "login", "debug=true")):
        return "Insecure Authentication"
    if any(k in haystack for k in ("cwe-319", "cwe-295", "cwe-532", "verify=false", "b501", "b502", "b503", "b504", "b505", "ssl", "tls", "sensitive data", "http://", "cleartext", "0.0.0.0", "b104", "logging password")):
        return "Sensitive Data Exposure"
    if any(k in haystack for k in ("cwe-1104", "dependency", "vulnerable package", "outdated package", "pip-audit")):
        return "Insecure Dependencies"
    return "Improper Input Validation"


def compute_fingerprint(
    category: str, file_path: str, line_number: int, package_name: str = "", rule_id: str = ""
) -> str:
    """Deterministic SHA-256 fingerprint for deduplication and cross-scan tracking."""
    norm_file = (file_path or "unknown").replace("\\", "/").lower().strip()
    if package_name:
        key = f"dep|{category}|{norm_file}|{package_name.lower()}|{rule_id.lower()}"
    else:
        key = f"code|{category}|{norm_file}|{int(line_number or 0)}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


def enrich_finding(raw: dict[str, Any]) -> dict[str, Any]:
    """Ensure every finding contains complete normalized metadata, fingerprint, and remediation."""
    severity = normalize_severity(str(raw.get("severity", "Low")))
    title = str(raw.get("title", "Security Issue")).strip() or "Security Issue"
    description = str(raw.get("description", "")).strip() or title
    rule_id = str(raw.get("rule_id", "")).strip()
    cwe = str(raw.get("cwe", "")).strip()
    scanner = str(raw.get("scanner", "Unknown")).strip()
    file_path = str(raw.get("file_path", "unknown")).replace("\\", "/")[:400]
    line_number = max(0, int(raw.get("line_number", 0) or 0))
    package_name = str(raw.get("package_name", ""))[:120]

    category = raw.get("category")
    if category not in CANONICAL_CATEGORIES:
        category = classify_category(title, description, rule_id, cwe, scanner)

    guidance = CATEGORY_GUIDANCE[category]
    fingerprint = str(raw.get("fingerprint") or compute_fingerprint(category, file_path, line_number, package_name, rule_id))

    return {
        "fingerprint": fingerprint,
        "title": title[:200],
        "category": category,
        "severity": severity,
        "confidence": str(raw.get("confidence", "Medium")).title(),
        "scanner": scanner[:64],
        "also_detected_by": str(raw.get("also_detected_by", ""))[:200],
        "duplicate_count": max(1, int(raw.get("duplicate_count", 1) or 1)),
        "rule_id": rule_id[:100],
        "cwe": cwe or guidance["cwe"],
        "owasp": str(raw.get("owasp") or guidance["owasp"]),
        "file_path": file_path,
        "line_number": line_number,
        "code_snippet": str(raw.get("code_snippet", ""))[:1800],
        "description": description[:2000],
        "impact": str(raw.get("impact") or guidance["impact"])[:2000],
        "remediation": str(raw.get("remediation") or guidance["remediation"])[:3000],
        "package_name": package_name,
        "installed_version": str(raw.get("installed_version", ""))[:64],
        "fixed_version": str(raw.get("fixed_version", ""))[:120],
    }


def compute_security_score(
    findings: list[dict[str, Any]], *, coverage_pct: int = 100
) -> dict[str, Any]:
    """Calculate the documented 0-100 indicative risk score.

    Factors:
    1. Vulnerability severity (base points per severity tier)
    2. Number of findings (capped per tier to keep scores balanced)
    3. Vulnerability category (risk multiplier per category)
    4. Scan coverage (recorded explicitly and factored into confidence note)
    """
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    raw_tier_deduction = {sev: 0.0 for sev in SEVERITY_ORDER}
    category_counts: dict[str, int] = {}

    for item in findings:
        sev = normalize_severity(str(item.get("severity", "Low")))
        cat = str(item.get("category", "Improper Input Validation"))
        counts[sev] += 1
        category_counts[cat] = category_counts.get(cat, 0) + 1

        unit, _cap = SEVERITY_WEIGHTS[sev]
        mult = CATEGORY_RISK_MULTIPLIERS.get(cat, 1.0)
        raw_tier_deduction[sev] += unit * mult

    deductions: dict[str, int] = {}
    total_deduction = 0
    for sev in SEVERITY_ORDER:
        _unit, cap = SEVERITY_WEIGHTS[sev]
        capped = min(round(raw_tier_deduction[sev]), cap)
        deductions[sev] = capped
        total_deduction += capped

    score = max(0, min(100, 100 - total_deduction))

    if score >= 90:
        grade, rating = "A", "Low Risk"
    elif score >= 75:
        grade, rating = "B", "Moderate Risk"
    elif score >= 55:
        grade, rating = "C", "Elevated Risk"
    elif score >= 30:
        grade, rating = "D", "High Risk"
    else:
        grade, rating = "F", "Critical Risk"

    cov_clamped = max(0, min(100, int(coverage_pct)))
    details = {
        "formula": "100 - sum(min(round(sum(severity_weight * category_multiplier)), tier_cap))",
        "coverage_pct": cov_clamped,
        "coverage_note": (
            "Full configured scanner coverage achieved."
            if cov_clamped >= 100
            else f"Partial coverage ({cov_clamped}%): install missing scanners or check network for full confidence."
        ),
        "deductions": deductions,
        "category_counts": category_counts,
        "disclaimer": SCORE_DISCLAIMER,
    }

    return {
        "score": score,
        "grade": grade,
        "risk_rating": rating,
        "counts": counts,
        "deductions": deductions,
        "total_deduction": total_deduction,
        "coverage_pct": cov_clamped,
        "details": details,
    }
