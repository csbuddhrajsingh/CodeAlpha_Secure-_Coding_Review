# SentinelAudit — Automated Code Security Audit & Vulnerability Detection System

A modular, security-hardened web platform built in Python & Flask for **Parrot OS Linux**. It safely ingests Python projects, executes **Bandit**, **Semgrep**, and **pip-audit** independently inside temporary read-only isolated workspaces (with a clearly labeled Built-in AST Analyzer & offline advisory fallback), tracks vulnerability triage across rescans, compares historical scans by fingerprint, visualizes live database-backed metrics on a dark cybersecurity dashboard, and generates executive multi-page PDF reports.

> [!IMPORTANT]
> **Indicative Risk Score & Static Analysis Disclaimer:** The risk score (`0–100`) is an indicative project metric derived from automated static/dependency analysis—it is **NOT** a formal security certification. No automated scanner can detect every vulnerability; always pair SAST/SCA with manual code review and dynamic testing (DAST).

---

## 1. Architecture Overview

```text
code-security-audit/
├── app.py                          # Flask factory, routes, async scan worker, CSP/security headers
├── config.py                       # Environment-driven configuration (dev / prod / testing)
├── .env.example                    # Environment configuration template (never commit real secrets)
├── Dockerfile                      # Hardened non-root container image
├── docker-compose.yml              # Read-only FS, cap_drop ALL, CPU/mem/PID limits, offline scan profile
├── .dockerignore
├── requirements.txt                # Dependencies (Flask, argon2-cffi, bandit, semgrep, pip-audit, reportlab, pytest)
├── database/db.py                  # SQLite WAL DB, idempotent migrations, triage history, scan comparison
├── auth/routes.py                  # Registration, Argon2id auth, brute-force lockout, session regeneration
├── scanner/
│   ├── orchestrator.py             # Centralized ScanEngine (isolated copy, progress callbacks, dedup, coverage)
│   ├── bandit_scanner.py           # Sandboxed Bandit CLI wrapper
│   ├── semgrep_scanner.py          # Sandboxed Semgrep CLI wrapper (local rules, real snippet fallback)
│   ├── dependency_scanner.py       # Sandboxed pip-audit CLI wrapper + offline advisory supplement
│   ├── builtin_scanner.py          # Pure-AST analyzer (never executes uploaded code)
│   ├── categorizer.py              # 10 categories, SHA-256 fingerprints, diff guidance, risk scoring
│   └── rules/security_rules.yml    # Local offline Semgrep YAML ruleset (10 rules)
├── reports/pdf_generator.py        # ReportLab PDF engine + pure-Python PDF 1.4 fallback
├── utils/
│   ├── file_validator.py           # Upload validation, ZIP Slip/Bomb/symlink blocking, isolated_scan_copy()
│   └── security_utils.py           # Argon2id/bcrypt, CSRF, input allowlists, shell=False rlimit subprocess
├── templates/                      # 12 dark cybersecurity pages + 5 custom error pages
│   ├── base.html, login.html, register.html
│   ├── dashboard.html              # Live KPIs, progress bar, SVG charts, triage tiles, project stats
│   ├── upload.html, projects.html, history.html
│   ├── compare.html                # Side-by-side historical scan comparison (new / resolved / persisting)
│   ├── results.html                # Live polling progress bar, tool summary, 5-way filters
│   ├── vulnerability_detail.html   # Highlighted code line, insecure vs secure diff, triage & history
│   ├── recommendations.html        # Secure patterns, multipliers, scoring formula, SAST limitations
│   └── reports.html                # PDF report downloads + live scanner health diagnostics
├── static/                         # Offline-ready CSS, strict CSP-safe JS, SVG charts & logo
├── samples/                        # Demo vulnerable app (.zip/.py), clean app (.py), sample JSON & PDF
├── tests/                          # Automated functional, security, triage, compare & live scanner tests
└── instance/                       # Runtime DB, uploads, reports (chmod 0700, gitignored)
```

---

## 2. Quick Setup on Parrot OS Linux

```bash
cd code-security-audit

# 1. Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate

# 2. Install dependencies & scanners
pip install --upgrade pip
pip install -r requirements.txt

# 3. Copy environment template (optional for dev, recommended for prod)
cp .env.example .env

# 4. Verify installed scanners
bandit --version
semgrep --version
pip-audit --version
python3 -c "import reportlab; print('ReportLab:', reportlab.__version__)"

# 5. Start the application (auto-initializes SQLite instance/audit.db)
python3 app.py
```

Open **http://127.0.0.1:5000** in your browser.

---

## 3. Database Initialization & Schema

SQLite initializes and runs idempotent column migrations automatically inside `create_app()` (`instance/audit.db`, `chmod 0600`, `WAL` mode, `foreign_keys = ON`). Key tables:

- `users` — Argon2id password hashes, roles, failed attempts, lockout timestamps.
- `projects` — User-owned projects, artifact metadata, SHA-256 integrity digest.
- `scans` — Scan history, live progress (`progress_pct`, `current_stage`), `coverage_pct`, `duplicate_count`, severity counts, `tools_summary_json`, `scoring_details_json`.
- `findings` — Normalized vulnerabilities, deterministic SHA-256 `fingerprint`, `also_detected_by`, `duplicate_count`, `status` (`Open`, `Pending Verification`, `Fixed (Verified)`, `Accepted Risk`, `False Positive`), `triage_note`, `verified_by_scan_id`.
- `finding_status_history` — Immutable audit trail of every triage status change and rescan verification event.
- `audit_logs` — Security event log (auth, uploads, scans, triage, report downloads, deletions).

---

## 4. Risk Scoring Methodology (Indicative Metric)

Every scan starts at **100**. Deductions consider **four factors**:

1. **Severity base weight:** Critical `-22` (cap `-66`), High `-12` (cap `-48`), Medium `-6` (cap `-30`), Low `-2` (cap `-14`), Informational `0`.
2. **Vulnerability category multiplier:** `1.25×` (SQLi, Command Injection), `1.20×` (Hardcoded Credentials), `1.15×` (XSS, Insecure Auth, Insecure File Handling), `1.10×` (Weak Password Practices), `1.05×` (Sensitive Data Exposure, Insecure Dependencies), `1.00×` (Improper Input Validation).
3. **Number of findings:** Accumulated per tier and capped so a single noisy rule cannot mask other tiers.
4. **Scan coverage (`coverage_pct`):** Percentage of applicable scanners (`Bandit`, `Semgrep`, plus `pip-audit` when `requirements*.txt` exists) that executed successfully. Displayed explicitly on Dashboard, Scan Results, Compare, JSON, and PDF outputs.

**Disclaimer:** This score is an indicative project metric, **not** a formal security certification.

---

## 5. Docker-Based Isolated Scanning Setup

Run SentinelAudit inside a hardened non-root container (`cap_drop: ALL`, `no-new-privileges`, read-only root filesystem, memory/CPU/PID limits):

```bash
export SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
docker compose up --build
```

Run an **offline isolated scanner container** (`network_mode: none`, target mounted read-only `:ro`):

```bash
docker compose --profile offline-scan run --rm \
  -v "$(pwd)/samples/vulnerable_demo_app:/target:ro" scanner-offline \
  "bandit -r /target -f json"
```

---

## 6. Automated Testing

```bash
source venv/bin/activate
pytest -v tests/test_security.py
```

Tests verify: authentication & Argon2id hashing, brute-force lockout, Open Redirect protection, CSRF enforcement, HTTP security headers, ZIP Slip/Bomb/symlink rejection, non-executable upload permissions, SQLi/XSS escaping, cross-user IDOR isolation (scans, comparisons, status API, triage, PDF, delete), duplicate detection, triage status transitions + **rescan verification rule**, coverage-aware risk scoring, async progress polling, PDF generation, and mocked + live scanner integration.

---

## 7. Final Demonstration Walkthrough

1. Open **http://127.0.0.1:5000** → **Create an account** → Sign in.
2. Go to **Upload Project** → Upload `samples/vulnerable_demo_app.zip` (auto-scan checked).
3. Watch the **live scan progress bar** poll `/api/scans/<id>/status` until Bandit, Semgrep, pip-audit, and AST Analyzer finish.
4. Filter findings by Severity, Category, Scanner, or Status on **Scan Results**.
5. Click **Inspect** on a finding to view the **line-highlighted code snippet**, **Insecure vs Secure diff**, and **corroborating scanners** (`also_detected_by`).
6. Change a finding's status to **Fixed** — verify it becomes **Pending Verification** (honest rescan rule) and logs in **Status History**.
7. Upload `samples/secure_sample_app.py` (or a patched ZIP) → open **Compare Scans** to view score delta, **Resolved / Verified**, **New**, and **Persisting** findings.
8. Download the **PDF Report** from **Reports** or **Scan Results**.

---

## 8. Troubleshooting

| Issue | Solution |
|---|---|
| `externally-managed-environment` on Parrot OS | Activate `venv` (`source venv/bin/activate`) before `pip install`. |
| Semgrep `Read-only file system: ~/.config/.semgrep` | Handled automatically (`XDG_CONFIG_HOME=/tmp`, `SEMGREP_SETTINGS_FILE=/tmp/semgrep_settings.yml`). |
| Semgrep returns `"requires login"` in snippet | Handled automatically — SentinelAudit safely reads the actual source lines from disk. |
| `pip-audit` fails or times out offline | Expected without PyPI/OSV network access; error is logged cleanly and the scan finishes with remaining tools + offline advisory check. |
| `SECRET_KEY must be set in production` | Export a 32+ char random `SECRET_KEY` (see `.env.example`). |
| Running app without activating `venv` | Invoke `./venv/bin/python3 app.py` — `resolve_executable()` automatically finds scanners inside `venv/bin`. |
