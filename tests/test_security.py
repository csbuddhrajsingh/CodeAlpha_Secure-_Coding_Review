"""Comprehensive functional and security test suite for SentinelAudit."""

from __future__ import annotations

import io
import json
import os
import stat
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest

from reports.pdf_generator import generate_pdf_report
from scanner import bandit_scanner, dependency_scanner, semgrep_scanner
from scanner.builtin_scanner import run_builtin_ast_scan
from scanner.categorizer import CANONICAL_CATEGORIES, compute_security_score
from scanner.orchestrator import execute_security_audit
from tests.conftest import extract_csrf, register_and_login
from utils.security_utils import SubprocessResult, hash_password, verify_password

SAMPLE_APP_DIR = Path(__file__).resolve().parent.parent / "samples" / "vulnerable_demo_app"


# ---------------------------------------------------------------------------
# 1. Password Hashing & Authentication
# ---------------------------------------------------------------------------
def test_argon2id_password_hashing():
    pw_hash = hash_password("MyS3cure!Passw0rd")
    assert pw_hash.startswith("$argon2id$")
    assert verify_password(pw_hash, "MyS3cure!Passw0rd") is True
    assert verify_password(pw_hash, "wrong-password") is False


def test_weak_password_rejected_on_register(client):
    token = extract_csrf(client.get("/register").data)
    resp = client.post(
        "/register",
        data={
            "csrf_token": token,
            "username": "alice",
            "email": "alice@example.org",
            "password": "password123",
            "confirm_password": "password123",
        },
    )
    assert resp.status_code == 400
    assert b"at least 10 characters" in resp.data or b"too common" in resp.data


def test_register_login_logout_flow(client):
    register_and_login(client, "alice_sec", "alice@example.org")
    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert b"Security Dashboard" in dash.data

    token = extract_csrf(dash.data)
    out = client.post("/logout", data={"csrf_token": token}, follow_redirects=False)
    assert out.status_code == 302
    assert "/login" in out.headers["Location"]

    # Protected page redirects after logout
    assert client.get("/dashboard").status_code == 302


def test_account_lockout_after_failed_logins(client):
    register_and_login(client, "bob_sec", "bob@example.org")
    token = extract_csrf(client.get("/dashboard").data)
    client.post("/logout", data={"csrf_token": token})

    for _ in range(5):
        tok = extract_csrf(client.get("/login").data)
        r = client.post("/login", data={"csrf_token": tok, "username": "bob_sec", "password": "Wrong!Password99"})
        assert r.status_code == 401

    tok = extract_csrf(client.get("/login").data)
    locked = client.post("/login", data={"csrf_token": tok, "username": "bob_sec", "password": "Str0ng!AuditPass#9"})
    assert locked.status_code == 429
    assert b"temporarily locked" in locked.data


def test_open_redirect_prevented(client):
    register_and_login(client, "redirect_user", "redir@example.org")
    token = extract_csrf(client.get("/dashboard").data)
    client.post("/logout", data={"csrf_token": token})

    tok = extract_csrf(client.get("/login?next=https://evil.example/phish").data)
    resp = client.post(
        "/login",
        data={
            "csrf_token": tok,
            "username": "redirect_user",
            "password": "Str0ng!AuditPass#9",
            "next": "https://evil.example/phish",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/dashboard")


# ---------------------------------------------------------------------------
# 2. CSRF Protection & Security Headers
# ---------------------------------------------------------------------------
def test_csrf_required_on_state_changing_routes(client):
    # Missing token on login POST
    r_login = client.post("/login", data={"username": "x", "password": "y"})
    assert r_login.status_code == 400

    # Invalid token on register POST
    client.get("/register")
    r_reg = client.post("/register", data={"csrf_token": "forged-token", "username": "x"})
    assert r_reg.status_code == 400


def test_security_headers_present(client):
    resp = client.get("/login")
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert "default-src 'self'" in resp.headers.get("Content-Security-Policy", "")
    assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert "geolocation=()" in resp.headers.get("Permissions-Policy", "")


# ---------------------------------------------------------------------------
# 3. File Upload Validation (ZIP Slip, ZIP Bomb, Symlink, Binary, Extension)
# ---------------------------------------------------------------------------
def _upload_bytes(client, project_name: str, filename: str, content: bytes, auto_scan: bool = False):
    token = extract_csrf(client.get("/upload").data)
    data = {
        "csrf_token": token,
        "project_name": project_name,
        "description": "Security test upload",
        "source_file": (io.BytesIO(content), filename),
    }
    if auto_scan:
        data["auto_scan"] = "on"
    return client.post("/upload", data=data, content_type="multipart/form-data", follow_redirects=False)


def test_upload_rejects_disallowed_extension_and_binary(client):
    register_and_login(client, "uploader", "up@example.org")

    r_exe = _upload_bytes(client, "Bad Exe", "malware.sh", b"#!/bin/sh\necho pwned\n")
    assert r_exe.status_code == 400
    assert b"Unsupported file type" in r_exe.data

    r_bin = _upload_bytes(client, "Binary Fake", "fake.py", b"print('hi')\x00\x01\x02ELF")
    assert r_bin.status_code == 400
    assert b"binary" in r_bin.data.lower()


def test_upload_blocks_zip_slip_traversal(client):
    register_and_login(client, "zipper", "zip@example.org")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../escaped.py", "print('escape')")
    resp = _upload_bytes(client, "Slip Test", "slip.zip", buf.getvalue())
    assert resp.status_code == 400
    assert b"traversal" in resp.data.lower()


def test_upload_blocks_zip_symlink(client):
    register_and_login(client, "symuser", "sym@example.org")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        info = zipfile.ZipInfo("link.py")
        info.create_system = 3  # Unix
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, "/etc/passwd")
    resp = _upload_bytes(client, "Symlink Test", "sym.zip", buf.getvalue())
    assert resp.status_code == 400
    assert b"symlink" in resp.data.lower()


def test_upload_blocks_zip_bomb_ratio(client):
    register_and_login(client, "bombuser", "bomb@example.org")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("huge.py", "A" * (512 * 1024))  # compresses > 500:1
    resp = _upload_bytes(client, "Bomb Test", "bomb.zip", buf.getvalue())
    assert resp.status_code == 400
    assert b"zip bomb" in resp.data.lower() or b"compression ratio" in resp.data.lower()


def test_upload_sets_non_executable_permissions(app, client):
    register_and_login(client, "permuser", "perm@example.org")
    resp = _upload_bytes(client, "Safe Script", "demo.py", b"x = 1\n", auto_scan=False)
    assert resp.status_code == 302
    uploaded_files = list(Path(app.config["UPLOAD_FOLDER"]).rglob("demo.py"))
    assert len(uploaded_files) == 1
    mode = os.stat(uploaded_files[0]).st_mode
    assert (mode & 0o111) == 0, "Uploaded file must never be executable"


# ---------------------------------------------------------------------------
# 4. End-to-End Audit, Authorization (IDOR), SQLi & XSS Resistance, PDF Export
# ---------------------------------------------------------------------------
def test_end_to_end_scan_idor_isolation_and_pdf(app, client):
    # User A uploads vulnerable demo app as ZIP and auto-scans
    register_and_login(client, "alice_owner", "alice_o@example.org")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.write(SAMPLE_APP_DIR / "app.py", arcname="app.py")
        zf.write(SAMPLE_APP_DIR / "requirements.txt", arcname="requirements.txt")

    resp = _upload_bytes(client, "Demo Vuln App", "demo.zip", buf.getvalue(), auto_scan=True)
    assert resp.status_code == 302
    scan_url = resp.headers["Location"]
    assert "/scans/" in scan_url
    scan_id = int(scan_url.rstrip("/").split("/")[-1])

    # Verify scan results page, filter SQLi safety, JSON export, and PDF download
    res_page = client.get(scan_url)
    assert res_page.status_code == 200
    assert b"SQL Injection" in res_page.data
    assert b"Command Injection" in res_page.data

    # Attempt SQLi via search query parameter
    sqli_res = client.get(f"{scan_url}?q=' OR 1=1 --")
    assert sqli_res.status_code == 200
    assert b"No matching findings" in sqli_res.data

    # Export JSON
    json_resp = client.get(f"/scans/{scan_id}/export.json")
    assert json_resp.status_code == 200
    payload = json.loads(json_resp.data)
    assert payload["security_score"] < 50
    assert len(payload["findings"]) >= 8

    # Download PDF report
    pdf_resp = client.get(f"/reports/{scan_id}/download")
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["Content-Type"] == "application/pdf"
    assert pdf_resp.data.startswith(b"%PDF-1.4") or pdf_resp.data.startswith(b"%PDF-")
    assert b"%%EOF" in pdf_resp.data

    # Verify User A cannot hit another user's finding; switch to User B
    tok = extract_csrf(client.get("/dashboard").data)
    client.post("/logout", data={"csrf_token": tok})

    user_b = app.test_client()
    register_and_login(user_b, "mallory_user", "mallory@example.org")
    assert user_b.get(f"/scans/{scan_id}").status_code == 404
    assert user_b.get(f"/scans/{scan_id}/export.json").status_code == 404
    assert user_b.get(f"/reports/{scan_id}/download").status_code == 404
    tok_b = extract_csrf(user_b.get("/projects").data)
    assert user_b.post("/projects/1/delete", data={"csrf_token": tok_b}).status_code == 404
    assert user_b.post("/projects/1/scan", data={"csrf_token": tok_b}).status_code == 404


def test_xss_escaping_in_templates(client):
    register_and_login(client, "xss_tester", "xss@example.org")
    xss_desc = "<script>alert('XSS')</script>"
    token = extract_csrf(client.get("/upload").data)
    resp = client.post(
        "/upload",
        data={
            "csrf_token": token,
            "project_name": "XSS Check App",
            "description": xss_desc,
            "source_file": (io.BytesIO(b"x = 1\n"), "clean.py"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert b"<script>alert('XSS')</script>" not in resp.data
    assert b"&lt;script&gt;alert" in resp.data


# ---------------------------------------------------------------------------
# 5. Scanner Engine, Categorization & Scoring Tests
# ---------------------------------------------------------------------------
def test_builtin_ast_scanner_detects_sample_categories():
    res = run_builtin_ast_scan(str(SAMPLE_APP_DIR))
    assert res["status"] == "executed"
    categories_found = {f["category"] for f in res["findings"]}
    expected = {
        "SQL Injection",
        "Cross-Site Scripting (XSS)",
        "Command Injection",
        "Hardcoded Credentials",
        "Weak Password Practices",
        "Insecure File Handling",
        "Insecure Authentication",
        "Sensitive Data Exposure",
        "Improper Input Validation",
    }
    assert expected.issubset(categories_found)


def test_mocked_bandit_semgrep_pip_audit_json_parsing(tmp_path: Path):
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.25.0\n", encoding="utf-8")

    fake_bandit_json = json.dumps(
        {
            "results": [
                {
                    "test_id": "B602",
                    "test_name": "subprocess_popen_with_shell_equals_true",
                    "issue_severity": "HIGH",
                    "issue_confidence": "HIGH",
                    "issue_text": "subprocess call with shell=True identified.",
                    "issue_cwe": {"id": 78},
                    "filename": str(tmp_path / "a.py"),
                    "line_number": 12,
                    "code": "subprocess.Popen(cmd, shell=True)",
                }
            ]
        }
    )
    fake_semgrep_json = json.dumps(
        {
            "results": [
                {
                    "check_id": "rules.python-sql-injection-execute",
                    "path": str(tmp_path / "a.py"),
                    "start": {"line": 8},
                    "extra": {
                        "message": "Potential SQL injection",
                        "severity": "ERROR",
                        "lines": 'cur.execute(f"SELECT * FROM t WHERE id={x}")',
                        "metadata": {"category": "SQL Injection", "cwe": "CWE-89"},
                    },
                }
            ]
        }
    )
    fake_pip_audit_json = json.dumps(
        {
            "dependencies": [
                {
                    "name": "requests",
                    "version": "2.25.0",
                    "vulns": [
                        {
                            "id": "CVE-2024-35195",
                            "description": "Cert verification bypass.",
                            "fix_versions": ["2.32.2"],
                        }
                    ],
                }
            ]
        }
    )

    with patch("scanner.bandit_scanner.resolve_executable", return_value="/usr/bin/bandit"), patch(
        "scanner.bandit_scanner.run_sandboxed_subprocess",
        return_value=SubprocessResult("ok", 0, fake_bandit_json, "", 25),
    ):
        b = bandit_scanner.run_bandit_scan(str(tmp_path))
        assert b["status"] == "executed"
        assert b["finding_count"] == 1
        assert b["findings"][0]["severity"] == "Critical"
        assert b["findings"][0]["category"] == "Command Injection"

    with patch("scanner.semgrep_scanner.resolve_executable", return_value="/usr/bin/semgrep"), patch(
        "scanner.semgrep_scanner.run_sandboxed_subprocess",
        return_value=SubprocessResult("ok", 0, fake_semgrep_json, "", 35),
    ):
        s = semgrep_scanner.run_semgrep_scan(str(tmp_path))
        assert s["status"] == "executed"
        assert s["finding_count"] == 1
        assert s["findings"][0]["category"] == "SQL Injection"

    with patch("scanner.dependency_scanner.resolve_executable", return_value="/usr/bin/pip-audit"), patch(
        "scanner.dependency_scanner.run_sandboxed_subprocess",
        return_value=SubprocessResult("ok", 1, fake_pip_audit_json, "", 40),
    ):
        d = dependency_scanner.run_dependency_scan(str(tmp_path))
        assert d["status"] == "executed"
        assert d["finding_count"] == 1
        assert d["findings"][0]["category"] == "Insecure Dependencies"
        assert d["findings"][0]["fixed_version"] == "2.32.2"


def test_security_score_formula_and_caps():
    # Clean project = 100
    assert compute_security_score([])["score"] == 100

    # 10 Criticals capped at -66 -> score 34
    crits = [{"severity": "Critical"} for _ in range(10)]
    res = compute_security_score(crits)
    assert res["deductions"]["Critical"] == 66
    assert res["score"] == 34
    assert res["grade"] == "D"

    # Informational = 0 deduction
    assert compute_security_score([{"severity": "Informational"}])["score"] == 100


def test_pdf_generator_creates_valid_multipage_pdf(tmp_path: Path):
    audit = execute_security_audit(
        str(SAMPLE_APP_DIR),
        {"ENABLE_BUILTIN_FALLBACK": True, "SCANNER_TIMEOUT_SECONDS": 20},
    )
    scan_meta = {
        "id": 99,
        "project_name": "Sample Vulnerable App",
        "project_language": "Python",
        "original_filename": "vulnerable_demo_app.zip",
        "file_count": 2,
        "sha256_digest": "a" * 64,
        "duration_ms": audit["duration_ms"],
        "completed_at": audit["completed_at"],
        "security_score": audit["security_score"],
        "risk_rating": audit["risk_rating"],
        "total_findings": len(audit["findings"]),
        "critical_count": audit["severity_counts"]["Critical"],
        "high_count": audit["severity_counts"]["High"],
        "medium_count": audit["severity_counts"]["Medium"],
        "low_count": audit["severity_counts"]["Low"],
        "info_count": audit["severity_counts"]["Informational"],
    }
    out_pdf = tmp_path / "sample_report.pdf"
    engine = generate_pdf_report(scan_meta, audit["findings"], audit["tools_summary"], str(out_pdf))
    assert engine in ("ReportLab", "Built-in PDF 1.4 Engine")
    raw = out_pdf.read_bytes()
    assert raw.startswith(b"%PDF-")
    assert b"%%EOF" in raw
    assert len(raw) > 2500
    assert len(CANONICAL_CATEGORIES) == 10


# ---------------------------------------------------------------------------
# 6. Advanced Features: Triage, Rescan Verification, Compare, Dedup, Progress
# ---------------------------------------------------------------------------
def test_deduplication_tracks_corroborating_scanners():
    from scanner.orchestrator import deduplicate_findings
    from scanner.categorizer import enrich_finding

    f_ast = enrich_finding(
        {
            "title": "AST SQLi",
            "category": "SQL Injection",
            "severity": "High",
            "scanner": "Built-in AST Analyzer",
            "file_path": "app.py",
            "line_number": 25,
            "code_snippet": "",
        }
    )
    f_bandit = enrich_finding(
        {
            "title": "Bandit SQLi",
            "category": "SQL Injection",
            "severity": "Medium",
            "scanner": "Bandit",
            "file_path": "app.py",
            "line_number": 25,
            "code_snippet": "cur.execute(f'SELECT {x}')",
        }
    )
    f_semgrep = enrich_finding(
        {
            "title": "Semgrep SQLi",
            "category": "SQL Injection",
            "severity": "Critical",
            "scanner": "Semgrep",
            "file_path": "app.py",
            "line_number": 25,
            "code_snippet": "",
        }
    )
    deduped, merged = deduplicate_findings([f_ast, f_bandit, f_semgrep])
    assert len(deduped) == 1
    assert merged == 2
    assert deduped[0]["severity"] == "Critical"
    assert deduped[0]["duplicate_count"] == 3
    assert "Bandit" in deduped[0]["also_detected_by"]
    assert "Built-in AST Analyzer" in deduped[0]["also_detected_by"]
    assert deduped[0]["code_snippet"] == "cur.execute(f'SELECT {x}')"


def test_triage_workflow_and_honest_rescan_verification(app, client):
    register_and_login(client, "triager", "triage@example.org")

    # Upload vulnerable file -> scan #1
    vuln_code = b'import sqlite3\ndef q(u):\n    sqlite3.connect("x").execute(f"SELECT * FROM t WHERE u={u}")\n'
    r1 = _upload_bytes(client, "Triage App", "app.py", vuln_code, auto_scan=True)
    scan1_id = int(r1.headers["Location"].rstrip("/").split("/")[-1])

    j1 = json.loads(client.get(f"/scans/{scan1_id}/export.json").data)
    assert len(j1["findings"]) >= 1
    finding_id = j1["findings"][0]["id"]

    # Detail page displays highlighted line & insecure vs secure diff
    detail = client.get(f"/findings/{finding_id}")
    assert detail.status_code == 200
    assert b"code-line-vuln" in detail.data
    assert b"Insecure vs. Secure Code Comparison" in detail.data

    # Marking 'Fixed' MUST store 'Pending Verification' (never falsely claim Verified Fixed!)
    tok = extract_csrf(detail.data)
    r_fix = client.post(
        f"/findings/{finding_id}/status",
        data={"csrf_token": tok, "status": "Fixed", "triage_note": "Patched query to parameterized"},
        follow_redirects=True,
    )
    assert r_fix.status_code == 200
    assert b"Pending Verification" in r_fix.data
    assert b"Status History" in r_fix.data

    # Cross-user cannot triage another user's finding
    tok_out = extract_csrf(client.get("/dashboard").data)
    client.post("/logout", data={"csrf_token": tok_out})
    user_b = app.test_client()
    register_and_login(user_b, "other_triager", "other_t@example.org")
    tok_b = extract_csrf(user_b.get("/dashboard").data)
    assert user_b.post(f"/findings/{finding_id}/status", data={"csrf_token": tok_b, "status": "False Positive"}).status_code == 404


def test_rescan_verifies_fixed_and_compares_scans(app, client):
    register_and_login(client, "comparer", "comp@example.org")

    # Upload project with SQLi -> scan #1
    r1 = _upload_bytes(
        client,
        "Compare App",
        "svc.py",
        b'import sqlite3\ndef q(u):\n    sqlite3.connect("x").execute(f"SELECT * FROM t WHERE u={u}")\n',
        auto_scan=True,
    )
    scan1_id = int(r1.headers["Location"].rstrip("/").split("/")[-1])

    # Mark finding Fixed (Pending Verification)
    j1 = json.loads(client.get(f"/scans/{scan1_id}/export.json").data)
    fid1 = j1["findings"][0]["id"]
    tok = extract_csrf(client.get(f"/findings/{fid1}").data)
    client.post(f"/findings/{fid1}/status", data={"csrf_token": tok, "status": "Fixed"})

    # Simulate developer fixing the file inside storage_dir, then rescan -> scan #2
    svc_files = list(Path(app.config["UPLOAD_FOLDER"]).rglob("svc.py"))
    assert len(svc_files) == 1
    svc_files[0].write_text(
        'import sqlite3\ndef q(u):\n    sqlite3.connect("x").execute("SELECT * FROM t WHERE u=?", (u,))\n',
        encoding="utf-8",
    )
    tok_proj = extract_csrf(client.get("/projects").data)
    r2 = client.post("/projects/1/scan", data={"csrf_token": tok_proj}, follow_redirects=False)
    scan2_id = int(r2.headers["Location"].rstrip("/").split("/")[-1])

    # Scan #1 finding should now be automatically upgraded to Fixed (Verified)!
    detail_after = client.get(f"/findings/{fid1}")
    assert b"Fixed (Verified)" in detail_after.data

    # Compare scan #1 vs scan #2
    cmp_resp = client.get(f"/compare?base={scan1_id}&target={scan2_id}")
    assert cmp_resp.status_code == 200
    assert b"Resolved / Verified Absent" in cmp_resp.data
    assert b"No new vulnerabilities introduced" in cmp_resp.data

    # Cross-user compare MUST return 404
    tok_out = extract_csrf(client.get("/dashboard").data)
    client.post("/logout", data={"csrf_token": tok_out})
    user_b = app.test_client()
    register_and_login(user_b, "spy_cmp", "spy@example.org")
    assert user_b.get(f"/compare?base={scan1_id}&target={scan2_id}").status_code == 404
    assert user_b.get(f"/api/scans/{scan1_id}/status").status_code == 404


def test_async_scan_progress_api_and_category_risk_score(app, client):
    app.config["ASYNC_SCAN_ENABLED"] = True
    register_and_login(client, "async_user", "async@example.org")
    r = _upload_bytes(client, "Async Project", "a.py", b"x = eval('1+1')\n", auto_scan=True)
    assert r.status_code == 302
    scan_id = int(r.headers["Location"].rstrip("/").split("/")[-1])

    # Wait briefly for background worker thread
    import time
    data = {}
    for _ in range(40):
        resp = client.get(f"/api/scans/{scan_id}/status")
        assert resp.status_code == 200
        data = json.loads(resp.data)
        if data["status"] != "running":
            break
        time.sleep(0.1)

    assert data["status"] in ("completed", "partial")
    assert data["progress_pct"] == 100
    assert data["total_findings"] >= 1

    # Verify category multiplier & disclaimer in scoring output
    score_sqli = compute_security_score([{"severity": "Critical", "category": "SQL Injection"}], coverage_pct=100)
    score_val = compute_security_score([{"severity": "Critical", "category": "Improper Input Validation"}], coverage_pct=67)
    assert score_sqli["score"] < score_val["score"]  # SQLi (1.25x) deducts more than Validation (1.0x)
    assert "NOT a formal security certification" in score_val["details"]["disclaimer"]
    assert score_val["coverage_pct"] == 67


def test_upload_too_large_413_handler(app, client):
    app.config["MAX_CONTENT_LENGTH"] = 512  # tiny cap to trigger Flask 413 handler
    register_and_login(client, "bigfile", "big@example.org")
    token = extract_csrf(client.get("/upload").data)
    resp = client.post(
        "/upload",
        data={
            "csrf_token": token,
            "project_name": "Too Big",
            "source_file": (io.BytesIO(b"a = 1\n" * 400), "big.py"),
        },
        content_type="multipart/form-data",
    )
    assert resp.status_code == 413
    assert b"Upload Too Large" in resp.data


def test_live_bandit_semgrep_and_reportlab_integration(tmp_path: Path):
    """Run real Bandit, Semgrep, and ReportLab when installed in the active venv."""
    from utils.security_utils import resolve_executable

    rules_file = Path(__file__).resolve().parent.parent / "scanner" / "rules" / "security_rules.yml"
    audit = execute_security_audit(
        str(SAMPLE_APP_DIR),
        {
            "ENABLE_BUILTIN_FALLBACK": True,
            "SCANNER_TIMEOUT_SECONDS": 60,
            "SEMGREP_RULES_PATH": str(rules_file),
        },
    )
    if resolve_executable("bandit"):
        assert audit["tools_summary"]["Bandit"]["status"] == "executed"
        assert audit["tools_summary"]["Bandit"]["finding_count"] > 0
    if resolve_executable("semgrep"):
        assert audit["tools_summary"]["Semgrep"]["status"] == "executed"
        assert audit["tools_summary"]["Semgrep"]["finding_count"] > 0
        # Ensure Semgrep OSS "requires login" is replaced by real source lines
        for f in audit["findings"]:
            if f["scanner"] == "Semgrep":
                assert "requires login" not in f["code_snippet"].lower()

    pdf_out = tmp_path / "live_report.pdf"
    scan_meta = {
        "id": 7,
        "project_name": "Live Tool Verification",
        "project_language": "Python",
        "original_filename": "vulnerable_demo_app.zip",
        "file_count": 2,
        "coverage_pct": audit["coverage_pct"],
        "sha256_digest": "b" * 64,
        "duration_ms": audit["duration_ms"],
        "completed_at": audit["completed_at"],
        "security_score": audit["security_score"],
        "risk_rating": audit["risk_rating"],
        "total_findings": len(audit["findings"]),
        "critical_count": audit["severity_counts"]["Critical"],
        "high_count": audit["severity_counts"]["High"],
        "medium_count": audit["severity_counts"]["Medium"],
        "low_count": audit["severity_counts"]["Low"],
        "info_count": audit["severity_counts"]["Informational"],
    }
    engine = generate_pdf_report(scan_meta, audit["findings"], audit["tools_summary"], str(pdf_out))
    assert pdf_out.exists() and pdf_out.read_bytes().startswith(b"%PDF-")
    if engine == "ReportLab":
        assert pdf_out.stat().st_size > 4000
