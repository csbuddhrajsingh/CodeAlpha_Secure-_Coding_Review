"""Pytest fixtures providing isolated temporary SQLite DB, uploads, and clients."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app import create_app
from database import db as database


def extract_csrf(html_bytes: bytes) -> str:
    """Extract CSRF token from rendered HTML form or meta tag."""
    text = html_bytes.decode("utf-8", errors="replace")
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', text)
    if not m:
        m = re.search(r'name="csrf-token"\s+content="([^"]+)"', text)
    assert m is not None, "CSRF token not found in HTML response"
    return m.group(1)


@pytest.fixture()
def app(tmp_path: Path):
    """Create a fresh isolated Flask application for each test."""
    test_app = create_app("testing")
    test_app.config.update(
        DATABASE_PATH=str(tmp_path / "test_audit.db"),
        UPLOAD_FOLDER=str(tmp_path / "uploads"),
        REPORT_FOLDER=str(tmp_path / "reports"),
    )
    Path(test_app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)
    Path(test_app.config["REPORT_FOLDER"]).mkdir(parents=True, exist_ok=True)
    database.init_db(test_app)
    yield test_app


@pytest.fixture()
def client(app):
    return app.test_client()


def register_and_login(client, username: str, email: str, password: str = "Str0ng!AuditPass#9") -> None:
    """Helper to register a user and establish an authenticated session."""
    reg_page = client.get("/register")
    token = extract_csrf(reg_page.data)
    r_reg = client.post(
        "/register",
        data={
            "csrf_token": token,
            "username": username,
            "email": email,
            "password": password,
            "confirm_password": password,
        },
        follow_redirects=True,
    )
    assert r_reg.status_code == 200

    login_page = client.get("/login")
    token = extract_csrf(login_page.data)
    r_login = client.post(
        "/login",
        data={"csrf_token": token, "username": username, "password": password},
        follow_redirects=False,
    )
    assert r_login.status_code == 302
    assert "/dashboard" in r_login.headers["Location"]
