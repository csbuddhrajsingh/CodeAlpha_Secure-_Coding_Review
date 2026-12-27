"""Clean, secure sample Python Flask application for testing SentinelAudit.

Upload this file alongside vulnerable_demo_app.zip to compare security scores
(expected score: 100/100 Low Risk from static analyzers — still remember to
complete manual security review!).
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

from argon2 import PasswordHasher
from flask import Flask, abort, jsonify, request

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = True

ph = PasswordHasher()
BASE_DATA_DIR = Path(__file__).resolve().parent / "data"


def get_user_by_username(username: str) -> tuple[object, ...] | None:
    """Safely query a user using a parameterized SQL statement."""
    conn = sqlite3.connect("users.db")
    try:
        cur = conn.cursor()
        cur.execute("SELECT id, username FROM users WHERE username = ?", (username,))
        return cur.fetchone()
    finally:
        conn.close()


def hash_password_secure(password: str) -> str:
    """Hash password with Argon2id memory-hard KDF."""
    return ph.hash(password)


def read_safe_report(filename: str) -> str:
    """Read a report strictly confined inside BASE_DATA_DIR."""
    base = BASE_DATA_DIR.resolve()
    target = (base / Path(filename).name).resolve()
    if not target.is_relative_to(base) or not target.is_file():
        abort(404)
    return target.read_text(encoding="utf-8")


@app.route("/health")
def health():
    return jsonify({"status": "ok"})


@app.route("/user")
def user_lookup():
    username = (request.args.get("username") or "").strip()
    if not username.isalnum() or len(username) > 32:
        abort(400)
    row = get_user_by_username(username)
    if row is None:
        abort(404)
    return jsonify({"id": row[0], "username": row[1]})
