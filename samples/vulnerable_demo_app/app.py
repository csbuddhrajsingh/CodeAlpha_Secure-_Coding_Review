"""Intentionally vulnerable sample Python Flask application for STATIC AUDIT DEMO ONLY.

DO NOT RUN OR DEPLOY THIS FILE. It exists strictly as test input for
SentinelAudit (Bandit, Semgrep, pip-audit, and Built-in AST Analyzer).
"""

import hashlib
import os
import pickle
import sqlite3
import subprocess
import yaml
import requests
from flask import Flask, request, render_template_string, redirect

app = Flask(__name__)
app.config["SECRET_KEY"] = "hardcoded-demo-secret-key-987654"
app.config["SESSION_COOKIE_HTTPONLY"] = False
DB_PASSWORD = "SuperSecretDbPassword123!"


def get_user(username):
    conn = sqlite3.connect("users.db")
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE username = '{username}'")
    return cur.fetchone()


def hash_pw(password):
    return hashlib.md5(password.encode()).hexdigest()


def run_ping(host):
    return subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)


def load_profile(raw_blob):
    return pickle.loads(raw_blob)


def load_config(yaml_text):
    return yaml.load(yaml_text)


@app.route("/greet")
def greet():
    name = request.args.get("name", "guest")
    return render_template_string(f"<h1>Hello {name}</h1>")


@app.route("/calc")
def calc():
    expr = request.args.get("expr", "1+1")
    return str(eval(expr))


@app.route("/fetch")
def fetch():
    return requests.get("https://example.com/data", verify=False).text


@app.route("/go")
def go():
    return redirect(request.args.get("next", "/"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, debug=True)
