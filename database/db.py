"""SQLite database layer with WAL mode, migrations, triage tracking, and scan comparison.

All queries returning user-scoped resources enforce ``user_id`` ownership
checks to prevent Broken Object Level Authorization (BOLA / IDOR).
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from flask import Flask, current_app, g

ALLOWED_FINDING_STATUSES: tuple[str, ...] = (
    "Open",
    "Pending Verification",
    "Fixed (Verified)",
    "Accepted Risk",
    "False Positive",
)

# User-selectable status choices mapped cleanly (prevents claiming unverified Fixed!)
USER_TRIAGE_CHOICES: tuple[str, ...] = (
    "Open",
    "Fixed",
    "Accepted Risk",
    "False Positive",
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    created_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    language TEXT NOT NULL DEFAULT 'Python',
    storage_dir TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    file_count INTEGER NOT NULL DEFAULT 0,
    total_size_bytes INTEGER NOT NULL DEFAULT 0,
    sha256_digest TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_scanned_at TEXT,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    status TEXT NOT NULL,
    progress_pct INTEGER NOT NULL DEFAULT 100,
    current_stage TEXT NOT NULL DEFAULT 'Completed',
    coverage_pct INTEGER NOT NULL DEFAULT 100,
    security_score INTEGER NOT NULL DEFAULT 100,
    risk_rating TEXT NOT NULL DEFAULT 'Low Risk',
    total_findings INTEGER NOT NULL DEFAULT 0,
    duplicate_count INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    low_count INTEGER NOT NULL DEFAULT 0,
    info_count INTEGER NOT NULL DEFAULT 0,
    tools_summary_json TEXT NOT NULL DEFAULT '{}',
    scoring_details_json TEXT NOT NULL DEFAULT '{}',
    duration_ms INTEGER NOT NULL DEFAULT 0,
    error_message TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    project_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    fingerprint TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL DEFAULT 'Medium',
    scanner TEXT NOT NULL,
    also_detected_by TEXT NOT NULL DEFAULT '',
    duplicate_count INTEGER NOT NULL DEFAULT 1,
    rule_id TEXT NOT NULL DEFAULT '',
    cwe TEXT NOT NULL DEFAULT '',
    owasp TEXT NOT NULL DEFAULT '',
    file_path TEXT NOT NULL,
    line_number INTEGER NOT NULL DEFAULT 0,
    code_snippet TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL,
    impact TEXT NOT NULL,
    remediation TEXT NOT NULL,
    package_name TEXT NOT NULL DEFAULT '',
    installed_version TEXT NOT NULL DEFAULT '',
    fixed_version TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'Open',
    triage_note TEXT NOT NULL DEFAULT '',
    status_updated_at TEXT,
    verified_by_scan_id INTEGER,
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE,
    FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS finding_status_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER,
    project_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    fingerprint TEXT NOT NULL,
    old_status TEXT NOT NULL,
    new_status TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    changed_by_scan_id INTEGER,
    created_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    event_type TEXT NOT NULL,
    detail TEXT NOT NULL,
    ip_address TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_projects_user ON projects (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_user ON scans (user_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_project ON scans (project_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings (scan_id, severity);
CREATE INDEX IF NOT EXISTS idx_findings_user ON findings (user_id, severity);
CREATE INDEX IF NOT EXISTS idx_audit_logs_user ON audit_logs (user_id, created_at DESC);
"""

MIGRATED_INDEX_SQL = """
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings (project_id, fingerprint);
CREATE INDEX IF NOT EXISTS idx_status_hist_fp ON finding_status_history (project_id, fingerprint, created_at DESC);
"""

_SCAN_MIGRATIONS = [
    ("progress_pct", "INTEGER NOT NULL DEFAULT 100"),
    ("current_stage", "TEXT NOT NULL DEFAULT 'Completed'"),
    ("coverage_pct", "INTEGER NOT NULL DEFAULT 100"),
    ("duplicate_count", "INTEGER NOT NULL DEFAULT 0"),
    ("scoring_details_json", "TEXT NOT NULL DEFAULT '{}'"),
    ("error_message", "TEXT NOT NULL DEFAULT ''"),
]

_FINDING_MIGRATIONS = [
    ("fingerprint", "TEXT NOT NULL DEFAULT ''"),
    ("also_detected_by", "TEXT NOT NULL DEFAULT ''"),
    ("duplicate_count", "INTEGER NOT NULL DEFAULT 1"),
    ("status", "TEXT NOT NULL DEFAULT 'Open'"),
    ("triage_note", "TEXT NOT NULL DEFAULT ''"),
    ("status_updated_at", "TEXT"),
    ("verified_by_scan_id", "INTEGER"),
]


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _open_connection(db_path: str) -> sqlite3.Connection:
    """Open a hardened SQLite connection with WAL mode and foreign keys."""
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, detect_types=sqlite3.PARSE_DECLTYPES, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 8000;")
    return conn


def _apply_migrations(conn: sqlite3.Connection) -> None:
    """Safely add new columns to pre-existing SQLite tables."""
    scan_cols = {row[1] for row in conn.execute("PRAGMA table_info(scans)").fetchall()}
    for col_name, col_def in _SCAN_MIGRATIONS:
        if col_name not in scan_cols:
            conn.execute(f"ALTER TABLE scans ADD COLUMN {col_name} {col_def}")

    finding_cols = {row[1] for row in conn.execute("PRAGMA table_info(findings)").fetchall()}
    for col_name, col_def in _FINDING_MIGRATIONS:
        if col_name not in finding_cols:
            conn.execute(f"ALTER TABLE findings ADD COLUMN {col_name} {col_def}")


def get_db() -> sqlite3.Connection:
    """Return a request-scoped SQLite connection."""
    if "db" not in g:
        g.db = _open_connection(current_app.config["DATABASE_PATH"])
    return g.db


def close_db(_exc: BaseException | None = None) -> None:
    """Close request-scoped SQLite connection on teardown."""
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


@contextmanager
def standalone_db(db_path: str) -> Iterator[sqlite3.Connection]:
    """Context manager for background threads / CLI / test DB access."""
    conn = _open_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(app: Flask) -> None:
    """Initialize SQLite schema, run safe migrations, and tighten file permissions."""
    db_path = app.config["DATABASE_PATH"]
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = _open_connection(db_path)
    try:
        conn.executescript(SCHEMA_SQL)
        _apply_migrations(conn)
        conn.executescript(MIGRATED_INDEX_SQL)
        conn.commit()
    finally:
        conn.close()

    try:
        os.chmod(db_path, 0o600)
    except OSError:
        pass

    app.teardown_appcontext(close_db)


# ---------------------------------------------------------------------------
# Audit Logging
# ---------------------------------------------------------------------------
def log_audit_event(
    event_type: str,
    detail: str,
    user_id: int | None = None,
    ip_address: str = "",
) -> None:
    """Record a security-relevant event without storing secrets."""
    db = get_db()
    db.execute(
        """
        INSERT INTO audit_logs (user_id, event_type, detail, ip_address, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (user_id, event_type[:64], detail[:500], ip_address[:64], utc_now_iso()),
    )
    db.commit()


# ---------------------------------------------------------------------------
# User Operations
# ---------------------------------------------------------------------------
def get_user_by_id(user_id: int) -> sqlite3.Row | None:
    return get_db().execute(
        "SELECT id, username, email, role, failed_attempts, locked_until, created_at, last_login_at "
        "FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()


def get_user_by_username(username: str) -> sqlite3.Row | None:
    return get_db().execute(
        "SELECT id, username, email, password_hash, role, failed_attempts, locked_until, "
        "created_at, last_login_at FROM users WHERE username = ?",
        (username,),
    ).fetchone()


def get_user_by_email(email: str) -> sqlite3.Row | None:
    return get_db().execute(
        "SELECT id, username, email FROM users WHERE email = ?",
        (email,),
    ).fetchone()


def create_user(username: str, email: str, password_hash: str, role: str = "user") -> int:
    db = get_db()
    cur = db.execute(
        """
        INSERT INTO users (username, email, password_hash, role, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (username, email, password_hash, role, utc_now_iso()),
    )
    db.commit()
    return int(cur.lastrowid)


def record_failed_login(user_id: int, attempts: int, locked_until: str | None) -> None:
    db = get_db()
    db.execute(
        "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
        (attempts, locked_until, user_id),
    )
    db.commit()


def record_successful_login(user_id: int) -> None:
    db = get_db()
    db.execute(
        "UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login_at = ? WHERE id = ?",
        (utc_now_iso(), user_id),
    )
    db.commit()


# ---------------------------------------------------------------------------
# Project Operations (Strictly user-scoped)
# ---------------------------------------------------------------------------
def create_project(
    user_id: int,
    name: str,
    description: str,
    language: str,
    storage_dir: str,
    original_filename: str,
    file_count: int,
    total_size_bytes: int,
    sha256_digest: str,
) -> int:
    db = get_db()
    cur = db.execute(
        """
        INSERT INTO projects (
            user_id, name, description, language, storage_dir,
            original_filename, file_count, total_size_bytes, sha256_digest, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            name,
            description,
            language,
            storage_dir,
            original_filename,
            file_count,
            total_size_bytes,
            sha256_digest,
            utc_now_iso(),
        ),
    )
    db.commit()
    return int(cur.lastrowid)


def list_projects_for_user(user_id: int) -> list[sqlite3.Row]:
    return get_db().execute(
        """
        SELECT
            p.*,
            ls.id AS latest_scan_id,
            ls.status AS latest_status,
            ls.progress_pct AS latest_progress_pct,
            ls.security_score AS latest_score,
            ls.coverage_pct AS latest_coverage_pct,
            ls.risk_rating AS latest_risk_rating,
            ls.total_findings AS latest_total_findings,
            ls.critical_count AS latest_critical,
            ls.high_count AS latest_high,
            ls.medium_count AS latest_medium,
            ls.low_count AS latest_low,
            ls.info_count AS latest_info,
            ls.completed_at AS latest_completed_at,
            (SELECT COUNT(*) FROM scans s WHERE s.project_id = p.id AND s.user_id = ?) AS scan_count,
            (SELECT COUNT(*) FROM findings f WHERE f.scan_id = ls.id AND f.user_id = ? AND f.status = 'Open') AS open_count,
            (SELECT COUNT(*) FROM findings f WHERE f.scan_id = ls.id AND f.user_id = ? AND f.status IN ('Accepted Risk', 'False Positive')) AS triaged_count
        FROM projects p
        LEFT JOIN scans ls ON ls.id = (
            SELECT s2.id FROM scans s2
            WHERE s2.project_id = p.id AND s2.user_id = ?
            ORDER BY s2.id DESC
            LIMIT 1
        )
        WHERE p.user_id = ?
        ORDER BY p.created_at DESC, p.id DESC
        """,
        (user_id, user_id, user_id, user_id, user_id),
    ).fetchall()


def get_project_for_user(project_id: int, user_id: int) -> sqlite3.Row | None:
    return get_db().execute(
        "SELECT * FROM projects WHERE id = ? AND user_id = ?",
        (project_id, user_id),
    ).fetchone()


def delete_project_for_user(project_id: int, user_id: int) -> sqlite3.Row | None:
    db = get_db()
    project = get_project_for_user(project_id, user_id)
    if project is None:
        return None
    db.execute("DELETE FROM projects WHERE id = ? AND user_id = ?", (project_id, user_id))
    db.commit()
    return project


# ---------------------------------------------------------------------------
# Scan Lifecycle, Persistence & Progress Tracking
# ---------------------------------------------------------------------------
def create_pending_scan(project_id: int, user_id: int) -> int:
    """Create an in-progress scan record so UI can poll real progress."""
    now = utc_now_iso()
    db = get_db()
    cur = db.execute(
        """
        INSERT INTO scans (
            project_id, user_id, status, progress_pct, current_stage,
            started_at, completed_at
        )
        VALUES (?, ?, 'running', 5, 'Preparing isolated working directory', ?, ?)
        """,
        (project_id, user_id, now, now),
    )
    db.commit()
    return int(cur.lastrowid)


def update_scan_progress_standalone(
    db_path: str, scan_id: int, progress_pct: int, current_stage: str, status: str = "running"
) -> None:
    """Update real scan progress from the orchestrator/background thread."""
    with standalone_db(db_path) as conn:
        conn.execute(
            """
            UPDATE scans
            SET progress_pct = ?, current_stage = ?, status = ?
            WHERE id = ?
            """,
            (max(0, min(100, int(progress_pct))), current_stage[:120], status[:32], scan_id),
        )


def fail_scan_standalone(db_path: str, scan_id: int, error_message: str) -> None:
    now = utc_now_iso()
    with standalone_db(db_path) as conn:
        conn.execute(
            """
            UPDATE scans
            SET status = 'error', progress_pct = 100, current_stage = 'Failed',
                error_message = ?, completed_at = ?
            WHERE id = ?
            """,
            (error_message[:500], now, scan_id),
        )


def _persist_findings_and_verify_rescan(
    conn: sqlite3.Connection,
    scan_id: int,
    project_id: int,
    user_id: int,
    findings: list[dict[str, Any]],
    now: str,
) -> None:
    """Persist findings, carry over prior triage states, and verify fixed issues on rescan."""
    # Look up prior status for fingerprints in this project (latest scan before current)
    prior_scan = conn.execute(
        """
        SELECT id FROM scans
        WHERE project_id = ? AND user_id = ? AND id < ? AND status IN ('completed', 'partial')
        ORDER BY id DESC LIMIT 1
        """,
        (project_id, user_id, scan_id),
    ).fetchone()

    prior_by_fp: dict[str, sqlite3.Row] = {}
    if prior_scan is not None:
        rows = conn.execute(
            "SELECT id, fingerprint, status, triage_note FROM findings WHERE scan_id = ? AND user_id = ?",
            (int(prior_scan["id"]), user_id),
        ).fetchall()
        for r in rows:
            if r["fingerprint"]:
                prior_by_fp[str(r["fingerprint"])] = r

    current_fps: set[str] = set()
    finding_rows = []
    history_rows = []

    for item in findings:
        fp = str(item.get("fingerprint", ""))[:64]
        if fp:
            current_fps.add(fp)
        prev = prior_by_fp.get(fp)

        initial_status = "Open"
        triage_note = ""
        status_updated_at: str | None = None
        if prev is not None:
            prev_status = str(prev["status"])
            if prev_status in ("Accepted Risk", "False Positive"):
                # Preserve analyst triage decision across rescans
                initial_status = prev_status
                triage_note = str(prev["triage_note"] or "")
                status_updated_at = now
            elif prev_status == "Pending Verification":
                # Rescan proved the issue is STILL present -> reopen honestly!
                initial_status = "Open"
                triage_note = "Reopened automatically: vulnerability still detected on rescan."
                status_updated_at = now
                history_rows.append(
                    (None, project_id, user_id, fp, "Pending Verification", "Open", triage_note, scan_id, now)
                )

        finding_rows.append(
            (
                scan_id,
                project_id,
                user_id,
                fp,
                str(item.get("title", "Security Finding"))[:200],
                str(item.get("category", "Improper Input Validation"))[:100],
                str(item.get("severity", "Low"))[:32],
                str(item.get("confidence", "Medium"))[:32],
                str(item.get("scanner", "Unknown"))[:64],
                str(item.get("also_detected_by", ""))[:200],
                max(1, int(item.get("duplicate_count", 1) or 1)),
                str(item.get("rule_id", ""))[:100],
                str(item.get("cwe", ""))[:64],
                str(item.get("owasp", ""))[:100],
                str(item.get("file_path", "unknown"))[:400],
                int(item.get("line_number", 0) or 0),
                str(item.get("code_snippet", ""))[:2000],
                str(item.get("description", ""))[:2000],
                str(item.get("impact", ""))[:2000],
                str(item.get("remediation", ""))[:3000],
                str(item.get("package_name", ""))[:120],
                str(item.get("installed_version", ""))[:64],
                str(item.get("fixed_version", ""))[:120],
                initial_status,
                triage_note,
                status_updated_at,
                None,
                now,
            )
        )

    if finding_rows:
        conn.executemany(
            """
            INSERT INTO findings (
                scan_id, project_id, user_id, fingerprint, title, category, severity,
                confidence, scanner, also_detected_by, duplicate_count, rule_id, cwe,
                owasp, file_path, line_number, code_snippet, description, impact,
                remediation, package_name, installed_version, fixed_version,
                status, triage_note, status_updated_at, verified_by_scan_id, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            finding_rows,
        )

    # Mark prior findings absent from this rescan as Fixed (Verified)!
    for fp, prev_row in prior_by_fp.items():
        if fp not in current_fps and prev_row["status"] in ("Open", "Pending Verification"):
            conn.execute(
                """
                UPDATE findings
                SET status = 'Fixed (Verified)', verified_by_scan_id = ?, status_updated_at = ?
                WHERE id = ? AND user_id = ?
                """,
                (scan_id, now, int(prev_row["id"]), user_id),
            )
            history_rows.append(
                (
                    int(prev_row["id"]),
                    project_id,
                    user_id,
                    fp,
                    str(prev_row["status"]),
                    "Fixed (Verified)",
                    f"Verified absent in rescan #{scan_id}.",
                    scan_id,
                    now,
                )
            )

    if history_rows:
        conn.executemany(
            """
            INSERT INTO finding_status_history (
                finding_id, project_id, user_id, fingerprint, old_status,
                new_status, note, changed_by_scan_id, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            history_rows,
        )


def finalize_scan_standalone(
    db_path: str,
    scan_id: int,
    project_id: int,
    user_id: int,
    audit: dict[str, Any],
) -> None:
    """Finalize an existing pending scan with full findings, coverage, and scoring details."""
    findings = audit["findings"]
    sev = audit["severity_counts"]
    now = utc_now_iso()
    with standalone_db(db_path) as conn:
        conn.execute(
            """
            UPDATE scans
            SET status = ?, progress_pct = 100, current_stage = 'Completed',
                coverage_pct = ?, security_score = ?, risk_rating = ?,
                total_findings = ?, duplicate_count = ?,
                critical_count = ?, high_count = ?, medium_count = ?,
                low_count = ?, info_count = ?,
                tools_summary_json = ?, scoring_details_json = ?,
                duration_ms = ?, completed_at = ?, error_message = ''
            WHERE id = ? AND user_id = ?
            """,
            (
                audit["status"],
                int(audit.get("coverage_pct", 100)),
                int(audit["security_score"]),
                str(audit["risk_rating"]),
                len(findings),
                int(audit.get("duplicate_count", 0)),
                int(sev.get("Critical", 0)),
                int(sev.get("High", 0)),
                int(sev.get("Medium", 0)),
                int(sev.get("Low", 0)),
                int(sev.get("Informational", 0)),
                json.dumps(audit["tools_summary"], ensure_ascii=False),
                json.dumps(audit.get("scoring_details", {}), ensure_ascii=False),
                int(audit["duration_ms"]),
                audit["completed_at"],
                scan_id,
                user_id,
            ),
        )
        _persist_findings_and_verify_rescan(conn, scan_id, project_id, user_id, findings, now)
        conn.execute(
            "UPDATE projects SET last_scanned_at = ? WHERE id = ? AND user_id = ?",
            (audit["completed_at"], project_id, user_id),
        )


def save_scan_result(
    project_id: int,
    user_id: int,
    status: str,
    security_score: int,
    risk_rating: str,
    severity_counts: dict[str, int],
    tools_summary: dict[str, Any],
    duration_ms: int,
    started_at: str,
    completed_at: str,
    findings: list[dict[str, Any]],
    *,
    coverage_pct: int = 100,
    duplicate_count: int = 0,
    scoring_details: dict[str, Any] | None = None,
) -> int:
    """Persist a completed scan and findings atomically (synchronous helper)."""
    db = get_db()
    cur = db.execute(
        """
        INSERT INTO scans (
            project_id, user_id, status, progress_pct, current_stage, coverage_pct,
            security_score, risk_rating, total_findings, duplicate_count,
            critical_count, high_count, medium_count, low_count, info_count,
            tools_summary_json, scoring_details_json, duration_ms,
            started_at, completed_at
        )
        VALUES (?, ?, ?, 100, 'Completed', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            project_id,
            user_id,
            status,
            coverage_pct,
            security_score,
            risk_rating,
            len(findings),
            duplicate_count,
            severity_counts.get("Critical", 0),
            severity_counts.get("High", 0),
            severity_counts.get("Medium", 0),
            severity_counts.get("Low", 0),
            severity_counts.get("Informational", 0),
            json.dumps(tools_summary, ensure_ascii=False),
            json.dumps(scoring_details or {}, ensure_ascii=False),
            duration_ms,
            started_at,
            completed_at,
        ),
    )
    scan_id = int(cur.lastrowid)
    _persist_findings_and_verify_rescan(db, scan_id, project_id, user_id, findings, utc_now_iso())
    db.execute(
        "UPDATE projects SET last_scanned_at = ? WHERE id = ? AND user_id = ?",
        (completed_at, project_id, user_id),
    )
    db.commit()
    return scan_id


def get_scan_for_user(scan_id: int, user_id: int) -> sqlite3.Row | None:
    return get_db().execute(
        """
        SELECT s.*, p.name AS project_name, p.language AS project_language,
               p.original_filename, p.file_count, p.sha256_digest, p.description AS project_description
        FROM scans s
        INNER JOIN projects p ON p.id = s.project_id
        WHERE s.id = ? AND s.user_id = ?
        """,
        (scan_id, user_id),
    ).fetchone()


def list_scans_for_user(user_id: int, limit: int = 100) -> list[sqlite3.Row]:
    return get_db().execute(
        """
        SELECT s.*, p.name AS project_name, p.language AS project_language, p.file_count
        FROM scans s
        INNER JOIN projects p ON p.id = s.project_id
        WHERE s.user_id = ?
        ORDER BY s.id DESC
        LIMIT ?
        """,
        (user_id, max(1, min(limit, 500))),
    ).fetchall()


def list_running_scans_for_user(user_id: int) -> list[sqlite3.Row]:
    return get_db().execute(
        """
        SELECT s.id, s.project_id, s.status, s.progress_pct, s.current_stage,
               s.started_at, p.name AS project_name
        FROM scans s
        INNER JOIN projects p ON p.id = s.project_id
        WHERE s.user_id = ? AND s.status = 'running'
        ORDER BY s.id DESC
        """,
        (user_id,),
    ).fetchall()


def list_findings_for_scan(
    scan_id: int,
    user_id: int,
    severity: str = "",
    category: str = "",
    scanner: str = "",
    status: str = "",
    search: str = "",
) -> list[sqlite3.Row]:
    clauses = ["f.scan_id = ?", "f.user_id = ?"]
    params: list[Any] = [scan_id, user_id]

    if severity:
        clauses.append("f.severity = ?")
        params.append(severity)
    if category:
        clauses.append("f.category = ?")
        params.append(category)
    if scanner:
        clauses.append("f.scanner = ?")
        params.append(scanner)
    if status:
        clauses.append("f.status = ?")
        params.append(status)
    if search:
        pattern = f"%{search[:120]}%"
        clauses.append(
            "(f.title LIKE ? OR f.description LIKE ? OR f.file_path LIKE ? "
            "OR f.rule_id LIKE ? OR f.cwe LIKE ? OR f.package_name LIKE ?)"
        )
        params.extend([pattern, pattern, pattern, pattern, pattern, pattern])

    where_sql = " AND ".join(clauses)
    query = f"""
        SELECT f.*
        FROM findings f
        WHERE {where_sql}
        ORDER BY
            CASE f.severity
                WHEN 'Critical' THEN 1
                WHEN 'High' THEN 2
                WHEN 'Medium' THEN 3
                WHEN 'Low' THEN 4
                ELSE 5
            END,
            f.file_path ASC,
            f.line_number ASC
    """
    return get_db().execute(query, params).fetchall()


def get_finding_for_user(finding_id: int, user_id: int) -> sqlite3.Row | None:
    return get_db().execute(
        """
        SELECT f.*, p.name AS project_name, p.language AS project_language,
               s.security_score, s.completed_at AS scan_completed_at
        FROM findings f
        INNER JOIN projects p ON p.id = f.project_id
        INNER JOIN scans s ON s.id = f.scan_id
        WHERE f.id = ? AND f.user_id = ?
        """,
        (finding_id, user_id),
    ).fetchone()


def update_finding_status_for_user(
    finding_id: int, user_id: int, requested_status: str, note: str = ""
) -> tuple[bool, str]:
    """Update a finding's triage status and append an immutable history record.

    Honesty rule: marking a finding 'Fixed' records it as 'Pending Verification'
    so the platform never falsely claims a vulnerability is fixed before a rescan
    verifies its removal.
    """
    if requested_status not in USER_TRIAGE_CHOICES:
        return False, "Invalid vulnerability status selected."

    db = get_db()
    finding = get_finding_for_user(finding_id, user_id)
    if finding is None:
        return False, "Finding not found."

    old_status = str(finding["status"])
    stored_status = "Pending Verification" if requested_status == "Fixed" else requested_status
    now = utc_now_iso()
    clean_note = note.strip()[:500]

    db.execute(
        """
        UPDATE findings
        SET status = ?, triage_note = ?, status_updated_at = ?
        WHERE id = ? AND user_id = ?
        """,
        (stored_status, clean_note, now, finding_id, user_id),
    )
    db.execute(
        """
        INSERT INTO finding_status_history (
            finding_id, project_id, user_id, fingerprint, old_status,
            new_status, note, changed_by_scan_id, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            finding_id,
            int(finding["project_id"]),
            user_id,
            str(finding["fingerprint"] or ""),
            old_status,
            stored_status,
            clean_note or (
                "Marked Fixed by analyst — awaiting rescan to verify removal."
                if requested_status == "Fixed"
                else f"Status updated to {stored_status}."
            ),
            int(finding["scan_id"]),
            now,
        ),
    )
    db.commit()
    return True, stored_status


def get_finding_status_history(project_id: int, fingerprint: str, user_id: int) -> list[sqlite3.Row]:
    if not fingerprint:
        return []
    return get_db().execute(
        """
        SELECT * FROM finding_status_history
        WHERE project_id = ? AND fingerprint = ? AND user_id = ?
        ORDER BY id DESC
        LIMIT 30
        """,
        (project_id, fingerprint, user_id),
    ).fetchall()


# ---------------------------------------------------------------------------
# Scan Comparison (Strictly user-scoped)
# ---------------------------------------------------------------------------
def compare_scans_for_user(base_scan_id: int, target_scan_id: int, user_id: int) -> dict[str, Any] | None:
    """Compare two user-owned scans by finding fingerprint and severity deltas."""
    base_scan = get_scan_for_user(base_scan_id, user_id)
    target_scan = get_scan_for_user(target_scan_id, user_id)
    if base_scan is None or target_scan is None:
        return None

    base_findings = list_findings_for_scan(base_scan_id, user_id)
    target_findings = list_findings_for_scan(target_scan_id, user_id)

    def _key(row: sqlite3.Row) -> str:
        fp = str(row["fingerprint"] or "")
        if fp:
            return fp
        return f"{row['category']}|{row['file_path']}|{row['line_number']}|{row['rule_id']}"

    base_map = {_key(r): dict(r) for r in base_findings}
    target_map = {_key(r): dict(r) for r in target_findings}

    base_keys = set(base_map.keys())
    target_keys = set(target_map.keys())

    new_findings = [target_map[k] for k in sorted(target_keys - base_keys)]
    resolved_findings = [base_map[k] for k in sorted(base_keys - target_keys)]
    persisting_findings = [target_map[k] for k in sorted(base_keys & target_keys)]

    sev_delta = {
        "Critical": int(target_scan["critical_count"]) - int(base_scan["critical_count"]),
        "High": int(target_scan["high_count"]) - int(base_scan["high_count"]),
        "Medium": int(target_scan["medium_count"]) - int(base_scan["medium_count"]),
        "Low": int(target_scan["low_count"]) - int(base_scan["low_count"]),
        "Informational": int(target_scan["info_count"]) - int(base_scan["info_count"]),
    }

    return {
        "base_scan": dict(base_scan),
        "target_scan": dict(target_scan),
        "score_delta": int(target_scan["security_score"]) - int(base_scan["security_score"]),
        "coverage_delta": int(target_scan["coverage_pct"]) - int(base_scan["coverage_pct"]),
        "total_delta": int(target_scan["total_findings"]) - int(base_scan["total_findings"]),
        "severity_delta": sev_delta,
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "persisting_findings": persisting_findings,
    }


# ---------------------------------------------------------------------------
# Advanced Dashboard Aggregations (100% live DB records)
# ---------------------------------------------------------------------------
def get_dashboard_metrics(user_id: int) -> dict[str, Any]:
    db = get_db()

    total_projects = db.execute(
        "SELECT COUNT(*) FROM projects WHERE user_id = ?", (user_id,)
    ).fetchone()[0]

    scanned_projects = db.execute(
        "SELECT COUNT(DISTINCT project_id) FROM scans WHERE user_id = ? AND status IN ('completed', 'partial')",
        (user_id,),
    ).fetchone()[0]

    total_scans = db.execute(
        "SELECT COUNT(*) FROM scans WHERE user_id = ?", (user_id,)
    ).fetchone()[0]

    latest_rows = db.execute(
        """
        SELECT s.*
        FROM scans s
        INNER JOIN (
            SELECT project_id, MAX(id) AS max_id
            FROM scans
            WHERE user_id = ? AND status IN ('completed', 'partial')
            GROUP BY project_id
        ) latest ON latest.max_id = s.id
        WHERE s.user_id = ?
        """,
        (user_id, user_id),
    ).fetchall()

    severity_totals = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0,
    }
    score_sum = 0
    coverage_sum = 0
    total_duplicates = 0
    for row in latest_rows:
        severity_totals["Critical"] += int(row["critical_count"])
        severity_totals["High"] += int(row["high_count"])
        severity_totals["Medium"] += int(row["medium_count"])
        severity_totals["Low"] += int(row["low_count"])
        severity_totals["Informational"] += int(row["info_count"])
        score_sum += int(row["security_score"])
        coverage_sum += int(row["coverage_pct"] if row["coverage_pct"] is not None else 100)
        total_duplicates += int(row["duplicate_count"] or 0)

    total_vulnerabilities = sum(severity_totals.values())
    avg_score = round(score_sum / len(latest_rows)) if latest_rows else 100
    avg_coverage = round(coverage_sum / len(latest_rows)) if latest_rows else 0

    # Status distribution across latest scan per project + verified fixes count
    status_rows = db.execute(
        """
        SELECT f.status, COUNT(*) AS cnt
        FROM findings f
        INNER JOIN (
            SELECT project_id, MAX(id) AS max_id
            FROM scans
            WHERE user_id = ? AND status IN ('completed', 'partial')
            GROUP BY project_id
        ) latest ON latest.max_id = f.scan_id
        WHERE f.user_id = ?
        GROUP BY f.status
        """,
        (user_id, user_id),
    ).fetchall()
    status_counts = {st: 0 for st in ALLOWED_FINDING_STATUSES}
    for r in status_rows:
        status_counts[str(r["status"])] = int(r["cnt"])
    verified_fixed_total = db.execute(
        "SELECT COUNT(*) FROM findings WHERE user_id = ? AND status = 'Fixed (Verified)'",
        (user_id,),
    ).fetchone()[0]
    status_counts["Fixed (Verified)"] = int(verified_fixed_total)

    cat_rows = db.execute(
        """
        SELECT f.category, COUNT(*) AS cnt
        FROM findings f
        INNER JOIN (
            SELECT project_id, MAX(id) AS max_id
            FROM scans
            WHERE user_id = ? AND status IN ('completed', 'partial')
            GROUP BY project_id
        ) latest ON latest.max_id = f.scan_id
        WHERE f.user_id = ?
        GROUP BY f.category
        ORDER BY cnt DESC
        """,
        (user_id, user_id),
    ).fetchall()
    categories = [{"category": r["category"], "count": int(r["cnt"])} for r in cat_rows]

    scanner_rows = db.execute(
        """
        SELECT f.scanner, COUNT(*) AS cnt
        FROM findings f
        INNER JOIN (
            SELECT project_id, MAX(id) AS max_id
            FROM scans
            WHERE user_id = ? AND status IN ('completed', 'partial')
            GROUP BY project_id
        ) latest ON latest.max_id = f.scan_id
        WHERE f.user_id = ?
        GROUP BY f.scanner
        ORDER BY cnt DESC
        """,
        (user_id, user_id),
    ).fetchall()
    scanners = [{"scanner": r["scanner"], "count": int(r["cnt"])} for r in scanner_rows]

    trend_rows = db.execute(
        """
        SELECT s.id, s.security_score, s.total_findings, s.completed_at, p.name AS project_name
        FROM scans s
        INNER JOIN projects p ON p.id = s.project_id
        WHERE s.user_id = ? AND s.status IN ('completed', 'partial')
        ORDER BY s.id DESC
        LIMIT 10
        """,
        (user_id,),
    ).fetchall()
    trend = [
        {
            "scan_id": int(r["id"]),
            "project_name": r["project_name"],
            "score": int(r["security_score"]),
            "findings": int(r["total_findings"]),
            "date": r["completed_at"][:10],
        }
        for r in reversed(trend_rows)
    ]

    recent_scans = list_scans_for_user(user_id, limit=8)
    project_stats = list_projects_for_user(user_id)
    running_scans = list_running_scans_for_user(user_id)

    return {
        "total_projects": int(total_projects),
        "scanned_projects": int(scanned_projects),
        "total_scans": int(total_scans),
        "total_vulnerabilities": total_vulnerabilities,
        "total_duplicates": total_duplicates,
        "severity": severity_totals,
        "status_counts": status_counts,
        "avg_score": avg_score,
        "avg_coverage": avg_coverage,
        "categories": categories,
        "scanners": scanners,
        "trend": trend,
        "recent_scans": recent_scans,
        "project_stats": project_stats,
        "running_scans": running_scans,
    }
