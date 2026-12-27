"""Secure configuration management for Automated Code Security Audit System.

Follows 12-factor principles: secrets are loaded from environment variables
with safe development defaults generated ephemerally using ``secrets``.
"""

from __future__ import annotations

import os
import secrets
from datetime import timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"


def _load_or_create_secret_key() -> str:
    """Return SECRET_KEY from environment or a persistent local dev key file.

    In production (FLASK_ENV=production), an explicit SECRET_KEY environment
    variable is strongly recommended. Never commit secret keys to VCS.
    """
    env_key = os.environ.get("SECRET_KEY")
    if env_key and len(env_key) >= 32:
        return env_key

    if os.environ.get("FLASK_ENV") == "production":
        raise RuntimeError(
            "SECRET_KEY environment variable must be set (>= 32 chars) in production."
        )

    INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    key_file = INSTANCE_DIR / ".secret_key"
    if key_file.exists():
        stored = key_file.read_text(encoding="utf-8").strip()
        if len(stored) >= 32:
            return stored

    generated = secrets.token_urlsafe(48)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(str(key_file), flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(generated)
    return generated


class Config:
    """Base configuration shared across all environments."""

    APP_NAME = "SentinelAudit"
    APP_SUBTITLE = "Automated Code Security Audit & Vulnerability Detection System"
    APP_VERSION = "1.0.0"

    SECRET_KEY = _load_or_create_secret_key()

    # Storage paths (isolated under instance/ with restrictive permissions)
    INSTANCE_PATH = str(INSTANCE_DIR)
    DATABASE_PATH = os.environ.get("DATABASE_PATH", str(INSTANCE_DIR / "audit.db"))
    UPLOAD_FOLDER = os.environ.get("UPLOAD_FOLDER", str(INSTANCE_DIR / "uploads"))
    REPORT_FOLDER = os.environ.get("REPORT_FOLDER", str(INSTANCE_DIR / "reports"))

    # File upload & archive extraction guardrails
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_UPLOAD_BYTES", 10 * 1024 * 1024))  # 10 MB
    MAX_EXTRACTED_SIZE = int(os.environ.get("MAX_EXTRACTED_BYTES", 30 * 1024 * 1024))  # 30 MB
    MAX_ARCHIVE_FILES = int(os.environ.get("MAX_ARCHIVE_FILES", 250))
    MAX_SINGLE_FILE_BYTES = int(os.environ.get("MAX_SINGLE_FILE_BYTES", 2 * 1024 * 1024))  # 2 MB
    ALLOWED_SINGLE_EXTENSIONS = frozenset({".py", ".pyw", ".txt", ".cfg", ".ini", ".toml"})
    ALLOWED_ARCHIVE_EXTENSIONS = frozenset({".zip"})
    ALLOWED_EXTRACTED_EXTENSIONS = frozenset(
        {".py", ".pyw", ".txt", ".cfg", ".ini", ".toml", ".yml", ".yaml", ".json", ".md"}
    )
    ALLOWED_DEPENDENCY_FILENAMES = frozenset({"requirements.txt", "requirements-dev.txt", "requirements-prod.txt"})

    # Session security
    SESSION_COOKIE_NAME = "sentinelaudit_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=int(os.environ.get("SESSION_LIFETIME_HOURS", "4")))
    SESSION_REFRESH_EACH_REQUEST = True

    # CSRF protection
    CSRF_TIME_LIMIT_SECONDS = 3600 * 4

    # Authentication & brute-force protection
    PASSWORD_MIN_LENGTH = 10
    LOGIN_MAX_ATTEMPTS = 5
    LOGIN_LOCKOUT_SECONDS = 300  # 5 minutes

    # Scanner execution controls (timeouts & resource limits)
    SCANNER_TIMEOUT_SECONDS = int(os.environ.get("SCANNER_TIMEOUT_SECONDS", "60"))
    SCANNER_MAX_OUTPUT_BYTES = int(os.environ.get("SCANNER_MAX_OUTPUT_BYTES", 5 * 1024 * 1024))  # 5 MB
    SCANNER_MEMORY_LIMIT_MB = int(os.environ.get("SCANNER_MEMORY_LIMIT_MB", "768"))
    SCANNER_CPU_LIMIT_SECONDS = int(os.environ.get("SCANNER_CPU_LIMIT_SECONDS", "45"))
    ASYNC_SCAN_ENABLED = os.environ.get("ASYNC_SCAN_ENABLED", "1") == "1"
    BANDIT_BIN = os.environ.get("BANDIT_BIN", "bandit")
    SEMGREP_BIN = os.environ.get("SEMGREP_BIN", "semgrep")
    PIP_AUDIT_BIN = os.environ.get("PIP_AUDIT_BIN", "pip-audit")
    SEMGREP_RULES_PATH = os.environ.get(
        "SEMGREP_RULES_PATH", str(BASE_DIR / "scanner" / "rules" / "security_rules.yml")
    )
    ENABLE_BUILTIN_FALLBACK = os.environ.get("ENABLE_BUILTIN_FALLBACK", "1") == "1"

    # Optional CDN assets (False by default for strict offline CSP & zero supply-chain exposure)
    USE_CDN_ASSETS = os.environ.get("USE_CDN_ASSETS", "0") == "1"

    # Ensure no dangerous Flask settings
    DEBUG = False
    TESTING = False
    PROPAGATE_EXCEPTIONS = False


class DevelopmentConfig(Config):
    """Local development configuration (still keeps secure defaults)."""

    DEBUG = os.environ.get("FLASK_DEBUG", "0") == "1"


class ProductionConfig(Config):
    """Hardened production configuration."""

    SESSION_COOKIE_SECURE = True
    DEBUG = False


class TestingConfig(Config):
    """Isolated test suite configuration."""

    TESTING = True
    DEBUG = False
    SECRET_KEY = secrets.token_urlsafe(32)
    SESSION_COOKIE_SECURE = False
    ASYNC_SCAN_ENABLED = False
    SCANNER_TIMEOUT_SECONDS = 30
    LOGIN_MAX_ATTEMPTS = 5
    LOGIN_LOCKOUT_SECONDS = 60


CONFIG_BY_NAME = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
}
