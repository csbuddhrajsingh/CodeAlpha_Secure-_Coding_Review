"""Core security utilities: password hashing, CSRF, validation, safe subprocess.

Designed so the audit application itself demonstrates defense-in-depth:
- Argon2id password hashing (bcrypt fallback verification)
- Constant-time CSRF token validation on state-changing requests
- Strict input validation & safe redirect verification
- Resource-limited, shell-free subprocess execution for external scanners
"""

from __future__ import annotations

import functools
import hmac
import os
import re
import resource
import secrets
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHash, VerifyMismatchError
from flask import abort, current_app, flash, redirect, request, session, url_for

try:
    import bcrypt  # type: ignore
except ImportError:  # pragma: no cover
    bcrypt = None  # type: ignore


# Argon2id tuned for responsive interactive auth while remaining memory-hard
_argon2_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MiB
    parallelism=2,
    hash_len=32,
    salt_len=16,
)

# Precomputed dummy hash to equalize timing when username does not exist
_DUMMY_HASH = _argon2_hasher.hash("dummy-timing-equalization-value-!9A")

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_PROJECT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{1,79}$")
_COMMON_PASSWORDS = frozenset(
    {
        "password",
        "password123",
        "password123!",
        "1234567890",
        "qwerty12345",
        "admin12345",
        "letmein123",
        "welcome123",
        "changeme123",
        "parrotos123",
    }
)


# ---------------------------------------------------------------------------
# Password Hashing & Verification
# ---------------------------------------------------------------------------
def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _argon2_hasher.hash(plain_password)


def verify_password(stored_hash: str, candidate_password: str) -> bool:
    """Verify a password against Argon2id or legacy bcrypt hash."""
    if not stored_hash or not candidate_password:
        return False

    if stored_hash.startswith("$argon2"):
        try:
            return _argon2_hasher.verify(stored_hash, candidate_password)
        except (VerifyMismatchError, InvalidHash):
            return False

    if stored_hash.startswith(("$2a$", "$2b$", "$2y$")) and bcrypt is not None:
        try:
            return bcrypt.checkpw(
                candidate_password.encode("utf-8"),
                stored_hash.encode("utf-8"),
            )
        except ValueError:
            return False

    return False


def dummy_password_verify(candidate_password: str) -> None:
    """Perform a dummy Argon2id check to reduce username enumeration timing side-channels."""
    verify_password(_DUMMY_HASH, candidate_password or "placeholder")


# ---------------------------------------------------------------------------
# Input Validation
# ---------------------------------------------------------------------------
def validate_username(username: str) -> tuple[bool, str]:
    """Validate username format (3-32 safe ASCII characters)."""
    cleaned = username.strip()
    if not _USERNAME_RE.fullmatch(cleaned):
        return (
            False,
            "Username must be 3-32 characters and contain only letters, digits, '_', '.', or '-'.",
        )
    return True, ""


def validate_email(email: str) -> tuple[bool, str]:
    """Validate email syntax and length."""
    cleaned = email.strip().lower()
    if len(cleaned) > 254 or not _EMAIL_RE.fullmatch(cleaned):
        return False, "Please enter a valid email address."
    return True, ""


def validate_password_policy(password: str, min_length: int = 10, username: str = "") -> tuple[bool, str]:
    """Enforce strong password policy."""
    if len(password) < min_length:
        return False, f"Password must be at least {min_length} characters long."
    if len(password) > 128:
        return False, "Password must not exceed 128 characters."
    if password.lower() in _COMMON_PASSWORDS:
        return False, "That password is too common. Please choose a stronger password."
    if username and username.lower() in password.lower():
        return False, "Password must not contain your username."
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter."
    if not re.search(r"\d", password):
        return False, "Password must contain at least one digit."
    if not re.search(r"[^A-Za-z0-9\s]", password):
        return False, "Password must contain at least one special character (e.g. !@#$%^&*)."
    return True, ""


def validate_project_name(name: str) -> tuple[bool, str]:
    """Validate project name against safe allowlist."""
    cleaned = name.strip()
    if not _PROJECT_NAME_RE.fullmatch(cleaned):
        return (
            False,
            "Project name must be 2-80 characters starting with a letter/digit "
            "(letters, digits, spaces, '_', '.', '-' allowed).",
        )
    return True, ""


def sanitize_text_field(value: str, max_len: int = 300) -> str:
    """Strip control characters (except spaces) and cap length."""
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", value or "")
    return cleaned.strip()[:max_len]


def sanitize_code_snippet(snippet: str, max_len: int = 1800) -> str:
    """Sanitize untrusted code snippet before storage (safe text, no null bytes)."""
    cleaned = (snippet or "").replace("\x00", "")
    cleaned = re.sub(r"[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]", "", cleaned)
    return cleaned[:max_len]


def safe_relative_path(target_path: str, base_dir: str) -> str:
    """Normalize a file path relative to ``base_dir`` without escaping."""
    if not target_path:
        return "unknown"
    try:
        abs_base = os.path.realpath(base_dir)
        abs_target = os.path.realpath(target_path)
        if os.path.commonpath([abs_base, abs_target]) == abs_base:
            rel = os.path.relpath(abs_target, abs_base)
            return rel.replace("\\", "/")[:400]
    except (ValueError, OSError):
        pass
    return os.path.basename(target_path)[:400] or "unknown"


def is_safe_redirect_url(target: str | None) -> bool:
    """Ensure post-login redirects only point to same-origin relative URLs."""
    if not target:
        return False
    host_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))
    return (
        test_url.scheme in ("http", "https")
        and host_url.netloc == test_url.netloc
        and not target.startswith("//")
        and "\\" not in target
    )


# ---------------------------------------------------------------------------
# CSRF Protection
# ---------------------------------------------------------------------------
def get_csrf_token() -> str:
    """Return or create the per-session cryptographic CSRF token."""
    token = session.get("_csrf_token")
    issued_at = session.get("_csrf_issued_at", 0)
    max_age = current_app.config.get("CSRF_TIME_LIMIT_SECONDS", 14400)
    now = int(time.time())
    if not token or not isinstance(token, str) or (now - int(issued_at)) > max_age:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
        session["_csrf_issued_at"] = now
    return token


def rotate_csrf_token() -> str:
    """Rotate the session CSRF token (e.g. after authentication privilege change)."""
    token = secrets.token_urlsafe(32)
    session["_csrf_token"] = token
    session["_csrf_issued_at"] = int(time.time())
    return token


def validate_csrf_token() -> bool:
    """Validate CSRF token on state-changing requests using constant-time comparison."""
    expected = session.get("_csrf_token")
    if not expected or not isinstance(expected, str):
        return False

    submitted = (
        request.form.get("csrf_token")
        or request.headers.get("X-CSRFToken")
        or request.headers.get("X-CSRF-Token")
    )
    if not submitted or not isinstance(submitted, str):
        return False

    issued_at = int(session.get("_csrf_issued_at", 0))
    max_age = current_app.config.get("CSRF_TIME_LIMIT_SECONDS", 14400)
    if (int(time.time()) - issued_at) > max_age:
        return False

    return hmac.compare_digest(expected, submitted)


def enforce_csrf() -> None:
    """Flask before_request hook to protect all state-changing HTTP methods."""
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        if not validate_csrf_token():
            abort(400, description="Invalid or missing CSRF token. Please refresh the page and try again.")


# ---------------------------------------------------------------------------
# Authorization Decorator
# ---------------------------------------------------------------------------
def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
    """Require an authenticated user session for protected views."""

    @functools.wraps(view)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if session.get("user_id") is None:
            flash("Please sign in to access that page.", "warning")
            next_url = request.full_path if request.method == "GET" else None
            if next_url and next_url.endswith("?"):
                next_url = next_url[:-1]
            return redirect(url_for("auth.login", next=next_url))
        return view(*args, **kwargs)

    return wrapped


def get_client_ip() -> str:
    """Return remote client address safely (does not blindly trust spoofed X-Forwarded-For)."""
    return (request.remote_addr or "unknown")[:64]


# ---------------------------------------------------------------------------
# Sandboxed Subprocess Runner for External Scanners
# ---------------------------------------------------------------------------
@dataclass
class SubprocessResult:
    """Outcome of a sandboxed scanner subprocess invocation."""

    status: str  # "ok", "timeout", "not_installed", "error"
    returncode: int | None
    stdout: str
    stderr: str
    duration_ms: int
    error_message: str = ""


def resolve_executable(binary_name: str) -> str | None:
    """Resolve an executable path safely (checks current venv bin dir and PATH)."""
    if not binary_name or "\x00" in binary_name:
        return None
    if os.path.isabs(binary_name):
        if os.path.isfile(binary_name) and os.access(binary_name, os.X_OK):
            return os.path.realpath(binary_name)
        return None
    # Prefer executable installed inside the active Python venv (sys.prefix/bin)
    for bin_dir in (Path(sys.prefix) / "bin", Path(sys.executable).parent):
        candidate = bin_dir / binary_name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return os.path.realpath(str(candidate))
    found = shutil.which(binary_name)
    return os.path.realpath(found) if found else None


def _apply_resource_limits(memory_mb: int, cpu_seconds: int) -> Callable[[], None]:
    """Build a POSIX preexec_fn imposing strict CPU, memory, FD, and session limits."""

    def _limits() -> None:
        # Start a new process group so timeout kills child processes too
        os.setsid()
        # Prevent core dumps containing potentially sensitive data
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        # CPU time cap
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 2))
        # Max open file descriptors
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
        except (ValueError, OSError):
            pass
        # Max virtual memory (skip if OS enforces tighter limit or zero)
        if memory_mb > 0:
            mem_bytes = memory_mb * 1024 * 1024
            try:
                resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
            except (ValueError, OSError):
                pass

    return _limits


def run_sandboxed_subprocess(
    args: list[str],
    cwd: str,
    timeout_seconds: int = 60,
    max_output_bytes: int = 5 * 1024 * 1024,
    memory_limit_mb: int = 768,
    cpu_limit_seconds: int = 45,
    extra_env: dict[str, str] | None = None,
) -> SubprocessResult:
    """Execute a command safely with ``shell=False``, minimal env, timeout, and rlimits."""
    start = time.monotonic()

    safe_env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": "/tmp",
        "TMPDIR": "/tmp",
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "PIP_NO_INPUT": "1",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "SEMGREP_SEND_METRICS": "off",
    }
    if extra_env:
        for k, v in extra_env.items():
            if isinstance(k, str) and isinstance(v, str) and "\x00" not in v:
                safe_env[k] = v

    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(
            args,
            cwd=cwd,
            env=safe_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            close_fds=True,
            preexec_fn=_apply_resource_limits(memory_limit_mb, cpu_limit_seconds),
        )
        stdout_b, stderr_b = proc.communicate(timeout=timeout_seconds)
        elapsed_ms = int((time.monotonic() - start) * 1000)

        if len(stdout_b) > max_output_bytes:
            stdout_b = stdout_b[:max_output_bytes]
        if len(stderr_b) > max_output_bytes:
            stderr_b = stderr_b[:max_output_bytes]

        return SubprocessResult(
            status="ok",
            returncode=proc.returncode,
            stdout=stdout_b.decode("utf-8", errors="replace"),
            stderr=stderr_b.decode("utf-8", errors="replace"),
            duration_ms=elapsed_ms,
        )
    except FileNotFoundError:
        return SubprocessResult(
            status="not_installed",
            returncode=None,
            stdout="",
            stderr="",
            duration_ms=int((time.monotonic() - start) * 1000),
            error_message=f"Executable not found: {args[0]}",
        )
    except subprocess.TimeoutExpired:
        if proc is not None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except (ProcessLookupError, OSError):
                proc.kill()
            proc.communicate()
        return SubprocessResult(
            status="timeout",
            returncode=None,
            stdout="",
            stderr="",
            duration_ms=int((time.monotonic() - start) * 1000),
            error_message=f"Scanner timed out after {timeout_seconds}s and was terminated.",
        )
    except OSError as exc:
        return SubprocessResult(
            status="error",
            returncode=None,
            stdout="",
            stderr="",
            duration_ms=int((time.monotonic() - start) * 1000),
            error_message=f"OS error running scanner: {exc}",
        )
