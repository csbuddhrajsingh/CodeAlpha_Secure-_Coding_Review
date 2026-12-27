"""Authentication blueprint: registration, login, lockout, and logout.

Security controls implemented:
- Argon2id password hashing (via utils.security_utils)
- Strong password policy validation
- Session regeneration (`session.clear()`) on login to prevent session fixation
- CSRF token rotation upon authentication
- Temporary account lockout after repeated failed attempts
- Timing-safe dummy hash check for nonexistent users
- Safe same-origin redirect validation (prevents Open Redirect)
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from database import db as database
from utils.security_utils import (
    dummy_password_verify,
    get_client_ip,
    hash_password,
    is_safe_redirect_url,
    rotate_csrf_token,
    validate_email,
    validate_password_policy,
    validate_username,
    verify_password,
)

auth_bp = Blueprint("auth", __name__)


def _parse_iso_utc(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    """Register a new user account."""
    if session.get("user_id") is not None:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password") or ""

        errors: list[str] = []

        ok_user, msg_user = validate_username(username)
        if not ok_user:
            errors.append(msg_user)

        ok_email, msg_email = validate_email(email)
        if not ok_email:
            errors.append(msg_email)

        ok_pw, msg_pw = validate_password_policy(
            password,
            min_length=current_app.config.get("PASSWORD_MIN_LENGTH", 10),
            username=username,
        )
        if not ok_pw:
            errors.append(msg_pw)

        if password != confirm_password:
            errors.append("Password confirmation does not match.")

        if not errors:
            if database.get_user_by_username(username) is not None:
                errors.append("That username is already registered.")
            elif database.get_user_by_email(email) is not None:
                errors.append("An account with that email address already exists.")

        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template("register.html", username=username, email=email), 400

        pw_hash = hash_password(password)
        user_id = database.create_user(username=username, email=email, password_hash=pw_hash)
        database.log_audit_event(
            event_type="auth.register",
            detail=f"New account registered: {username}",
            user_id=user_id,
            ip_address=get_client_ip(),
        )
        flash("Account created successfully. Please sign in to start auditing.", "success")
        return redirect(url_for("auth.login"))

    return render_template("register.html", username="", email="")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate an existing user with brute-force protection."""
    if session.get("user_id") is not None:
        return redirect(url_for("dashboard"))

    next_target = request.args.get("next") or request.form.get("next") or ""

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        ip_addr = get_client_ip()

        if not username or not password:
            flash("Please provide both username and password.", "danger")
            return render_template("login.html", username=username, next_target=next_target), 400

        user = database.get_user_by_username(username)
        now = datetime.now(timezone.utc)

        if user is None:
            dummy_password_verify(password)
            database.log_audit_event(
                event_type="auth.login_failed",
                detail=f"Failed login attempt for unknown username '{username[:32]}'",
                user_id=None,
                ip_address=ip_addr,
            )
            flash("Invalid username or password.", "danger")
            return render_template("login.html", username=username, next_target=next_target), 401

        locked_until = _parse_iso_utc(user["locked_until"])
        if locked_until and locked_until > now:
            remaining = max(1, int((locked_until - now).total_seconds()))
            database.log_audit_event(
                event_type="auth.login_blocked",
                detail=f"Blocked login for locked account '{user['username']}'",
                user_id=int(user["id"]),
                ip_address=ip_addr,
            )
            flash(
                f"Account temporarily locked due to repeated failed attempts. "
                f"Try again in {remaining} seconds.",
                "danger",
            )
            return render_template("login.html", username=username, next_target=next_target), 429

        if not verify_password(user["password_hash"], password):
            max_attempts = int(current_app.config.get("LOGIN_MAX_ATTEMPTS", 5))
            lockout_secs = int(current_app.config.get("LOGIN_LOCKOUT_SECONDS", 300))
            attempts = int(user["failed_attempts"]) + 1
            new_lock: str | None = None
            if attempts >= max_attempts:
                lock_dt = now + timedelta(seconds=lockout_secs)
                new_lock = lock_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                attempts = 0
                database.log_audit_event(
                    event_type="auth.account_locked",
                    detail=f"Account '{user['username']}' locked for {lockout_secs}s",
                    user_id=int(user["id"]),
                    ip_address=ip_addr,
                )
            database.record_failed_login(int(user["id"]), attempts, new_lock)
            database.log_audit_event(
                event_type="auth.login_failed",
                detail=f"Invalid password for '{user['username']}'",
                user_id=int(user["id"]),
                ip_address=ip_addr,
            )
            flash("Invalid username or password.", "danger")
            return render_template("login.html", username=username, next_target=next_target), 401

        # Successful login: regenerate session to prevent session fixation
        database.record_successful_login(int(user["id"]))
        session.clear()
        session.permanent = True
        session["user_id"] = int(user["id"])
        session["username"] = user["username"]
        session["role"] = user["role"]
        rotate_csrf_token()

        database.log_audit_event(
            event_type="auth.login_success",
            detail=f"User '{user['username']}' logged in",
            user_id=int(user["id"]),
            ip_address=ip_addr,
        )
        flash(f"Welcome back, {user['username']}.", "success")

        if is_safe_redirect_url(next_target):
            return redirect(next_target)
        return redirect(url_for("dashboard"))

    return render_template("login.html", username="", next_target=next_target)


@auth_bp.route("/logout", methods=["POST"])
def logout():
    """Clear the authenticated session safely (POST + CSRF protected)."""
    user_id = session.get("user_id")
    username = session.get("username", "unknown")
    if user_id is not None:
        database.log_audit_event(
            event_type="auth.logout",
            detail=f"User '{username}' logged out",
            user_id=int(user_id),
            ip_address=get_client_ip(),
        )
    session.clear()
    rotate_csrf_token()
    flash("You have been signed out safely.", "info")
    return redirect(url_for("auth.login"))
