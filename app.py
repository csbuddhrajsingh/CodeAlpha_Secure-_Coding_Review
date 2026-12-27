"""SentinelAudit — Automated Code Security Audit & Vulnerability Detection System.

Run with:
    python3 app.py
Or via Flask CLI:
    flask --app app:create_app run --host 127.0.0.1 --port 5000
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any

from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)

from auth.routes import auth_bp
from config import CONFIG_BY_NAME
from database import db as database
from reports.pdf_generator import generate_pdf_report
from scanner.categorizer import (
    CANONICAL_CATEGORIES,
    CATEGORY_DIFF_EXAMPLES,
    CATEGORY_RISK_MULTIPLIERS,
    MANUAL_REVIEW_CHECKLIST,
    RECOMMENDATIONS_CATALOG,
    SCORE_DISCLAIMER,
    SEVERITY_ORDER,
    SEVERITY_WEIGHTS,
    STATIC_ANALYSIS_LIMITATIONS,
)
from scanner.orchestrator import execute_security_audit, get_scanner_health
from utils.file_validator import (
    UploadValidationError,
    safe_delete_project_dir,
    save_and_validate_upload,
)
from utils.security_utils import (
    enforce_csrf,
    get_client_ip,
    get_csrf_token,
    login_required,
    sanitize_text_field,
    validate_project_name,
)


def _background_scan_worker(
    db_path: str,
    scan_id: int,
    project_id: int,
    user_id: int,
    storage_dir: str,
    cfg_snapshot: dict[str, Any],
) -> None:
    """Execute the centralized ScanEngine safely in a daemon worker thread."""

    def _on_progress(pct: int, stage: str) -> None:
        database.update_scan_progress_standalone(db_path, scan_id, pct, stage, status="running")

    try:
        audit = execute_security_audit(storage_dir, cfg_snapshot, progress_cb=_on_progress)
        database.finalize_scan_standalone(db_path, scan_id, project_id, user_id, audit)
    except Exception as exc:
        database.fail_scan_standalone(db_path, scan_id, f"Scan failed: {exc}")


def create_app(config_name: str | None = None) -> Flask:
    """Application factory creating a hardened Flask instance."""
    env_name = config_name or os.environ.get("FLASK_ENV", "development")
    cfg_class = CONFIG_BY_NAME.get(env_name, CONFIG_BY_NAME["development"])

    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(cfg_class)

    for folder in (
        app.config["INSTANCE_PATH"],
        app.config["UPLOAD_FOLDER"],
        app.config["REPORT_FOLDER"],
    ):
        Path(folder).mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(folder, 0o700)
        except OSError:
            pass

    database.init_db(app)
    app.register_blueprint(auth_bp)

    app.before_request(enforce_csrf)

    # ------------------------------------------------------------------
    # Security Headers Middleware
    # ------------------------------------------------------------------
    @app.after_request
    def apply_security_headers(response):  # type: ignore[no-untyped-def]
        if app.config.get("USE_CDN_ASSETS"):
            csp = (
                "default-src 'self'; "
                "script-src 'self' https://cdn.jsdelivr.net; "
                "style-src 'self' https://cdn.jsdelivr.net; "
                "font-src 'self' https://cdn.jsdelivr.net; "
                "img-src 'self' data:; "
                "object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
            )
        else:
            csp = (
                "default-src 'self'; "
                "script-src 'self'; "
                "style-src 'self'; "
                "font-src 'self'; "
                "img-src 'self' data:; "
                "object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
            )
        response.headers.setdefault("Content-Security-Policy", csp)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy",
            "geolocation=(), microphone=(), camera=(), payment=(), usb=()",
        )
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")

        if app.config.get("SESSION_COOKIE_SECURE"):
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        if session.get("user_id") is not None and not request.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response

    # ------------------------------------------------------------------
    # Template Context Globals & Filters
    # ------------------------------------------------------------------
    @app.context_processor
    def inject_globals() -> dict[str, Any]:
        return {
            "app_name": app.config["APP_NAME"],
            "app_version": app.config["APP_VERSION"],
            "csrf_token": get_csrf_token,
            "current_username": session.get("username"),
            "use_cdn_assets": app.config.get("USE_CDN_ASSETS", False),
            "severity_order": SEVERITY_ORDER,
            "score_disclaimer": SCORE_DISCLAIMER,
        }

    @app.template_filter("filesize")
    def format_filesize(num_bytes: int | None) -> str:
        val = float(num_bytes or 0)
        if val < 1024:
            return f"{int(val)} B"
        if val < 1024 * 1024:
            return f"{val / 1024:.1f} KB"
        return f"{val / (1024 * 1024):.2f} MB"

    @app.template_filter("short_dt")
    def format_short_dt(iso_str: str | None) -> str:
        if not iso_str:
            return "—"
        return str(iso_str).replace("T", " ").replace("Z", " UTC")

    @app.template_filter("score_class")
    def score_class(score: int | None) -> str:
        val = int(score if score is not None else 100)
        if val >= 90:
            return "score-good"
        if val >= 75:
            return "score-moderate"
        if val >= 55:
            return "score-elevated"
        if val >= 30:
            return "score-high"
        return "score-critical"

    @app.template_filter("status_badge")
    def status_badge_class(status_val: str | None) -> str:
        mapping = {
            "Open": "badge-critical",
            "Pending Verification": "badge-medium",
            "Fixed (Verified)": "badge-ok",
            "Accepted Risk": "badge-low",
            "False Positive": "badge-neutral",
        }
        return mapping.get(str(status_val or ""), "badge-neutral")

    def _start_scan(project_id: int, user_id: int, storage_dir: str, project_name: str) -> int:
        upload_root = Path(app.config["UPLOAD_FOLDER"]).resolve()
        target_path = Path(storage_dir).resolve()
        if not target_path.is_relative_to(upload_root) or not target_path.exists():
            abort(403, description="Project storage path is invalid or unavailable.")

        cfg_snapshot = {k: v for k, v in app.config.items() if k.isupper()}
        db_path = str(app.config["DATABASE_PATH"])

        if app.config.get("ASYNC_SCAN_ENABLED", False):
            scan_id = database.create_pending_scan(project_id, user_id)
            database.log_audit_event(
                event_type="scan.start",
                detail=f"Started async scan #{scan_id} for '{project_name}'",
                user_id=user_id,
                ip_address=get_client_ip(),
            )
            worker = threading.Thread(
                target=_background_scan_worker,
                args=(db_path, scan_id, project_id, user_id, str(target_path), cfg_snapshot),
                daemon=True,
                name=f"scan-{scan_id}",
            )
            worker.start()
            return scan_id

        # Synchronous path (used by tests & when ASYNC_SCAN_ENABLED=0)
        audit = execute_security_audit(str(target_path), cfg_snapshot)
        scan_id = database.save_scan_result(
            project_id=project_id,
            user_id=user_id,
            status=audit["status"],
            security_score=audit["security_score"],
            risk_rating=audit["risk_rating"],
            severity_counts=audit["severity_counts"],
            tools_summary=audit["tools_summary"],
            duration_ms=audit["duration_ms"],
            started_at=audit["started_at"],
            completed_at=audit["completed_at"],
            findings=audit["findings"],
            coverage_pct=audit["coverage_pct"],
            duplicate_count=audit["duplicate_count"],
            scoring_details=audit["scoring_details"],
        )
        database.log_audit_event(
            event_type="scan.complete",
            detail=f"Scanned '{project_name}' (scan #{scan_id}, score {audit['security_score']}/100, {len(audit['findings'])} findings)",
            user_id=user_id,
            ip_address=get_client_ip(),
        )
        return scan_id

    # ------------------------------------------------------------------
    # Core Application Routes
    # ------------------------------------------------------------------
    @app.route("/")
    def index():
        if session.get("user_id") is not None:
            return redirect(url_for("dashboard"))
        return redirect(url_for("auth.login"))

    @app.route("/dashboard")
    @login_required
    def dashboard():
        user_id = int(session["user_id"])
        metrics = database.get_dashboard_metrics(user_id)
        scanner_health = get_scanner_health(app.config)

        chart_payload = json.dumps(
            {
                "severity": metrics["severity"],
                "categories": metrics["categories"][:7],
                "scanners": metrics["scanners"],
                "trend": metrics["trend"],
                "avg_score": metrics["avg_score"],
                "status_counts": metrics["status_counts"],
            }
        )
        return render_template(
            "dashboard.html",
            metrics=metrics,
            scanner_health=scanner_health,
            chart_payload=chart_payload,
            severity_weights=SEVERITY_WEIGHTS,
        )

    @app.route("/upload", methods=["GET", "POST"])
    @login_required
    def upload():
        user_id = int(session["user_id"])
        if request.method == "POST":
            project_name = sanitize_text_field(request.form.get("project_name", ""), 80)
            description = sanitize_text_field(request.form.get("description", ""), 400)
            auto_scan = request.form.get("auto_scan") == "on"
            uploaded = request.files.get("source_file")

            ok_name, msg_name = validate_project_name(project_name)
            if not ok_name:
                flash(msg_name, "danger")
                return render_template("upload.html", project_name=project_name, description=description), 400

            if uploaded is None or not uploaded.filename:
                flash("Please choose a Python (.py) file or project archive (.zip) to upload.", "danger")
                return render_template("upload.html", project_name=project_name, description=description), 400

            try:
                validated = save_and_validate_upload(
                    uploaded,
                    app.config["UPLOAD_FOLDER"],
                    user_id,
                    allowed_single_exts=app.config["ALLOWED_SINGLE_EXTENSIONS"],
                    allowed_archive_exts=app.config["ALLOWED_ARCHIVE_EXTENSIONS"],
                    allowed_extracted_exts=app.config["ALLOWED_EXTRACTED_EXTENSIONS"],
                    allowed_dep_names=app.config["ALLOWED_DEPENDENCY_FILENAMES"],
                    max_upload_bytes=app.config["MAX_CONTENT_LENGTH"],
                    max_extracted_bytes=app.config["MAX_EXTRACTED_SIZE"],
                    max_archive_files=app.config["MAX_ARCHIVE_FILES"],
                    max_single_file_bytes=app.config["MAX_SINGLE_FILE_BYTES"],
                )
            except UploadValidationError as exc:
                flash(f"Upload rejected: {exc}", "danger")
                return render_template("upload.html", project_name=project_name, description=description), 400

            project_id = database.create_project(
                user_id=user_id,
                name=project_name,
                description=description,
                language="Python",
                storage_dir=validated.storage_dir,
                original_filename=validated.original_filename,
                file_count=validated.file_count,
                total_size_bytes=validated.total_size_bytes,
                sha256_digest=validated.sha256_digest,
            )
            database.log_audit_event(
                event_type="project.upload",
                detail=f"Uploaded project '{project_name}' (ID {project_id}, {validated.file_count} files)",
                user_id=user_id,
                ip_address=get_client_ip(),
            )

            if auto_scan:
                scan_id = _start_scan(project_id, user_id, validated.storage_dir, project_name)
                if app.config.get("ASYNC_SCAN_ENABLED", False):
                    flash(f"Project '{project_name}' uploaded. Security scan #{scan_id} is running in the background.", "info")
                else:
                    flash(f"Project '{project_name}' uploaded and scanned successfully.", "success")
                return redirect(url_for("scan_results", scan_id=scan_id))

            flash(
                f"Project '{project_name}' uploaded safely ({validated.file_count} file(s)). "
                "Click 'Scan Project' to run the security audit.",
                "success",
            )
            return redirect(url_for("projects"))

        return render_template("upload.html", project_name="", description="")

    @app.route("/projects")
    @login_required
    def projects():
        user_id = int(session["user_id"])
        project_rows = database.list_projects_for_user(user_id)
        return render_template("projects.html", projects=project_rows)

    @app.route("/projects/<int:project_id>/scan", methods=["POST"])
    @login_required
    def trigger_scan(project_id: int):
        user_id = int(session["user_id"])
        project = database.get_project_for_user(project_id, user_id)
        if project is None:
            abort(404)

        scan_id = _start_scan(
            project_id=int(project["id"]),
            user_id=user_id,
            storage_dir=str(project["storage_dir"]),
            project_name=str(project["name"]),
        )
        if app.config.get("ASYNC_SCAN_ENABLED", False):
            flash(f"Security scan #{scan_id} started for '{project['name']}'.", "info")
        else:
            flash(f"Security audit completed for '{project['name']}'.", "success")
        return redirect(url_for("scan_results", scan_id=scan_id))

    @app.route("/projects/<int:project_id>/delete", methods=["POST"])
    @login_required
    def delete_project(project_id: int):
        user_id = int(session["user_id"])
        deleted = database.delete_project_for_user(project_id, user_id)
        if deleted is None:
            abort(404)

        safe_delete_project_dir(str(deleted["storage_dir"]), app.config["UPLOAD_FOLDER"])
        database.log_audit_event(
            event_type="project.delete",
            detail=f"Deleted project '{deleted['name']}' (ID {project_id})",
            user_id=user_id,
            ip_address=get_client_ip(),
        )
        flash(f"Project '{deleted['name']}' and its audit history have been permanently deleted.", "info")
        return redirect(url_for("projects"))

    @app.route("/api/scans/<int:scan_id>/status")
    @login_required
    def scan_status_api(scan_id: int):
        """Real-time JSON status endpoint polled by the scan progress bar."""
        user_id = int(session["user_id"])
        scan = database.get_scan_for_user(scan_id, user_id)
        if scan is None:
            abort(404)
        return jsonify(
            {
                "scan_id": int(scan["id"]),
                "status": scan["status"],
                "progress_pct": int(scan["progress_pct"] or 0),
                "current_stage": scan["current_stage"] or "",
                "coverage_pct": int(scan["coverage_pct"] or 0),
                "security_score": int(scan["security_score"] or 0),
                "total_findings": int(scan["total_findings"] or 0),
                "error_message": scan["error_message"] or "",
            }
        )

    @app.route("/scans/<int:scan_id>")
    @login_required
    def scan_results(scan_id: int):
        user_id = int(session["user_id"])
        scan = database.get_scan_for_user(scan_id, user_id)
        if scan is None:
            abort(404)

        severity = sanitize_text_field(request.args.get("severity", ""), 32)
        category = sanitize_text_field(request.args.get("category", ""), 100)
        scanner = sanitize_text_field(request.args.get("scanner", ""), 64)
        status_filter = sanitize_text_field(request.args.get("status", ""), 40)
        search = sanitize_text_field(request.args.get("q", ""), 120)

        if severity and severity not in SEVERITY_ORDER:
            severity = ""
        if category and category not in CANONICAL_CATEGORIES:
            category = ""
        if status_filter and status_filter not in database.ALLOWED_FINDING_STATUSES:
            status_filter = ""

        findings = database.list_findings_for_scan(
            scan_id=scan_id,
            user_id=user_id,
            severity=severity,
            category=category,
            scanner=scanner,
            status=status_filter,
            search=search,
        )
        all_findings = database.list_findings_for_scan(scan_id=scan_id, user_id=user_id)
        scanner_options = sorted({str(r["scanner"]) for r in all_findings})

        try:
            tools_summary = json.loads(scan["tools_summary_json"] or "{}")
        except json.JSONDecodeError:
            tools_summary = {}

        try:
            scoring_details = json.loads(scan["scoring_details_json"] or "{}")
        except json.JSONDecodeError:
            scoring_details = {}

        return render_template(
            "results.html",
            scan=scan,
            findings=findings,
            total_unfiltered=len(all_findings),
            tools_summary=tools_summary,
            scoring_details=scoring_details,
            categories=CANONICAL_CATEGORIES,
            scanner_options=scanner_options,
            status_options=database.ALLOWED_FINDING_STATUSES,
            filters={
                "severity": severity,
                "category": category,
                "scanner": scanner,
                "status": status_filter,
                "q": search,
            },
            severity_weights=SEVERITY_WEIGHTS,
        )

    @app.route("/scans/<int:scan_id>/export.json")
    @login_required
    def export_scan_json(scan_id: int):
        user_id = int(session["user_id"])
        scan = database.get_scan_for_user(scan_id, user_id)
        if scan is None:
            abort(404)
        findings = database.list_findings_for_scan(scan_id=scan_id, user_id=user_id)
        payload = {
            "scan_id": int(scan["id"]),
            "project_name": scan["project_name"],
            "language": scan["project_language"],
            "completed_at": scan["completed_at"],
            "coverage_pct": int(scan["coverage_pct"] or 0),
            "security_score": int(scan["security_score"]),
            "risk_rating": scan["risk_rating"],
            "score_disclaimer": SCORE_DISCLAIMER,
            "duplicate_count_merged": int(scan["duplicate_count"] or 0),
            "severity_breakdown": {
                "Critical": int(scan["critical_count"]),
                "High": int(scan["high_count"]),
                "Medium": int(scan["medium_count"]),
                "Low": int(scan["low_count"]),
                "Informational": int(scan["info_count"]),
            },
            "tools_summary": json.loads(scan["tools_summary_json"] or "{}"),
            "scoring_details": json.loads(scan["scoring_details_json"] or "{}"),
            "findings": [dict(r) for r in findings],
        }
        response = jsonify(payload)
        response.headers["Content-Disposition"] = f'attachment; filename="sentinelaudit-scan-{scan_id}.json"'
        return response

    @app.route("/compare")
    @login_required
    def compare_scans():
        """Compare any two scans belonging to the signed-in user."""
        user_id = int(session["user_id"])
        scans = database.list_scans_for_user(user_id, limit=100)
        completed_scans = [s for s in scans if s["status"] in ("completed", "partial")]

        base_id_raw = request.args.get("base", "").strip()
        target_id_raw = request.args.get("target", "").strip()

        base_id: int | None = int(base_id_raw) if base_id_raw.isdigit() else None
        target_id: int | None = int(target_id_raw) if target_id_raw.isdigit() else None

        # Pre-select the two most recent completed scans for convenience
        if (base_id is None or target_id is None) and len(completed_scans) >= 2:
            if target_id is None:
                target_id = int(completed_scans[0]["id"])
            if base_id is None:
                base_id = int(completed_scans[1]["id"])

        comparison = None
        if base_id is not None and target_id is not None:
            comparison = database.compare_scans_for_user(base_id, target_id, user_id)
            if comparison is None:
                abort(404)

        return render_template(
            "compare.html",
            scans=completed_scans,
            base_id=base_id,
            target_id=target_id,
            comparison=comparison,
        )

    @app.route("/findings/<int:finding_id>")
    @login_required
    def vulnerability_detail(finding_id: int):
        user_id = int(session["user_id"])
        finding = database.get_finding_for_user(finding_id, user_id)
        if finding is None:
            abort(404)

        # Build structured snippet lines with affected-line highlight flag
        snippet_lines: list[dict[str, Any]] = []
        raw_snippet = str(finding["code_snippet"] or "")
        target_line = int(finding["line_number"] or 0)
        for line in raw_snippet.splitlines():
            line_num: int | None = None
            code_part = line
            if ":" in line:
                left, right = line.split(":", 1)
                if left.strip().isdigit():
                    line_num = int(left.strip())
                    code_part = right[1:] if right.startswith(" ") else right
            is_hit = line_num is not None and target_line > 0 and line_num == target_line
            snippet_lines.append({"num": line_num, "code": code_part, "is_vuln": is_hit})

        # Fallback: highlight single line if no line-number prefixes were present
        if snippet_lines and target_line > 0 and not any(item["is_vuln"] for item in snippet_lines):
            if len(snippet_lines) == 1:
                snippet_lines[0]["is_vuln"] = True
                snippet_lines[0]["num"] = target_line

        diff_example = CATEGORY_DIFF_EXAMPLES.get(
            str(finding["category"]),
            CATEGORY_DIFF_EXAMPLES["Improper Input Validation"],
        )
        history_rows = database.get_finding_status_history(
            int(finding["project_id"]), str(finding["fingerprint"] or ""), user_id
        )

        return render_template(
            "vulnerability_detail.html",
            finding=finding,
            snippet_lines=snippet_lines,
            diff_example=diff_example,
            triage_choices=database.USER_TRIAGE_CHOICES,
            status_history=history_rows,
        )

    @app.route("/findings/<int:finding_id>/status", methods=["POST"])
    @login_required
    def update_finding_status(finding_id: int):
        user_id = int(session["user_id"])
        requested = sanitize_text_field(request.form.get("status", ""), 40)
        note = sanitize_text_field(request.form.get("triage_note", ""), 500)

        ok, result = database.update_finding_status_for_user(finding_id, user_id, requested, note)
        if not ok:
            if result == "Finding not found.":
                abort(404)
            flash(result, "danger")
            return redirect(url_for("vulnerability_detail", finding_id=finding_id))

        database.log_audit_event(
            event_type="finding.triage",
            detail=f"Finding #{finding_id} updated to '{result}'",
            user_id=user_id,
            ip_address=get_client_ip(),
        )
        if result == "Pending Verification":
            flash(
                "Finding marked 'Pending Verification'. Run a rescan after applying the fix "
                "so SentinelAudit can verify the vulnerability is resolved.",
                "info",
            )
        else:
            flash(f"Vulnerability status updated to '{result}'.", "success")
        return redirect(url_for("vulnerability_detail", finding_id=finding_id))

    @app.route("/history")
    @login_required
    def history():
        user_id = int(session["user_id"])
        scans = database.list_scans_for_user(user_id, limit=200)
        return render_template("history.html", scans=scans)

    @app.route("/recommendations")
    @login_required
    def recommendations():
        return render_template(
            "recommendations.html",
            recommendations=RECOMMENDATIONS_CATALOG,
            limitations=STATIC_ANALYSIS_LIMITATIONS,
            manual_checklist=MANUAL_REVIEW_CHECKLIST,
            severity_weights=SEVERITY_WEIGHTS,
            category_multipliers=CATEGORY_RISK_MULTIPLIERS,
        )

    @app.route("/reports")
    @login_required
    def reports():
        user_id = int(session["user_id"])
        scans = database.list_scans_for_user(user_id, limit=100)
        scanner_health = get_scanner_health(app.config)
        try:
            import reportlab  # noqa: F401
            pdf_engine = "ReportLab"
        except ImportError:
            pdf_engine = "Built-in PDF 1.4 Engine"
        return render_template(
            "reports.html",
            scans=scans,
            scanner_health=scanner_health,
            pdf_engine=pdf_engine,
        )

    @app.route("/reports/<int:scan_id>/download")
    @login_required
    def download_report(scan_id: int):
        user_id = int(session["user_id"])
        scan = database.get_scan_for_user(scan_id, user_id)
        if scan is None:
            abort(404)
        if scan["status"] == "running":
            flash("Scan is still running. Please wait until it finishes before downloading the PDF report.", "warning")
            return redirect(url_for("scan_results", scan_id=scan_id))

        findings = [dict(r) for r in database.list_findings_for_scan(scan_id=scan_id, user_id=user_id)]
        try:
            tools_summary = json.loads(scan["tools_summary_json"] or "{}")
        except json.JSONDecodeError:
            tools_summary = {}

        report_root = Path(app.config["REPORT_FOLDER"]).resolve()
        filename = f"sentinelaudit_report_user{user_id}_scan{scan_id}.pdf"
        output_path = (report_root / filename).resolve()
        if not output_path.is_relative_to(report_root):
            abort(403)

        engine = generate_pdf_report(dict(scan), findings, tools_summary, str(output_path))
        database.log_audit_event(
            event_type="report.download",
            detail=f"Downloaded PDF report for scan #{scan_id} ({engine})",
            user_id=user_id,
            ip_address=get_client_ip(),
        )
        safe_download_name = f"SentinelAudit_Report_Scan_{scan_id}.pdf"
        return send_file(
            output_path,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=safe_download_name,
        )

    @app.route("/health")
    def health():
        return jsonify({"status": "ok", "service": app.config["APP_NAME"]})

    # ------------------------------------------------------------------
    # Custom Error Pages
    # ------------------------------------------------------------------
    @app.errorhandler(400)
    def err_400(exc):  # type: ignore[no-untyped-def]
        return render_template("errors/400.html", message=getattr(exc, "description", "Bad request.")), 400

    @app.errorhandler(403)
    def err_403(_exc):  # type: ignore[no-untyped-def]
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def err_404(_exc):  # type: ignore[no-untyped-def]
        return render_template("errors/404.html"), 404

    @app.errorhandler(413)
    def err_413(_exc):  # type: ignore[no-untyped-def]
        max_mb = app.config["MAX_CONTENT_LENGTH"] // (1024 * 1024)
        return render_template("errors/413.html", max_mb=max_mb), 413

    @app.errorhandler(500)
    def err_500(_exc):  # type: ignore[no-untyped-def]
        return render_template("errors/500.html"), 500

    return app


app = create_app()


if __name__ == "__main__":
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host=host, port=port, debug=debug)
