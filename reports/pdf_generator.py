"""Professional PDF security audit report generator.

Uses ReportLab when installed for rich PDF layout, and automatically falls back
to a self-contained, standards-compliant pure-Python PDF 1.4 generator with
vector charts, colored headers, multi-page pagination, and structured tables
so PDF report downloads always work cleanly on Parrot OS even offline.
"""

from __future__ import annotations

import textwrap
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scanner.categorizer import (
    MANUAL_REVIEW_CHECKLIST,
    RECOMMENDATIONS_CATALOG,
    SCORE_DISCLAIMER,
    SEVERITY_ORDER,
    STATIC_ANALYSIS_LIMITATIONS,
)

# Color palettes (RGB 0..1)
_NAVY = (0.04, 0.08, 0.16)
_SLATE = (0.12, 0.17, 0.27)
_TEAL = (0.06, 0.72, 0.84)
_LIGHT_BG = (0.95, 0.97, 0.99)
_BORDER = (0.80, 0.84, 0.90)
_TEXT_DARK = (0.10, 0.13, 0.20)
_TEXT_MUTED = (0.38, 0.44, 0.54)
_WHITE = (1.0, 1.0, 1.0)

_SEV_RGB = {
    "Critical": (0.86, 0.15, 0.25),
    "High": (0.92, 0.35, 0.05),
    "Medium": (0.85, 0.56, 0.02),
    "Low": (0.09, 0.52, 0.78),
    "Informational": (0.39, 0.45, 0.55),
}


def _safe_ascii(text: str) -> str:
    """Transliterate common Unicode punctuation to WinAnsi/Latin-1 safe PDF text."""
    if not text:
        return ""
    replacements = {
        "\u2014": "-",
        "\u2013": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "*",
        "\u2026": "...",
        "\u00a0": " ",
        "\r": "",
    }
    out = str(text)
    for src, dst in replacements.items():
        out = out.replace(src, dst)
    return out.encode("latin-1", errors="replace").decode("latin-1")


def _pdf_escape(text: str) -> str:
    cleaned = _safe_ascii(text).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    return cleaned


def _build_conclusion(score: int, risk_rating: str, severity_counts: dict[str, int]) -> str:
    crit = severity_counts.get("Critical", 0)
    high = severity_counts.get("High", 0)
    if crit > 0:
        return (
            f"AUDIT CONCLUSION ({risk_rating}, Score {score}/100): IMMEDIATE REMEDIATION REQUIRED. "
            f"The audit identified {crit} Critical and {high} High severity issue(s) that present "
            "severe exploitation risk. Resolve Critical findings prior to production deployment "
            "and perform targeted manual security review."
        )
    if high > 0:
        return (
            f"AUDIT CONCLUSION ({risk_rating}, Score {score}/100): REMEDIATION RECOMMENDED. "
            f"No Critical issues were detected by the automated analyzers, but {high} High severity "
            "finding(s) should be remediated promptly. Pair fixes with regression and manual testing."
        )
    if score >= 90:
        return (
            f"AUDIT CONCLUSION ({risk_rating}, Score {score}/100): GOOD AUTOMATED POSTURE. "
            "Automated scanners detected minimal risk. Remember that static analysis cannot guarantee "
            "the absence of all vulnerabilities; complete manual code and architecture review before release."
        )
    return (
        f"AUDIT CONCLUSION ({risk_rating}, Score {score}/100): MODERATE HARDENING NEEDED. "
        "Address the Medium and Low findings listed in this report and complete the manual review "
        "checklist to strengthen overall application security."
    )


def _generate_with_pure_pdf(
    scan: dict[str, Any],
    findings: list[dict[str, Any]],
    tools_summary: dict[str, Any],
    output_path: str,
) -> None:
    """Build a crisp, multi-page, standards-compliant PDF 1.4 binary without external libs."""
    page_w, page_h = 612.0, 792.0  # US Letter
    margin_l, margin_r = 42.0, 42.0
    content_w = page_w - margin_l - margin_r
    top_y = page_h - 46.0
    bottom_y = 50.0

    pages: list[list[str]] = []
    cmds: list[str] = []
    y = top_y

    def rgb_fill(c: tuple[float, float, float]) -> str:
        return f"{c[0]:.3f} {c[1]:.3f} {c[2]:.3f} rg"

    def rgb_stroke(c: tuple[float, float, float]) -> str:
        return f"{c[0]:.3f} {c[1]:.3f} {c[2]:.3f} RG"

    def rect(x: float, ry: float, w: float, h: float, fill: tuple[float, float, float] | None = None, stroke: tuple[float, float, float] | None = None, lw: float = 0.6) -> None:
        if fill:
            cmds.append(rgb_fill(fill))
        if stroke:
            cmds.append(f"{lw:.2f} w {rgb_stroke(stroke)}")
        op = "B" if (fill and stroke) else ("f" if fill else "S")
        cmds.append(f"{x:.1f} {ry:.1f} {w:.1f} {h:.1f} re {op}")

    def text_at(x: float, ty: float, value: str, size: float = 9.5, font: str = "F1", color: tuple[float, float, float] = _TEXT_DARK) -> None:
        cmds.append(f"BT /{font} {size:.1f} Tf {rgb_fill(color)} {x:.1f} {ty:.1f} Td ({_pdf_escape(value)}) Tj ET")

    def line(x1: float, y1: float, x2: float, y2: float, color: tuple[float, float, float] = _BORDER, lw: float = 0.6) -> None:
        cmds.append(f"{lw:.2f} w {rgb_stroke(color)} {x1:.1f} {y1:.1f} m {x2:.1f} {y2:.1f} l S")

    def new_page(header_banner: bool = False) -> None:
        nonlocal cmds, y
        if cmds:
            pages.append(cmds)
        cmds = []
        y = top_y
        if not header_banner:
            # Running compact header bar on subsequent pages
            rect(0, page_h - 32, page_w, 32, fill=_NAVY)
            text_at(margin_l, page_h - 20, "SentinelAudit  |  Automated Code Security Audit Report", size=8.5, font="F2", color=_WHITE)
            text_at(page_w - margin_r - 160, page_h - 20, f"Project: {str(scan.get('project_name', ''))[:26]}", size=8.0, font="F1", color=(0.75, 0.85, 0.95))
            y = page_h - 54

    def ensure_space(needed: float) -> None:
        if y - needed < bottom_y:
            new_page(header_banner=False)

    def section_heading(title: str, min_follow: float = 34) -> None:
        nonlocal y
        ensure_space(min_follow)
        y -= 10
        rect(margin_l, y - 3, 4, 15, fill=_TEAL)
        text_at(margin_l + 10, y + 1, title, size=12.0, font="F2", color=_NAVY)
        y -= 10
        line(margin_l, y, page_w - margin_r, y, color=_BORDER, lw=0.8)
        y -= 14

    def write_wrapped(value: str, x: float = margin_l, width_chars: int = 96, size: float = 8.8, leading: float = 11.8, font: str = "F1", color: tuple[float, float, float] = _TEXT_DARK) -> None:
        nonlocal y
        for para in str(value or "").splitlines() or [""]:
            wrapped = textwrap.wrap(_safe_ascii(para), width=width_chars, break_long_words=True) or [""]
            for ln in wrapped:
                ensure_space(leading + 4)
                text_at(x, y, ln, size=size, font=font, color=color)
                y -= leading

    # ----- Page 1 Cover Banner -----
    new_page(header_banner=True)
    rect(0, page_h - 132, page_w, 132, fill=_NAVY)
    rect(0, page_h - 136, page_w, 4, fill=_TEAL)
    text_at(margin_l, page_h - 42, "SENTINELAUDIT SECURITY REPORT", size=9.0, font="F2", color=_TEAL)
    text_at(margin_l, page_h - 68, "Automated Code Security Audit", size=21.0, font="F2", color=_WHITE)
    text_at(margin_l, page_h - 90, "& Vulnerability Detection Summary", size=14.0, font="F1", color=(0.82, 0.88, 0.96))
    audit_date = str(scan.get("completed_at") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    text_at(margin_l, page_h - 116, f"Generated: {audit_date}   |   Scan ID: #{scan.get('id', 'N/A')}   |   Engine: Built-in PDF 1.4", size=8.2, font="F1", color=(0.68, 0.78, 0.88))

    # Score badge on banner right
    score = int(scan.get("security_score", 0))
    risk_rating = str(scan.get("risk_rating", "Unknown"))
    badge_color = (0.08, 0.65, 0.45) if score >= 85 else ((0.85, 0.56, 0.02) if score >= 55 else (0.86, 0.15, 0.25))
    rect(page_w - margin_r - 118, page_h - 114, 118, 80, fill=_SLATE, stroke=_TEAL, lw=1.0)
    text_at(page_w - margin_r - 96, page_h - 52, "SECURITY SCORE", size=7.2, font="F2", color=(0.75, 0.84, 0.94))
    text_at(page_w - margin_r - 86, page_h - 82, f"{score}/100", size=20.0, font="F2", color=badge_color)
    text_at(page_w - margin_r - 96, page_h - 102, risk_rating.upper()[:18], size=7.5, font="F2", color=_WHITE)

    y = page_h - 158

    # ----- Section 1-3: Project Information -----
    section_heading("1. Project Information & Audit Metadata")
    rect(margin_l, y - 66, content_w, 72, fill=_LIGHT_BG, stroke=_BORDER, lw=0.7)
    info_left = [
        ("Project Name:", str(scan.get("project_name", "Unnamed Project"))[:42]),
        ("Programming Language:", str(scan.get("project_language", "Python"))),
        ("Source Artifact:", str(scan.get("original_filename", "uploaded"))[:40]),
        ("Files Analyzed:", str(scan.get("file_count", 0))),
    ]
    info_right = [
        ("Audit Date (UTC):", audit_date),
        ("Scan Duration:", f"{scan.get('duration_ms', 0)} ms"),
        ("Total Vulnerabilities:", str(scan.get("total_findings", len(findings)))),
        ("SHA-256 Digest:", str(scan.get("sha256_digest", "n/a"))[:24] + "..."),
    ]
    row_y = y - 6
    for lbl, val in info_left:
        text_at(margin_l + 12, row_y, lbl, size=8.3, font="F2", color=_TEXT_MUTED)
        text_at(margin_l + 114, row_y, val, size=8.5, font="F1", color=_TEXT_DARK)
        row_y -= 16
    row_y = y - 6
    for lbl, val in info_right:
        text_at(margin_l + 278, row_y, lbl, size=8.3, font="F2", color=_TEXT_MUTED)
        text_at(margin_l + 378, row_y, val, size=8.5, font="F1", color=_TEXT_DARK)
        row_y -= 16
    y -= 86

    # ----- Section 4: Tools Used -----
    section_heading("2. Security Analysis Tools & Execution Status")
    for tool_name, info in tools_summary.items():
        ensure_space(28)
        st = str(info.get("status", "unknown")).upper()
        st_color = (0.06, 0.56, 0.38) if st == "EXECUTED" else ((0.76, 0.45, 0.04) if st in ("NOT_INSTALLED", "SKIPPED") else (0.78, 0.16, 0.22))
        rect(margin_l, y - 16, content_w, 22, fill=_WHITE, stroke=_BORDER, lw=0.5)
        rect(margin_l + 6, y - 11, 74, 12, fill=st_color)
        text_at(margin_l + 11, y - 8, st[:13], size=6.6, font="F2", color=_WHITE)
        text_at(margin_l + 88, y - 8, f"{tool_name} ({info.get('finding_count', 0)}, {info.get('duration_ms', 0)} ms)", size=8.0, font="F2", color=_TEXT_DARK)
        raw_msg = str(info.get("message", "")).replace("is not installed in the current environment. Install it with:", "missing -")
        raw_msg = raw_msg.replace("is not installed (install with:", "missing (")
        msg = raw_msg[:64] + ("..." if len(raw_msg) > 64 else "")
        text_at(margin_l + 266, y - 8, msg, size=7.1, font="F1", color=_TEXT_MUTED)
        y -= 26

    # ----- Section 5-6: Severity Breakdown & Vector Bar Chart -----
    section_heading("3. Vulnerability Severity Breakdown & Scoring")
    severity_counts = {
        "Critical": int(scan.get("critical_count", 0)),
        "High": int(scan.get("high_count", 0)),
        "Medium": int(scan.get("medium_count", 0)),
        "Low": int(scan.get("low_count", 0)),
        "Informational": int(scan.get("info_count", 0)),
    }
    max_cnt = max(severity_counts.values()) or 1
    bar_max_w = 290.0

    for sev in SEVERITY_ORDER:
        cnt = severity_counts[sev]
        ensure_space(22)
        col = _SEV_RGB[sev]
        text_at(margin_l + 4, y - 2, sev, size=8.5, font="F2", color=_TEXT_DARK)
        rect(margin_l + 96, y - 6, bar_max_w, 12, fill=_LIGHT_BG, stroke=_BORDER, lw=0.4)
        if cnt > 0:
            fill_w = max(8.0, (cnt / max_cnt) * bar_max_w)
            rect(margin_l + 96, y - 6, fill_w, 12, fill=col)
        text_at(margin_l + 96 + bar_max_w + 12, y - 2, f"{cnt} finding(s)", size=8.4, font="F2", color=col if cnt else _TEXT_MUTED)
        y -= 20

    y -= 6
    write_wrapped(
        f"Coverage: {scan.get('coverage_pct', 100)}% of applicable scanners executed. "
        "Methodology: 100 baseline minus severity weight x category risk multiplier (capped per tier). "
        f"Disclaimer: {SCORE_DISCLAIMER}",
        size=7.4,
        leading=10.2,
        color=_TEXT_MUTED,
    )

    # ----- Section 7-8: Detailed Findings -----
    section_heading(f"4. Detailed Vulnerability Findings ({len(findings)})", min_follow=235 if findings else 60)
    if not findings:
        write_wrapped("No vulnerabilities were detected by the executed analyzers for this scan.", color=(0.06, 0.56, 0.38))
    else:
        for idx, item in enumerate(findings, start=1):
            sev = str(item.get("severity", "Low"))
            col = _SEV_RGB.get(sev, _TEXT_MUTED)
            # Reserve full card height so finding header/body/snippet stay together cleanly
            ensure_space(195 if item.get("code_snippet") else 145)
            # Finding card header strip
            rect(margin_l, y - 16, content_w, 20, fill=_SLATE)
            rect(margin_l, y - 16, 62, 20, fill=col)
            text_at(margin_l + 7, y - 9, sev.upper()[:10], size=7.2, font="F2", color=_WHITE)
            title_txt = f"#{idx}  {item.get('title', 'Finding')}"[:74]
            text_at(margin_l + 70, y - 9, title_txt, size=8.6, font="F2", color=_WHITE)
            y -= 28

            also_txt = f"  (+ {item['also_detected_by']})" if item.get("also_detected_by") else ""
            meta_line = (
                f"Category: {item.get('category', '')}   |   Status: {item.get('status', 'Open')}   |   "
                f"Scanner: {item.get('scanner', '')}{also_txt}   |   CWE: {item.get('cwe', '')}"
            )
            write_wrapped(meta_line, x=margin_l + 6, width_chars=102, size=7.6, leading=10.2, font="F2", color=_TEXT_MUTED)

            loc_line = f"Affected File: {item.get('file_path', 'unknown')}  (Line {item.get('line_number', 0)})"
            if item.get("package_name"):
                loc_line += f"   |   Package: {item['package_name']} {item.get('installed_version', '')} -> Fix: {item.get('fixed_version') or 'See advisory'}"
            write_wrapped(loc_line, x=margin_l + 6, width_chars=102, size=8.0, leading=10.8, font="F3", color=_NAVY)

            write_wrapped(f"Description: {item.get('description', '')}", x=margin_l + 6, width_chars=98, size=8.1, leading=10.8)
            write_wrapped(f"Impact: {item.get('impact', '')}", x=margin_l + 6, width_chars=98, size=8.0, leading=10.6, color=(0.35, 0.12, 0.15))
            write_wrapped(f"Remediation: {item.get('remediation', '')}", x=margin_l + 6, width_chars=98, size=8.0, leading=10.6, color=(0.05, 0.36, 0.25))

            snippet = str(item.get("code_snippet", "")).strip()
            if snippet:
                y -= 2
                snip_lines = snippet.splitlines()[:4]
                ensure_space(len(snip_lines) * 9.5 + 12)
                box_h = len(snip_lines) * 9.5 + 8
                rect(margin_l + 6, y - box_h + 6, content_w - 12, box_h, fill=_LIGHT_BG, stroke=_BORDER, lw=0.4)
                sy = y - 2
                for sl in snip_lines:
                    text_at(margin_l + 12, sy, sl[:94], size=7.1, font="F3", color=_SLATE)
                    sy -= 9.5
                y -= box_h + 2
            y -= 8

    # ----- Section 9-10: Recommendations & Limitations -----
    section_heading("5. Security Recommendations & Remediation Guidance")
    for rec in RECOMMENDATIONS_CATALOG:
        ensure_space(44)
        text_at(margin_l + 2, y, f"[{rec['priority'].upper()}] {rec['title']} ({rec['category']})", size=8.7, font="F2", color=_NAVY)
        y -= 11.5
        write_wrapped(rec["summary"], x=margin_l + 8, width_chars=96, size=8.0, leading=10.6, color=_TEXT_DARK)
        write_wrapped(f"Recommended pattern: {rec['good_example'].replace(chr(10), ' ; ')}", x=margin_l + 8, width_chars=98, size=7.4, leading=9.8, font="F3", color=(0.05, 0.36, 0.25))
        y -= 5

    section_heading("6. Limitations of Static Analysis & Manual Review Checklist")
    for lim in STATIC_ANALYSIS_LIMITATIONS:
        ensure_space(30)
        text_at(margin_l + 2, y, f"* {lim['title']}", size=8.5, font="F2", color=_TEXT_DARK)
        y -= 11
        write_wrapped(lim["detail"], x=margin_l + 10, width_chars=95, size=7.9, leading=10.4, color=_TEXT_MUTED)
        y -= 3

    y -= 4
    text_at(margin_l + 2, y, "Recommended Manual Security Review Checklist:", size=8.8, font="F2", color=_NAVY)
    y -= 12
    for check_item in MANUAL_REVIEW_CHECKLIST:
        write_wrapped(f"[ ] {check_item}", x=margin_l + 8, width_chars=96, size=7.9, leading=10.5)

    # ----- Section 11: Conclusion -----
    section_heading("7. Final Audit Conclusion")
    conclusion = _build_conclusion(score, risk_rating, severity_counts)
    ensure_space(64)
    rect(margin_l, y - 48, content_w, 56, fill=_LIGHT_BG, stroke=badge_color, lw=1.2)
    y -= 8
    write_wrapped(conclusion, x=margin_l + 10, width_chars=90, size=8.6, leading=12.0, font="F2", color=_NAVY)
    y -= 18

    # Flush final page & stamp footers with total page count
    if cmds:
        pages.append(cmds)

    total_pages = len(pages)
    for page_idx, page_cmds in enumerate(pages, start=1):
        page_cmds.append(f"0.5 w {rgb_stroke(_BORDER)} {margin_l:.1f} 34.0 m {page_w - margin_r:.1f} 34.0 l S")
        page_cmds.append(
            f"BT /F1 7.4 Tf {rgb_fill(_TEXT_MUTED)} {margin_l:.1f} 22.0 Td "
            f"({_pdf_escape('Confidential - SentinelAudit Security Report | Automated SAST + Manual Review Recommended')}) Tj ET"
        )
        page_cmds.append(
            f"BT /F2 7.6 Tf {rgb_fill(_TEXT_MUTED)} {page_w - margin_r - 58:.1f} 22.0 Td "
            f"(Page {page_idx} of {total_pages}) Tj ET"
        )

    # Assemble PDF 1.4 objects
    objects: list[bytes] = []

    def add_obj(body: str | bytes) -> int:
        raw = body.encode("latin-1") if isinstance(body, str) else body
        objects.append(raw)
        return len(objects)

    catalog_id = add_obj("")  # placeholder 1
    pages_id = add_obj("")    # placeholder 2
    font_reg_id = add_obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    font_bold_id = add_obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
    font_mono_id = add_obj("<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")

    page_ids: list[int] = []
    for page_cmds in pages:
        stream_data = "\n".join(page_cmds).encode("latin-1", errors="replace")
        stream_id = add_obj(
            f"<< /Length {len(stream_data)} >>\nstream\n".encode("latin-1")
            + stream_data
            + b"\nendstream"
        )
        p_id = add_obj(
            f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 {font_reg_id} 0 R /F2 {font_bold_id} 0 R /F3 {font_mono_id} 0 R >> >> "
            f"/Contents {stream_id} 0 R >>"
        )
        page_ids.append(p_id)

    kids_str = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[catalog_id - 1] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("latin-1")
    objects[pages_id - 1] = f"<< /Type /Pages /Kids [ {kids_str} ] /Count {len(page_ids)} >>".encode("latin-1")

    pdf_buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj_num, obj_body in enumerate(objects, start=1):
        offsets.append(len(pdf_buf))
        pdf_buf.extend(f"{obj_num} 0 obj\n".encode("latin-1"))
        pdf_buf.extend(obj_body)
        pdf_buf.extend(b"\nendobj\n")

    xref_pos = len(pdf_buf)
    pdf_buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("latin-1"))
    pdf_buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        pdf_buf.extend(f"{off:010d} 00000 n \n".encode("latin-1"))

    pdf_buf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\n"
        f"startxref\n{xref_pos}\n%%EOF\n".encode("latin-1")
    )

    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(bytes(pdf_buf))


def _generate_with_reportlab(
    scan: dict[str, Any],
    findings: list[dict[str, Any]],
    tools_summary: dict[str, Any],
    output_path: str,
) -> None:
    """Build an executive PDF report using ReportLab (preferred when installed)."""
    from reportlab.graphics.charts.barcharts import HorizontalBarChart  # type: ignore
    from reportlab.graphics.shapes import Drawing  # type: ignore
    from reportlab.lib import colors  # type: ignore
    from reportlab.lib.pagesizes import LETTER  # type: ignore
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet  # type: ignore
    from reportlab.lib.units import inch  # type: ignore
    from reportlab.platypus import (  # type: ignore
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )
    from xml.sax.saxutils import escape as xml_escape

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        output_path,
        pagesize=LETTER,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.65 * inch,
        title=f"SentinelAudit Report - {scan.get('project_name', 'Project')}",
    )

    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("H1", parent=styles["Heading1"], fontSize=18, textColor=colors.white, spaceAfter=4)
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=12.5, textColor=colors.HexColor("#0a1429"), spaceBefore=14, spaceAfter=6)
    body = ParagraphStyle("Body", parent=styles["Normal"], fontSize=8.8, leading=12, textColor=colors.HexColor("#1e293b"))
    mono = ParagraphStyle("Mono", parent=styles["Code"], fontSize=7.4, leading=10, backColor=colors.HexColor("#f1f5f9"), borderPadding=4)

    story: list[Any] = []
    score = int(scan.get("security_score", 0))
    risk_rating = str(scan.get("risk_rating", "Unknown"))
    audit_date = str(scan.get("completed_at") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))

    banner = Table(
        [
            [
                Paragraph("<b>SENTINELAUDIT</b><br/>Automated Code Security Audit Report", h1),
                Paragraph(f"<b>{score}/100</b><br/>{xml_escape(risk_rating)}", ParagraphStyle("Score", parent=body, textColor=colors.HexColor("#22d3ee"), fontSize=14, alignment=2)),
            ]
        ],
        colWidths=[5.6 * inch, 1.7 * inch],
    )
    banner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0a1429")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 14),
                ("RIGHTPADDING", (0, 0), (-1, -1), 14),
                ("TOPPADDING", (0, 0), (-1, -1), 14),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 14),
                ("LINEBELOW", (0, 0), (-1, -1), 3, colors.HexColor("#06b6d4")),
            ]
        )
    )
    story.append(banner)
    story.append(Spacer(1, 14))

    story.append(Paragraph("1. Project Information", h2))
    meta_rows = [
        ["Project Name", str(scan.get("project_name", "")), "Audit Date (UTC)", audit_date],
        ["Language", str(scan.get("project_language", "Python")), "Scan ID", f"#{scan.get('id', 'N/A')}"],
        ["Source Artifact", str(scan.get("original_filename", "")), "Total Findings", str(scan.get("total_findings", len(findings)))],
        ["Files Analyzed", str(scan.get("file_count", 0)), "Duration", f"{scan.get('duration_ms', 0)} ms"],
    ]
    meta_tbl = Table(meta_rows, colWidths=[1.35 * inch, 2.35 * inch, 1.35 * inch, 2.25 * inch])
    meta_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.2),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(meta_tbl)

    story.append(Paragraph("2. Tools Used", h2))
    tool_rows = [["Tool", "Status", "Findings", "Details"]]
    for name, info in tools_summary.items():
        tool_rows.append([name, str(info.get("status", "")).upper(), str(info.get("finding_count", 0)), str(info.get("message", ""))])
    t_tbl = Table(tool_rows, colWidths=[1.5 * inch, 1.1 * inch, 0.7 * inch, 4.0 * inch])
    t_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 7.8),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("PADDING", (0, 0), (-1, -1), 5),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(t_tbl)

    story.append(Paragraph("3. Vulnerability Severity Breakdown", h2))
    sev_counts = {
        "Critical": int(scan.get("critical_count", 0)),
        "High": int(scan.get("high_count", 0)),
        "Medium": int(scan.get("medium_count", 0)),
        "Low": int(scan.get("low_count", 0)),
        "Informational": int(scan.get("info_count", 0)),
    }
    drawing = Drawing(460, 125)
    chart = HorizontalBarChart()
    chart.x = 85
    chart.y = 18
    chart.width = 340
    chart.height = 90
    chart.data = [[sev_counts[s] for s in reversed(SEVERITY_ORDER)]]
    chart.categoryAxis.categoryNames = list(reversed(SEVERITY_ORDER))
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueStep = max(1, (max(sev_counts.values()) + 3) // 4)
    chart.bars[0].fillColor = colors.HexColor("#06b6d4")
    drawing.add(chart)
    story.append(drawing)

    story.append(Paragraph(f"4. Detailed Vulnerability Findings ({len(findings)})", h2))
    if not findings:
        story.append(Paragraph("No vulnerabilities were detected in this scan.", body))
    for idx, f in enumerate(findings, start=1):
        block = [
            [Paragraph(f"<b>#{idx} [{xml_escape(str(f.get('severity', '')))}] {xml_escape(str(f.get('title', '')))}</b>", body)],
            [Paragraph(
                f"<b>Category:</b> {xml_escape(str(f.get('category', '')))} | "
                f"<b>Scanner:</b> {xml_escape(str(f.get('scanner', '')))} | "
                f"<b>CWE:</b> {xml_escape(str(f.get('cwe', '')))}<br/>"
                f"<b>File:</b> {xml_escape(str(f.get('file_path', '')))} (Line {int(f.get('line_number', 0))})<br/>"
                f"<b>Description:</b> {xml_escape(str(f.get('description', '')))}<br/>"
                f"<b>Impact:</b> {xml_escape(str(f.get('impact', '')))}<br/>"
                f"<b>Remediation:</b> {xml_escape(str(f.get('remediation', '')))}",
                body,
            )],
        ]
        if f.get("code_snippet"):
            block.append([Paragraph(xml_escape(str(f["code_snippet"])).replace("\n", "<br/>"), mono)])
        ft = Table(block, colWidths=[7.3 * inch])
        ft.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(ft)
        story.append(Spacer(1, 8))

    story.append(Paragraph("5. Security Recommendations", h2))
    for rec in RECOMMENDATIONS_CATALOG:
        story.append(Paragraph(f"<b>[{xml_escape(rec['priority'])}] {xml_escape(rec['title'])}:</b> {xml_escape(rec['summary'])}", body))
        story.append(Spacer(1, 3))

    story.append(Paragraph("6. Static Analysis Limitations & Manual Review", h2))
    for lim in STATIC_ANALYSIS_LIMITATIONS:
        story.append(Paragraph(f"<b>* {xml_escape(lim['title'])}:</b> {xml_escape(lim['detail'])}", body))
    for chk in MANUAL_REVIEW_CHECKLIST:
        story.append(Paragraph(f"[ ] {xml_escape(chk)}", body))

    story.append(Paragraph("7. Final Audit Conclusion", h2))
    story.append(Paragraph(xml_escape(_build_conclusion(score, risk_rating, sev_counts)), body))
    story.append(Spacer(1, 6))
    story.append(Paragraph(f"<i>Note (Coverage {scan.get('coverage_pct', 100)}%): {xml_escape(SCORE_DISCLAIMER)}</i>", body))

    def _footer(canvas: Any, doc_obj: Any) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(0.6 * inch, 0.35 * inch, "SentinelAudit Security Report - Static Analysis + Manual Review Recommended")
        canvas.drawRightString(LETTER[0] - 0.6 * inch, 0.35 * inch, f"Page {doc_obj.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)


def generate_pdf_report(
    scan: dict[str, Any],
    findings: list[dict[str, Any]],
    tools_summary: dict[str, Any],
    output_path: str,
) -> str:
    """Generate a PDF security audit report at ``output_path`` and return engine name."""
    try:
        import reportlab  # noqa: F401
        _generate_with_reportlab(scan, findings, tools_summary, output_path)
        return "ReportLab"
    except ImportError:
        _generate_with_pure_pdf(scan, findings, tools_summary, output_path)
        return "Built-in PDF 1.4 Engine"
