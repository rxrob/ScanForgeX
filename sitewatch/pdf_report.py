from __future__ import annotations

import base64
import binascii
import html
import io
import re
import textwrap
from datetime import datetime
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    HRFlowable,
    Image,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)


_HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_DATA_URL_RE = re.compile(r"^data:image/(png|jpe?g|gif);base64,(.+)$", re.IGNORECASE)


def _safe_hex(value: Any):
    """Return a reportlab Color from a #RRGGBB string, or None if invalid."""
    if not value:
        return None
    s = str(value).strip()
    if not _HEX_COLOR_RE.match(s):
        return None
    try:
        return colors.HexColor(s)
    except Exception:  # noqa: BLE001 — defensive: don't break PDF render on bad data
        return None


def _decode_logo_flowable(data_url: Any, max_height: float = 0.9 * inch):
    """Decode a base64 data URL to a reportlab Image, or return None on failure.

    Failures are intentionally silent — the PDF must still render even if the
    tenant uploaded a malformed logo.
    """
    if not data_url:
        return None
    m = _DATA_URL_RE.match(str(data_url).strip())
    if not m:
        return None
    try:
        raw = base64.b64decode(m.group(2), validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        img = Image(io.BytesIO(raw))
    except Exception:  # noqa: BLE001
        return None
    # Constrain height; preserve aspect.
    iw, ih = float(img.imageWidth or 1), float(img.imageHeight or 1)
    if ih > max_height:
        scale = max_height / ih
        img.drawHeight = ih * scale
        img.drawWidth = iw * scale
    img.hAlign = "CENTER"
    return img

PAGE_W, PAGE_H = letter
MARGIN = 0.75 * inch

BRAND_DARK = colors.HexColor("#1a1a1a")
BRAND_ACCENT = colors.HexColor("#b45309")
BRAND_LIGHT_BG = colors.HexColor("#f5f0e8")
BRAND_WHITE = colors.white

SEV_COLORS = {
    "critical": colors.HexColor("#dc2626"),
    "high": colors.HexColor("#ea580c"),
    "medium": colors.HexColor("#d97706"),
    "low": colors.HexColor("#2563eb"),
    "info": colors.HexColor("#6b7280"),
}

SEV_LABELS = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Informational",
}

SEV_ORDER = ["critical", "high", "medium", "low", "info"]

SCORE_LABELS = {
    90: "Strong Security Posture",
    75: "Minor Concerns",
    55: "Needs Attention",
    35: "Significant Risk",
    0: "High Risk",
}

HOW_TO_FIX = {
    "transport.insecure_http": "Configure your web server to redirect all HTTP requests to HTTPS. In Nginx, add 'return 301 https://$host$request_uri;' to the port 80 server block.",
    "transport.hsts_missing": "Add the header 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to all HTTPS responses.",
    "headers.csp_missing": "Implement a Content-Security-Policy header. Start with a report-only policy to avoid breaking functionality, then enforce once validated.",
    "headers.hsts_missing": "Add the Strict-Transport-Security header with at least max-age=31536000 to enforce HTTPS connections.",
    "headers.x_content_type_missing": "Add the header 'X-Content-Type-Options: nosniff' to prevent MIME-type sniffing attacks.",
    "headers.x_frame_options_missing": "Add the header 'X-Frame-Options: DENY' or 'SAMEORIGIN' to prevent clickjacking attacks.",
    "headers.referrer_policy_missing": "Add the header 'Referrer-Policy: strict-origin-when-cross-origin' to control information leakage.",
    "headers.permissions_policy_missing": "Add a Permissions-Policy header to restrict browser feature access (camera, microphone, geolocation, etc.).",
}

PDF_COMPLIANCE: dict[str, dict[str, list[str]]] = {
    "transport.insecure_http": {
        "owasp": ["A02:2021"],
        "soc2": ["CC6.1", "CC6.7"],
        "hipaa": ["§164.312(e)(1)"],
    },
    "transport.no_https_redirect": {
        "owasp": ["A02:2021"],
        "soc2": ["CC6.7"],
        "hipaa": ["§164.312(e)(1)"],
    },
    "tls.certificate_expired": {
        "owasp": ["A02:2021"],
        "soc2": ["CC6.1", "CC7.1"],
        "hipaa": ["§164.312(e)(1)"],
    },
    "tls.certificate_expiring_soon": {
        "owasp": ["A02:2021"],
        "soc2": ["CC7.1"],
        "hipaa": ["§164.312(e)(1)"],
    },
    "tls.certificate_invalid": {
        "owasp": ["A02:2021"],
        "soc2": ["CC6.1"],
        "hipaa": ["§164.312(e)(1)"],
    },
    "tls.no_certificate": {
        "owasp": ["A02:2021"],
        "soc2": ["CC6.1", "CC6.7"],
        "hipaa": ["§164.312(e)(1)"],
    },
    "header.missing_hsts": {
        "owasp": ["A02:2021", "A05:2021"],
        "soc2": ["CC6.7"],
        "hipaa": ["§164.312(e)(1)"],
    },
    "header.missing_csp": {
        "owasp": ["A03:2021", "A05:2021"],
        "soc2": ["CC6.1"],
        "hipaa": [],
    },
    "header.missing_xfo": {
        "owasp": ["A05:2021"],
        "soc2": ["CC6.1"],
        "hipaa": [],
    },
    "header.missing_xcto": {
        "owasp": ["A05:2021"],
        "soc2": [],
        "hipaa": [],
    },
    "header.missing_referrer_policy": {
        "owasp": ["A05:2021"],
        "soc2": ["CC6.5"],
        "hipaa": ["§164.312(a)(1)"],
    },
    "cookie.missing_secure": {
        "owasp": ["A02:2021", "A07:2021"],
        "soc2": ["CC6.1"],
        "hipaa": ["§164.312(d)"],
    },
    "cookie.missing_httponly": {
        "owasp": ["A03:2021", "A07:2021"],
        "soc2": ["CC6.1"],
        "hipaa": ["§164.312(d)"],
    },
    "cookie.missing_samesite": {
        "owasp": ["A01:2021"],
        "soc2": ["CC6.1"],
        "hipaa": [],
    },
    "content.mixed_content_active": {
        "owasp": ["A02:2021", "A08:2021"],
        "soc2": ["CC6.7"],
        "hipaa": ["§164.312(e)(1)"],
    },
    "content.directory_listing": {
        "owasp": ["A01:2021", "A05:2021"],
        "soc2": ["CC6.5"],
        "hipaa": ["§164.312(a)(1)"],
    },
    "form.password_over_http": {
        "owasp": ["A02:2021", "A07:2021"],
        "soc2": ["CC6.1", "CC6.7"],
        "hipaa": ["§164.312(d)", "§164.312(e)(1)"],
    },
    "form.password_get_method": {
        "owasp": ["A04:2021", "A07:2021"],
        "soc2": ["CC6.1"],
        "hipaa": ["§164.312(d)"],
    },
    "content.mixed_content_passive": {
        "owasp": ["A02:2021"],
        "soc2": [],
        "hipaa": [],
    },
    "metadata.missing_security_txt": {
        "owasp": [],
        "soc2": ["CC2.3"],
        "hipaa": [],
    },
}


def _compliance_line(rule_id: str) -> str:
    comp = PDF_COMPLIANCE.get(rule_id)
    if not comp:
        return ""
    parts: list[str] = []
    if comp.get("owasp"):
        parts.append("OWASP " + ", ".join(comp["owasp"]))
    if comp.get("soc2"):
        parts.append("SOC2 " + ", ".join(comp["soc2"]))
    if comp.get("hipaa"):
        parts.append("HIPAA " + ", ".join(comp["hipaa"]))
    return " · ".join(parts) if parts else ""


def _score_label(score: int) -> str:
    for threshold in sorted(SCORE_LABELS.keys(), reverse=True):
        if score >= threshold:
            return SCORE_LABELS[threshold]
    return "High Risk"


def _fmt_date(val: str | None) -> str:
    if not val:
        return "N/A"
    try:
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
        return dt.strftime("%B %d, %Y at %H:%M UTC")
    except Exception:
        return str(val)


def _short_date(val: str | None) -> str:
    if not val:
        return "N/A"
    try:
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
        return dt.strftime("%b %d, %Y")
    except Exception:
        return str(val)


def _esc(text: str) -> str:
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


_SCORE_RULES: dict[str, dict] = {
    "transport.insecure_http":        {"cat": "tls",         "deduct": 40},
    "transport.no_https_redirect":    {"cat": "tls",         "deduct": 25},
    "tls.no_certificate":             {"cat": "tls",         "deduct": 50},
    "tls.certificate_expired":        {"cat": "tls",         "deduct": 45},
    "tls.certificate_invalid":        {"cat": "tls",         "deduct": 40},
    "tls.certificate_expiring_soon":  {"cat": "tls",         "deduct": 15},
    "header.missing_hsts":            {"cat": "headers",     "deduct": 20},
    "header.missing_csp":             {"cat": "headers",     "deduct": 20},
    "header.missing_xfo":             {"cat": "headers",     "deduct": 12},
    "header.missing_xcto":            {"cat": "headers",     "deduct": 10},
    "header.missing_referrer_policy": {"cat": "headers",     "deduct": 5},
    "header.missing_permissions_policy": {"cat": "headers",  "deduct": 4},
    "info.server_banner":             {"cat": "headers",     "deduct": 5},
    "info.powered_by_banner":         {"cat": "headers",     "deduct": 4},
    "form.password_over_http":        {"cat": "auth",        "deduct": 40},
    "form.password_get_method":       {"cat": "auth",        "deduct": 15},
    "cookie.missing_secure":          {"cat": "auth",        "deduct": 25},
    "cookie.missing_httponly":        {"cat": "auth",        "deduct": 15},
    "cookie.missing_samesite":        {"cat": "auth",        "deduct": 10},
    "content.directory_listing":      {"cat": "application", "deduct": 25},
    "content.mixed_content_active":   {"cat": "application", "deduct": 20},
    "content.mixed_content_passive":  {"cat": "application", "deduct": 10},
    "content.http_reference":         {"cat": "application", "deduct": 4},
    "metadata.missing_security_txt":  {"cat": "application", "deduct": 3},
}

_SEV_FALLBACK = {"critical": 28, "high": 15, "medium": 8, "low": 3, "info": 2}
_SEV_CAP = {"critical": 50, "high": 32, "medium": 20, "low": 8, "info": 6}


def _compute_score(findings: list[dict], summary: dict, scan: dict) -> dict:
    cat_deduct_totals: dict[str, int] = {"tls": 0, "headers": 0, "auth": 0, "application": 0}
    ext_caps: dict[str, dict[str, int]] = {
        "tls": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "application": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
    }

    for f in findings:
        rule = str(f.get("rule_id", ""))
        sev = str(f.get("severity", "info"))

        if rule in _SCORE_RULES:
            r = _SCORE_RULES[rule]
            cat_deduct_totals[r["cat"]] = cat_deduct_totals.get(r["cat"], 0) + r["deduct"]
        elif rule.startswith("testssl."):
            deduct = _SEV_FALLBACK.get(sev, 5)
            cap = _SEV_CAP.get(sev, 15)
            used = ext_caps["tls"].get(sev, 0)
            if used < cap:
                actual = min(deduct, cap - used)
                ext_caps["tls"][sev] = used + actual
                cat_deduct_totals["tls"] += actual
        elif rule.startswith("nuclei.") or rule.startswith("zap."):
            deduct = _SEV_FALLBACK.get(sev, 5)
            cap = _SEV_CAP.get(sev, 15)
            used = ext_caps["application"].get(sev, 0)
            if used < cap:
                actual = min(deduct, cap - used)
                ext_caps["application"][sev] = used + actual
                cat_deduct_totals["application"] += actual

    cat_scores = {}
    for cat in ["tls", "headers", "auth", "application"]:
        cat_scores[cat] = max(0, round(100 - cat_deduct_totals.get(cat, 0)))

    sh_score = 100
    report = scan.get("report", {})
    tool_outputs = report.get("tool_outputs", [])
    if str(scan.get("status", "")) == "failed":
        sh_score -= 40
    error_count = 0
    for a in tool_outputs:
        if isinstance(a, dict) and a.get("artifact_type") == "scan-log":
            meta = a.get("metadata") or {}
            if isinstance(meta, dict):
                error_count += int(meta.get("error_count", 0))
    if error_count > 0:
        sh_score -= min(20, error_count * 8)
    pages = scan.get("pages", [])
    coverage_art = None
    for a in tool_outputs:
        if isinstance(a, dict) and a.get("artifact_type") == "coverage":
            coverage_art = a
            break
    cov_meta = (coverage_art.get("metadata") or {}) if coverage_art else {}
    pages_scanned = cov_meta.get("pages_scanned") or len(pages) or 0
    coverage_pct = cov_meta.get("coverage_percent", 0)
    if pages_scanned == 0:
        sh_score -= 20
    elif pages_scanned == 1:
        sh_score -= 8
    if 0 < coverage_pct < 30:
        sh_score -= 15
    elif 0 < coverage_pct < 60:
        sh_score -= 8
    sh_score = max(0, round(sh_score))
    cat_scores["scan_health"] = sh_score

    weights = {"tls": 0.25, "headers": 0.20, "auth": 0.15, "application": 0.25, "scan_health": 0.15}
    overall = sum(cat_scores[c] * weights[c] for c in weights) / sum(weights.values())
    overall = round(overall)

    cats = {}
    for c in ["tls", "headers", "auth", "application", "scan_health"]:
        cats[c] = {"score": cat_scores[c], "weight": int(weights[c] * 100), "items": []}

    return {
        "overall": overall,
        "label": _score_label(overall),
        "categories": cats,
    }


def _build_exec_summary(findings: list[dict], summary: dict, comparison: dict, score: dict) -> str:
    sev = summary.get("severity_counts", {})
    total = summary.get("confirmed_count", 0)
    crit = sev.get("critical", 0)
    high = sev.get("high", 0)
    medium = sev.get("medium", 0)

    parts = []
    if total == 0:
        parts.append("No security findings were identified during this assessment.")
        # Step 7: even on a clean assessment, surface drift since the last
        # scan if present (e.g. a new admin surface appeared without a
        # corresponding finding) so the executive summary doesn't go silent.
    else:
        parts.append(f"This assessment identified {total} security finding{'s' if total != 1 else ''}.")
        breakdown = []
        if crit:
            breakdown.append(f"{crit} critical")
        if high:
            breakdown.append(f"{high} high")
        if medium:
            breakdown.append(f"{medium} medium")
        if breakdown:
            parts.append(f"Severity breakdown: {', '.join(breakdown)}.")

    comp_status = comparison.get("status", "baseline_required")
    if comp_status == "comparable":
        insights = comparison.get("change_insights", {})
        insight_bullets = insights.get("bullets", [])
        risk_label = insights.get("risk_trend_label", "")
        if insight_bullets:
            for bullet in insight_bullets:
                parts.append(f"{bullet}.")
        elif not comparison.get("new_count") and not comparison.get("resolved_count"):
            parts.append("No changes from the previous assessment baseline.")
        if risk_label:
            parts.append(risk_label + ".")

        # Step 7: mirror the "since last scan" enrichments from
        # generate_scan_security_statement so PDF + dashboard stay aligned.
        score_delta = comparison.get("score_delta")
        cur_score = comparison.get("current_score")
        prev_score = comparison.get("previous_score")
        if (
            isinstance(score_delta, int)
            and score_delta != 0
            and isinstance(cur_score, int)
            and isinstance(prev_score, int)
        ):
            parts.append(f"Security score: {prev_score} → {cur_score} ({score_delta:+d}).")

        identity_drift = comparison.get("identity_drift") or {}
        added = identity_drift.get("added_surfaces") or []
        elevated = [s for s in added if s.get("bucket") in ("admin", "control", "dashboard")]
        if elevated:
            first = elevated[0].get("bucket", "admin").replace("_", " ")
            if len(elevated) == 1:
                parts.append(f"A new {first} surface was discovered since the previous scan.")
            else:
                parts.append(
                    f"{len(elevated)} new admin/control surfaces were discovered "
                    f"since the previous scan."
                )

    parts.append(f"Overall security score: {score['overall']}/100 ({score['label']}).")
    return " ".join(parts)


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "cover_title": ParagraphStyle(
            "cover_title", parent=base["Title"],
            fontSize=28, leading=34, textColor=BRAND_DARK,
            alignment=TA_LEFT, spaceAfter=6,
        ),
        "cover_subtitle": ParagraphStyle(
            "cover_subtitle", parent=base["Normal"],
            fontSize=14, leading=18, textColor=BRAND_ACCENT,
            alignment=TA_LEFT, spaceAfter=4,
        ),
        "cover_meta": ParagraphStyle(
            "cover_meta", parent=base["Normal"],
            fontSize=10, leading=14, textColor=colors.HexColor("#555555"),
            alignment=TA_LEFT,
        ),
        "h1": ParagraphStyle(
            "h1", parent=base["Heading1"],
            fontSize=18, leading=22, textColor=BRAND_DARK,
            spaceBefore=16, spaceAfter=8,
        ),
        "h2": ParagraphStyle(
            "h2", parent=base["Heading2"],
            fontSize=14, leading=17, textColor=BRAND_DARK,
            spaceBefore=12, spaceAfter=6,
        ),
        "h3": ParagraphStyle(
            "h3", parent=base["Heading3"],
            fontSize=11, leading=14, textColor=BRAND_DARK,
            spaceBefore=8, spaceAfter=4,
        ),
        "body": ParagraphStyle(
            "body", parent=base["Normal"],
            fontSize=9.5, leading=13, textColor=BRAND_DARK,
        ),
        "body_sm": ParagraphStyle(
            "body_sm", parent=base["Normal"],
            fontSize=8.5, leading=11, textColor=colors.HexColor("#444444"),
        ),
        "muted": ParagraphStyle(
            "muted", parent=base["Normal"],
            fontSize=8.5, leading=11, textColor=colors.HexColor("#888888"),
        ),
        "score_big": ParagraphStyle(
            "score_big", parent=base["Normal"],
            fontSize=36, leading=40, textColor=BRAND_ACCENT,
            alignment=TA_CENTER,
        ),
        "score_label": ParagraphStyle(
            "score_label", parent=base["Normal"],
            fontSize=11, leading=14, textColor=BRAND_DARK,
            alignment=TA_CENTER,
        ),
        "footer": ParagraphStyle(
            "footer", parent=base["Normal"],
            fontSize=7.5, leading=9, textColor=colors.HexColor("#999999"),
            alignment=TA_CENTER,
        ),
        "sev_badge": ParagraphStyle(
            "sev_badge", parent=base["Normal"],
            fontSize=8, leading=10, textColor=BRAND_WHITE,
            alignment=TA_CENTER,
        ),
        "cell": ParagraphStyle(
            "cell", parent=base["Normal"],
            fontSize=9, leading=12, textColor=BRAND_DARK,
        ),
        "cell_sm": ParagraphStyle(
            "cell_sm", parent=base["Normal"],
            fontSize=8, leading=10, textColor=colors.HexColor("#555555"),
        ),
    }


CLIENT_STATUS_LABELS = {
    "open": "Identified",
    "in_progress": "Being addressed",
    "fixed": "Fix submitted for verification",
    "verified": "Verified complete",
    "false_positive": "Reviewed — no action required",
}


def generate_pdf(scan_detail: dict[str, Any], client_mode: bool = False) -> bytes:
    buf = io.BytesIO()
    sty = _styles()

    report = scan_detail.get("report", {})
    summary = report.get("summary", {})
    metadata = report.get("metadata", {})
    findings = report.get("findings", [])
    comparison = report.get("comparison", {})
    branding = scan_detail.get("branding", {})

    company = branding.get("company_name") or "SiteWatch"
    report_title = branding.get("report_title") or "Security Assessment Report"
    client_name = branding.get("client_name") or ""

    # White-label overrides. Fall back to the default brand palette when the
    # branding fields are blank or invalid. Only the cover separator and
    # footer color are themed per-tenant; typography styles stay constant so
    # an arbitrary color cannot break the layout.
    accent = _safe_hex(branding.get("accent_color")) or BRAND_ACCENT
    logo_image = _decode_logo_flowable(branding.get("logo_data_url"))
    footer_text = (branding.get("footer_text") or "").strip()
    target = metadata.get("target") or scan_detail.get("target") or ""
    scan_id = scan_detail.get("id", "")
    completed_at = metadata.get("completed_at") or scan_detail.get("completed_at")

    score_data = _compute_score(findings, summary, scan_detail)
    exec_summary = _build_exec_summary(findings, summary, comparison, score_data)

    content_frame = Frame(MARGIN, MARGIN, PAGE_W - 2 * MARGIN, PAGE_H - 2 * MARGIN, id="content")
    cover_frame = Frame(MARGIN, MARGIN, PAGE_W - 2 * MARGIN, PAGE_H - 2 * MARGIN, id="cover")

    def _footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#999999"))
        line = footer_text or f"{company} — Confidential"
        canvas.drawCentredString(PAGE_W / 2, 0.5 * inch, f"{line} — Page {doc.page}")
        canvas.restoreState()

    def _cover_bg(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(BRAND_LIGHT_BG)
        canvas.rect(0, 0, PAGE_W, PAGE_H, fill=1, stroke=0)
        canvas.setStrokeColor(accent)
        canvas.setLineWidth(3)
        canvas.line(MARGIN, PAGE_H - 1.5 * inch, PAGE_W - MARGIN, PAGE_H - 1.5 * inch)
        canvas.restoreState()

    doc = BaseDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=MARGIN,
        rightMargin=MARGIN,
        topMargin=MARGIN,
        bottomMargin=MARGIN,
    )
    doc.addPageTemplates([
        PageTemplate(id="cover", frames=[cover_frame], onPage=_cover_bg),
        PageTemplate(id="content", frames=[content_frame], onPage=_footer),
    ])

    story: list[Any] = []

    if logo_image is not None:
        story.append(Spacer(1, 1.2 * inch))
        story.append(logo_image)
        story.append(Spacer(1, 0.4 * inch))
    else:
        story.append(Spacer(1, 2 * inch))
    story.append(Paragraph(_esc(report_title), sty["cover_title"]))
    story.append(Spacer(1, 6))
    if client_name:
        story.append(Paragraph(f"Prepared for: {_esc(client_name)}", sty["cover_subtitle"]))
    story.append(Paragraph(f"Prepared by: {_esc(company)}", sty["cover_subtitle"]))
    story.append(Spacer(1, 24))
    story.append(HRFlowable(width="60%", thickness=1, color=BRAND_ACCENT, spaceAfter=12))
    cover_meta_lines = [
        f"Target: {_esc(target)}",
        f"Assessment Date: {_esc(_fmt_date(completed_at))}",
        f"Scan ID: {_esc(str(scan_id))}",
        f"Scanner: {_esc(str(metadata.get('scanner', '')))} ({_esc(str(metadata.get('mode', 'quick')))} mode)",
    ]
    for line in cover_meta_lines:
        story.append(Paragraph(line, sty["cover_meta"]))
        story.append(Spacer(1, 2))

    story.append(Spacer(1, 36))
    story.append(Paragraph("CONFIDENTIAL", ParagraphStyle(
        "conf", parent=sty["cover_meta"], fontSize=9, textColor=colors.HexColor("#b45309"),
        alignment=TA_LEFT,
    )))
    story.append(Paragraph(
        "This document contains sensitive security assessment results. "
        "Distribution should be limited to authorized personnel only.",
        sty["cover_meta"],
    ))

    story.append(NextPageTemplate("content"))
    story.append(PageBreak())

    story.append(Paragraph("Executive Summary", sty["h1"]))
    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#cccccc"), spaceAfter=8))

    from sitewatch.db import Database as _Db
    scan_sev = summary.get("severity_counts", {})
    scan_total = summary.get("confirmed_count", 0) + summary.get("informational_count", 0)
    security_statement = _Db.generate_scan_security_statement(scan_sev, scan_total, comparison)
    stmt_crit = scan_sev.get("critical", 0)
    stmt_high = scan_sev.get("high", 0)
    stmt_color = (
        colors.HexColor("#7f1d1d") if stmt_crit > 0
        else colors.HexColor("#7c2d12") if stmt_high > 0
        else colors.HexColor("#78350f") if scan_sev.get("medium", 0) > 0
        else colors.HexColor("#065f46")
    )
    stmt_bg = (
        colors.HexColor("#fef2f2") if stmt_crit > 0
        else colors.HexColor("#fff7ed") if stmt_high > 0
        else colors.HexColor("#fffbeb") if scan_sev.get("medium", 0) > 0
        else colors.HexColor("#f0fdf4")
    )
    stmt_style = ParagraphStyle(
        "stmt", parent=sty["body"], fontSize=10, leading=14,
        textColor=stmt_color, fontName="Helvetica-Bold",
        spaceBefore=2, spaceAfter=8,
    )
    stmt_tbl = Table(
        [[Paragraph(_esc(security_statement), stmt_style)]],
        colWidths=[PAGE_W - 2 * MARGIN],
    )
    stmt_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), stmt_bg),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("ROUNDEDCORNERS", [6, 6, 6, 6]),
    ]))
    story.append(stmt_tbl)
    story.append(Spacer(1, 8))

    scan_status = str(scan_detail.get("status") or "")
    tool_outputs = report.get("tool_outputs", []) or []
    err_details_art = None
    for _a in tool_outputs:
        if isinstance(_a, dict) and _a.get("artifact_type") == "error-details":
            err_details_art = _a
            break
    if scan_status in ("partial_complete", "failed", "skipped") or err_details_art:
        cov_title = "Coverage Note"
        if scan_status == "partial_complete":
            cov_intro = (
                f"This assessment completed with partial coverage. "
                f"{int(scan_detail.get('partial_error_count') or 0)} scanner step(s) did not finish successfully. "
                f"Findings shown reflect only what was successfully collected; absence of a finding in a "
                f"specific area is not proof that the area is clean."
            )
            cov_bg = colors.HexColor("#fffbeb")
            cov_color = colors.HexColor("#78350f")
        elif scan_status == "failed":
            cov_intro = (
                "This assessment did not complete. Findings (if any) below should be considered "
                "incomplete and the scan should be re-run before drawing conclusions."
            )
            cov_bg = colors.HexColor("#fef2f2")
            cov_color = colors.HexColor("#7f1d1d")
        elif scan_status == "skipped":
            cov_intro = (
                "This assessment was skipped because a prerequisite was not satisfied. "
                "No coverage was achieved."
            )
            cov_bg = colors.HexColor("#f3f4f6")
            cov_color = colors.HexColor("#374151")
        else:
            cov_intro = "One or more scanner steps reported errors during execution."
            cov_bg = colors.HexColor("#fffbeb")
            cov_color = colors.HexColor("#78350f")
        err_summary_text = str(scan_detail.get("error_summary") or "").strip()
        cov_lines = [cov_intro]
        if err_summary_text:
            cov_lines.append(f"Summary: {err_summary_text}")
        if err_details_art:
            ed_meta = err_details_art.get("metadata") or {}
            samples = ed_meta.get("samples") or ed_meta.get("errors") or []
            if isinstance(samples, list) and samples:
                shown = samples[:3]
                cov_lines.append("Examples of steps that did not complete:")
                for s in shown:
                    if isinstance(s, dict):
                        msg = str(s.get("message") or s.get("error") or s)[:180]
                    else:
                        msg = str(s)[:180]
                    cov_lines.append(f"• {msg}")
        cov_style = ParagraphStyle(
            "cov", parent=sty["body"], fontSize=9, leading=12,
            textColor=cov_color, spaceBefore=2, spaceAfter=4,
        )
        cov_title_style = ParagraphStyle(
            "cov_title", parent=sty["body"], fontSize=10, leading=13,
            textColor=cov_color, fontName="Helvetica-Bold", spaceAfter=4,
        )
        cov_body = [Paragraph(_esc(cov_title), cov_title_style)]
        for line in cov_lines:
            cov_body.append(Paragraph(_esc(line), cov_style))
        cov_tbl = Table([[cov_body]], colWidths=[PAGE_W - 2 * MARGIN])
        cov_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), cov_bg),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("LEFTPADDING", (0, 0), (-1, -1), 12),
            ("RIGHTPADDING", (0, 0), (-1, -1), 12),
            ("ROUNDEDCORNERS", [6, 6, 6, 6]),
        ]))
        story.append(cov_tbl)
        story.append(Spacer(1, 10))

    for para_text in textwrap.wrap(exec_summary, width=120):
        story.append(Paragraph(_esc(para_text), sty["body"]))
    story.append(Spacer(1, 12))

    rem_counts = {"open": 0, "in_progress": 0, "fixed": 0, "verified": 0, "false_positive": 0}
    stale_count = 0
    for f in findings:
        rs = str(f.get("remediation_status") or "open")
        if rs in rem_counts:
            rem_counts[rs] += 1
        if f.get("is_stale"):
            stale_count += 1
    rem_total = sum(rem_counts.values())
    if rem_total > 0:
        if client_mode:
            story.append(Paragraph("Remediation Overview", sty["h2"]))
            c_header = ["Identified", "Being Addressed", "Pending Verification", "Complete", "No Action Required"]
        else:
            story.append(Paragraph("Remediation Status", sty["h2"]))
            c_header = ["Open", "In Progress", "Fixed", "Verified", "False Positive"]
        rem_vals = [str(rem_counts["open"]), str(rem_counts["in_progress"]),
                    str(rem_counts["fixed"]), str(rem_counts["verified"]),
                    str(rem_counts["false_positive"])]
        rem_tbl = Table(
            [c_header, rem_vals],
            colWidths=[(PAGE_W - 2 * MARGIN) / 5] * 5,
        )
        rem_style_cmds = [
            ("BACKGROUND", (0, 0), (-1, 0), BRAND_DARK),
            ("TEXTCOLOR", (0, 0), (-1, 0), BRAND_WHITE),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, 0), 8),
            ("FONTSIZE", (0, 1), (-1, 1), 10),
            ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#cccccc")),
            ("ROUNDEDCORNERS", [4, 4, 4, 4]),
        ]
        if rem_counts["open"] > 0:
            rem_style_cmds.append(("TEXTCOLOR", (0, 1), (0, 1), colors.HexColor("#dc2626")))
        if rem_counts["in_progress"] > 0:
            rem_style_cmds.append(("TEXTCOLOR", (1, 1), (1, 1), colors.HexColor("#2563eb")))
        if rem_counts["fixed"] > 0:
            rem_style_cmds.append(("TEXTCOLOR", (2, 1), (2, 1), colors.HexColor("#16a34a")))
        if rem_counts["verified"] > 0:
            rem_style_cmds.append(("TEXTCOLOR", (3, 1), (3, 1), colors.HexColor("#059669")))
        rem_tbl.setStyle(TableStyle(rem_style_cmds))
        story.append(rem_tbl)
        if stale_count > 0 and not client_mode:
            story.append(Spacer(1, 4))
            story.append(Paragraph(
                f'<font color="#d97706"><b>Aging Risk:</b> {stale_count} finding(s) are overdue for remediation based on severity thresholds.</font>',
                sty["body_sm"],
            ))
        story.append(Spacer(1, 16))

    story.append(Paragraph("Security Score", sty["h1"]))
    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#cccccc"), spaceAfter=8))

    score_val = score_data["overall"]
    score_color = (
        colors.HexColor("#16a34a") if score_val >= 80
        else colors.HexColor("#d97706") if score_val >= 55
        else colors.HexColor("#dc2626")
    )

    score_table_data = [[
        Paragraph(f'<font color="#{score_color.hexval()[2:]}">{score_val}</font><font size="14" color="#888888"> / 100</font>', sty["score_big"]),
        Paragraph(score_data["label"], sty["score_label"]),
    ]]
    score_tbl = Table(score_table_data, colWidths=[2 * inch, 4 * inch])
    score_tbl.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("ALIGN", (0, 0), (0, 0), "CENTER"),
        ("ALIGN", (1, 0), (1, 0), "LEFT"),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("BACKGROUND", (0, 0), (-1, -1), BRAND_LIGHT_BG),
        ("ROUNDEDCORNERS", [6, 6, 6, 6]),
    ]))
    story.append(score_tbl)
    story.append(Spacer(1, 12))

    cat_labels = {
        "tls": "TLS / SSL",
        "headers": "HTTP Headers",
        "auth": "Authentication",
        "application": "Application",
        "scan_health": "Scan Health",
    }
    cat_data = [["Category", "Score", "Weight", "Status"]]
    for cat_key in ["tls", "headers", "auth", "application", "scan_health"]:
        cat = score_data["categories"][cat_key]
        s = cat["score"]
        status = "Excellent" if s >= 90 else "Good" if s >= 75 else "Fair" if s >= 55 else "Poor"
        cat_data.append([
            Paragraph(cat_labels[cat_key], sty["cell"]),
            Paragraph(str(s), sty["cell"]),
            Paragraph(f"{cat['weight']}%", sty["cell"]),
            Paragraph(status, sty["cell"]),
        ])

    cat_tbl = Table(cat_data, colWidths=[2.5 * inch, 1.2 * inch, 1.2 * inch, 1.5 * inch])
    cat_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), BRAND_DARK),
        ("TEXTCOLOR", (0, 0), (-1, 0), BRAND_WHITE),
        ("FONTSIZE", (0, 0), (-1, 0), 9),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 1), (-1, -1), 9),
        ("ALIGN", (1, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [BRAND_WHITE, BRAND_LIGHT_BG]),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(cat_tbl)
    story.append(Spacer(1, 12))

    sev_counts = summary.get("severity_counts", {})
    if any(sev_counts.get(s, 0) for s in SEV_ORDER):
        story.append(Paragraph("Severity Distribution", sty["h2"]))
        sev_data = [["Severity", "Count"]]
        for s in SEV_ORDER:
            c = sev_counts.get(s, 0)
            if c > 0:
                sev_data.append([Paragraph(SEV_LABELS.get(s, s), sty["cell"]), Paragraph(str(c), sty["cell"])])
        sev_tbl = Table(sev_data, colWidths=[3 * inch, 2 * inch])
        sev_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), BRAND_DARK),
            ("TEXTCOLOR", (0, 0), (-1, 0), BRAND_WHITE),
            ("FONTSIZE", (0, 0), (-1, 0), 9),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [BRAND_WHITE, BRAND_LIGHT_BG]),
            ("ALIGN", (1, 0), (1, -1), "CENTER"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ]))
        story.append(sev_tbl)
        story.append(Spacer(1, 12))

    if comparison.get("status") == "comparable":
        story.append(Paragraph("What Changed", sty["h2"]))

        insights = comparison.get("change_insights", {})
        risk_label = insights.get("risk_trend_label", "")
        risk_trend = insights.get("risk_trend", "stable")
        insight_bullets = insights.get("bullets", [])

        trend_color = (
            colors.HexColor("#b71c1c") if risk_trend == "increased"
            else colors.HexColor("#00695c") if risk_trend == "decreased"
            else colors.HexColor("#e65100") if risk_trend == "mixed"
            else colors.HexColor("#666666")
        )
        if risk_label:
            trend_style = ParagraphStyle(
                "trend", parent=sty["body"], fontSize=10, leading=14,
                textColor=trend_color, fontName="Helvetica-Bold", spaceAfter=4,
            )
            story.append(Paragraph(risk_label, trend_style))

        if insight_bullets:
            for bullet in insight_bullets:
                story.append(Paragraph(f"• {bullet}", sty["body"]))
            story.append(Spacer(1, 6))

        new_count = comparison.get("new_count", 0)
        recurring_count = comparison.get("recurring_count", 0)
        resolved_count = comparison.get("resolved_count", 0)
        sev_change_count = comparison.get("severity_change_count", 0)
        prev_scan = comparison.get("previous_scan", {})
        prev_label = f"Scan #{prev_scan.get('id', '?')}" if prev_scan else "previous scan"

        comp_data = [
            ["Classification", "Count", "Indicator"],
            ["New issues", str(new_count), "Requires attention" if new_count else "-"],
            ["Persistent issues", str(recurring_count), "Unchanged" if recurring_count and sev_change_count == 0 else f"{sev_change_count} severity changed" if sev_change_count else "-"],
            ["Resolved issues", str(resolved_count), "Confirmed fixed" if resolved_count else "-"],
            ["Severity changes", str(sev_change_count), f"{insights.get('escalated_count', 0)} escalated, {insights.get('downgraded_count', 0)} downgraded" if sev_change_count else "-"],
        ]

        row_colors = [
            BRAND_WHITE,
            colors.HexColor("#fef2f2") if new_count else BRAND_WHITE,
            colors.HexColor("#fff7ed") if recurring_count else BRAND_LIGHT_BG,
            colors.HexColor("#f0fdf4") if resolved_count else BRAND_WHITE,
            colors.HexColor("#f5f3ff") if sev_change_count else BRAND_LIGHT_BG,
        ]

        comp_tbl = Table(comp_data, colWidths=[2 * inch, 1 * inch, 2.5 * inch])
        tbl_styles = [
            ("BACKGROUND", (0, 0), (-1, 0), BRAND_DARK),
            ("TEXTCOLOR", (0, 0), (-1, 0), BRAND_WHITE),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
            ("ALIGN", (1, 0), (1, -1), "CENTER"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ]
        for i, bg in enumerate(row_colors[1:], start=1):
            tbl_styles.append(("BACKGROUND", (0, i), (-1, i), bg))
        comp_tbl.setStyle(TableStyle(tbl_styles))
        story.append(comp_tbl)
        story.append(Spacer(1, 6))
        if prev_scan:
            story.append(Paragraph(
                f"<i>Compared against: {prev_label} ({prev_scan.get('completed_at', 'N/A')})</i>",
                ParagraphStyle("comp_ref", parent=sty["body"], fontSize=8, textColor=colors.HexColor("#888888")),
            ))
        story.append(Spacer(1, 6))

        sev_changes = comparison.get("severity_changes", [])
        if sev_changes:
            story.append(Paragraph("Severity Changes", sty["h3"]))
            sc_data = [["Finding", "Previous", "Current", "Direction"]]
            for sc in sev_changes[:15]:
                direction = str(sc.get("direction", ""))
                dir_display = direction.upper()
                sc_data.append([
                    str(sc.get("title", ""))[:60],
                    str(sc.get("previous_severity", "")).upper(),
                    str(sc.get("current_severity", "")).upper(),
                    dir_display,
                ])
            sc_tbl = Table(sc_data, colWidths=[2.5 * inch, 1 * inch, 1 * inch, 1 * inch])
            sc_styles = [
                ("BACKGROUND", (0, 0), (-1, 0), BRAND_DARK),
                ("TEXTCOLOR", (0, 0), (-1, 0), BRAND_WHITE),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
                ("ALIGN", (1, 0), (-1, -1), "CENTER"),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ]
            for ri in range(1, len(sc_data)):
                direction = sc_data[ri][3]
                if direction == "ESCALATED":
                    sc_styles.append(("BACKGROUND", (3, ri), (3, ri), colors.HexColor("#fef2f2")))
                    sc_styles.append(("TEXTCOLOR", (3, ri), (3, ri), colors.HexColor("#b71c1c")))
                elif direction == "DOWNGRADED":
                    sc_styles.append(("BACKGROUND", (3, ri), (3, ri), colors.HexColor("#f0fdf4")))
                    sc_styles.append(("TEXTCOLOR", (3, ri), (3, ri), colors.HexColor("#00695c")))
            sc_tbl.setStyle(TableStyle(sc_styles))
            story.append(sc_tbl)
            story.append(Spacer(1, 12))

    # Step 8 — Recommended Actions section. Goes after Executive Summary /
    # Remediation Overview and before Detailed Findings so a client-facing
    # reader sees the prioritised "what to do next" before drowning in the
    # full finding list.
    top_actions = report.get("top_actions") or []
    if top_actions:
        story.append(PageBreak())
        story.append(Paragraph("Recommended Actions", sty["h1"]))
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#cccccc"), spaceAfter=8))
        story.append(Paragraph(
            "These are the highest-impact items to address next, ranked by severity, "
            "identity-surface exposure, and how long they have been open.",
            sty["body"],
        ))
        story.append(Spacer(1, 8))
        ra_data = [["#", "Severity", "Action", "Why it matters"]]
        for idx, action in enumerate(top_actions[:5], start=1):
            ra_data.append([
                str(idx),
                str(action.get("severity", "")).upper(),
                Paragraph(
                    f"<b>{html.escape(str(action.get('title', '')))}</b><br/>"
                    f"{html.escape(str(action.get('recommended_action', '')))}",
                    sty["body"],
                ),
                Paragraph(
                    html.escape(str(action.get("business_impact", ""))),
                    sty["body"],
                ),
            ])
        ra_tbl = Table(ra_data, colWidths=[20, 50, 280, 150], repeatRows=1)
        ra_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cccccc")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(ra_tbl)
        story.append(Spacer(1, 12))

    if findings:
        story.append(PageBreak())
        story.append(Paragraph("Detailed Findings", sty["h1"]))
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#cccccc"), spaceAfter=8))

        grouped: dict[str, list[dict]] = {}
        for f in findings:
            sev = str(f.get("severity", "info"))
            grouped.setdefault(sev, []).append(f)

        for sev_key in SEV_ORDER:
            sev_findings = grouped.get(sev_key, [])
            if not sev_findings:
                continue

            sev_color = SEV_COLORS.get(sev_key, colors.HexColor("#888888"))
            story.append(Spacer(1, 8))
            sev_header_tbl = Table(
                [[Paragraph(
                    f'{SEV_LABELS.get(sev_key, sev_key)} ({len(sev_findings)})',
                    ParagraphStyle("sh", parent=sty["h2"], textColor=BRAND_WHITE, spaceBefore=0, spaceAfter=0),
                )]],
                colWidths=[PAGE_W - 2 * MARGIN],
            )
            sev_header_tbl.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), sev_color),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("ROUNDEDCORNERS", [4, 4, 0, 0]),
            ]))
            story.append(sev_header_tbl)

            for idx, f in enumerate(sev_findings):
                title = str(f.get("title", "Untitled"))
                description = str(f.get("description", ""))
                rule_id = str(f.get("rule_id", ""))
                evidence = f.get("evidence") or f.get("raw_evidence") or ""
                if isinstance(evidence, dict):
                    evidence = str(evidence.get("snippet") or evidence.get("value") or "")
                observation = str(f.get("observation_state", ""))
                remediation = str(f.get("remediation") or f.get("recommendation", ""))
                how_to_fix = HOW_TO_FIX.get(rule_id, "")

                bg = BRAND_LIGHT_BG if idx % 2 == 0 else BRAND_WHITE
                finding_rows: list[list] = []

                finding_rows.append([
                    Paragraph(f'<b>{_esc(title)}</b>', sty["cell"]),
                    Paragraph(_esc(rule_id) if not client_mode else "", sty["cell_sm"]),
                ])

                if description:
                    desc_wrapped = description[:500]
                    finding_rows.append([
                        Paragraph(_esc(desc_wrapped), sty["body_sm"]),
                        "",
                    ])

                if evidence and str(evidence).strip() and not client_mode:
                    ev_text = str(evidence).strip()[:300]
                    finding_rows.append([
                        Paragraph(f'<b>Evidence:</b> <font face="Courier" size="7.5">{_esc(ev_text)}</font>', sty["body_sm"]),
                        "",
                    ])

                fix_text = how_to_fix or remediation
                if fix_text:
                    finding_rows.append([
                        Paragraph(f'<b>Remediation:</b> {_esc(fix_text[:400])}', sty["body_sm"]),
                        "",
                    ])

                # AI-assisted remediation block (if present on the finding).
                ai_raw = f.get("ai_suggestion") or ""
                if ai_raw:
                    try:
                        import json as _json
                        ai_data = _json.loads(ai_raw)
                    except Exception:
                        ai_data = {"how_to_fix": ai_raw}
                    if isinstance(ai_data, dict):
                        ai_label = "Recommended Fix (AI-assisted)"
                        if f.get("ai_edited"):
                            ai_label += " — edited"
                        ai_what = str(ai_data.get("what_this_means") or "")[:600]
                        ai_how = str(ai_data.get("how_to_fix") or "")[:1200]
                        ai_ex = str(ai_data.get("example") or "")[:800]
                        if ai_what or ai_how or ai_ex:
                            finding_rows.append([
                                Paragraph(f'<b>{_esc(ai_label)}</b>', sty["body_sm"]),
                                "",
                            ])
                            if ai_what:
                                finding_rows.append([
                                    Paragraph(f'<i>What this means:</i> {_esc(ai_what)}', sty["body_sm"]),
                                    "",
                                ])
                            if ai_how:
                                finding_rows.append([
                                    Paragraph(f'<i>How to fix:</i> {_esc(ai_how)}', sty["body_sm"]),
                                    "",
                                ])
                            if ai_ex:
                                finding_rows.append([
                                    Paragraph(
                                        f'<i>Example:</i> <font face="Courier" size="7.5">{_esc(ai_ex)}</font>',
                                        sty["body_sm"],
                                    ),
                                    "",
                                ])

                comp_line = _compliance_line(rule_id)
                if comp_line:
                    finding_rows.append([
                        Paragraph(f'<b>Compliance:</b> <font size="7">{_esc(comp_line)}</font>', sty["body_sm"]),
                        "",
                    ])

                if observation and observation not in ("", "current"):
                    obs_label = {"new": "New", "recurring": "Recurring", "resolved": "Resolved"}.get(observation, observation)
                    finding_rows.append([
                        Paragraph(f'<b>Status:</b> {_esc(obs_label)}', sty["body_sm"]),
                        "",
                    ])

                rem_status = str(f.get("remediation_status") or "open")
                if client_mode:
                    rem_label = CLIENT_STATUS_LABELS.get(rem_status, rem_status.replace("_", " ").title())
                else:
                    rem_label = rem_status.replace("_", " ").title()
                rem_parts = [f'<b>{"Progress" if client_mode else "Remediation"}:</b> {_esc(rem_label)}']
                if f.get("is_stale") and not client_mode:
                    days = f.get("stale_days", 0)
                    rem_parts.append(f' · <font color="#d97706"><b>STALE ({days}d)</b></font>')
                assignee_name = f.get("assignee_name") or f.get("assignee") or ""
                if assignee_name and not client_mode:
                    rem_parts.append(f' · Owner: {_esc(str(assignee_name))}')
                elif assignee_name and client_mode:
                    rem_parts.append(f' · Responsible: {_esc(str(assignee_name))}')
                ticket_id = f.get("ticket_id")
                ticket_url = f.get("ticket_url")
                ticket_provider = f.get("ticket_provider")
                ticket_key = f.get("ticket_key") or ticket_id
                ticket_status = f.get("ticket_status_cached", "")
                if ticket_id and not client_mode:
                    prov_label = (ticket_provider or "").capitalize()
                    t_text = f'{prov_label} {_esc(str(ticket_key))}'
                    if ticket_status:
                        t_text += f' ({_esc(ticket_status)})'
                    if ticket_url:
                        rem_parts.append(f' · <a href="{_esc(str(ticket_url))}" color="blue">{t_text}</a>')
                    else:
                        rem_parts.append(f' · {t_text}')
                finding_rows.append([
                    Paragraph("".join(rem_parts), sty["body_sm"]),
                    "",
                ])

                f_tbl = Table(finding_rows, colWidths=[PAGE_W - 2 * MARGIN - 1.8 * inch, 1.8 * inch])
                style_cmds = [
                    ("BACKGROUND", (0, 0), (-1, -1), bg),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ALIGN", (1, 0), (1, 0), "RIGHT"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("LINEBELOW", (0, -1), (-1, -1), 0.3, colors.HexColor("#dddddd")),
                ]
                if len(finding_rows) > 1:
                    style_cmds.append(("SPAN", (0, 1), (-1, 1)))
                    for r in range(2, len(finding_rows)):
                        style_cmds.append(("SPAN", (0, r), (-1, r)))
                f_tbl.setStyle(TableStyle(style_cmds))
                story.append(f_tbl)

    story.append(Spacer(1, 24))
    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#cccccc"), spaceAfter=8))
    story.append(Paragraph("Recommended Next Steps", sty["h2"]))

    next_steps = _build_next_steps(findings, summary, score_data)
    for i, step in enumerate(next_steps, 1):
        story.append(Paragraph(f"<b>{i}.</b> {_esc(step)}", sty["body"]))
        story.append(Spacer(1, 3))

    story.append(Spacer(1, 24))
    story.append(HRFlowable(width="40%", thickness=0.5, color=colors.HexColor("#cccccc"), spaceAfter=6))
    story.append(Paragraph(
        f"Report generated by {_esc(company)} on {_esc(_short_date(completed_at))}. "
        f"Scan ID: {_esc(str(scan_id))}.",
        sty["muted"],
    ))
    story.append(Paragraph(
        "This report is confidential and intended solely for the authorized recipient. "
        "Do not distribute without prior written consent.",
        sty["muted"],
    ))

    doc.build(story)
    return buf.getvalue()


def _build_next_steps(findings: list[dict], summary: dict, score: dict) -> list[str]:
    steps: list[str] = []
    sev = summary.get("severity_counts", {})

    if sev.get("critical", 0) > 0:
        steps.append("Address all critical-severity findings immediately — these represent active or imminent risk to the application.")

    if sev.get("high", 0) > 0:
        steps.append("Prioritize high-severity findings for remediation within the next sprint cycle.")

    if score["categories"]["headers"]["score"] < 80:
        steps.append("Implement missing HTTP security headers (CSP, HSTS, X-Content-Type-Options) to harden the application against common web attacks.")

    if score["categories"]["tls"]["score"] < 90:
        steps.append("Review and strengthen TLS configuration — ensure HTTPS enforcement, valid certificates, and modern cipher suites.")

    if sev.get("medium", 0) > 0:
        steps.append("Review medium-severity findings and schedule remediation based on business impact assessment.")

    if not steps:
        steps.append("Continue regular security assessments to maintain this strong security posture.")
        steps.append("Consider expanding scan coverage to include additional application endpoints and authenticated paths.")

    steps.append("Schedule a follow-up assessment after remediation to verify fixes and track security posture improvement.")

    return steps[:5]
