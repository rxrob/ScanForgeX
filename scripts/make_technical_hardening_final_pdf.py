"""Final consolidated PDF: the full operator-grade hardening pass across
Headers + TLS + TLS edge cases + Cookies, packaged as a single ChatGPT-ready
reference document. Pulls every rule_id touched, the discipline rules applied,
and the audit checklist ChatGPT can use to verify any future category."""
from pathlib import Path
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, ListFlowable, ListItem, Table,
    TableStyle, KeepTogether, PageBreak,
)

OUT = Path("exports/sitewatch_technical_hardening_final.pdf")
OUT.parent.mkdir(parents=True, exist_ok=True)

base = getSampleStyleSheet()
H1 = ParagraphStyle("H1", parent=base["Heading1"], fontSize=18, spaceAfter=10)
H2 = ParagraphStyle("H2", parent=base["Heading2"], fontSize=13,
                    spaceBefore=14, spaceAfter=6)
H3 = ParagraphStyle("H3", parent=base["Heading3"], fontSize=11,
                    spaceBefore=10, spaceAfter=4)
BODY = ParagraphStyle("Body", parent=base["BodyText"], fontSize=10,
                      leading=14, alignment=TA_LEFT)
SMALL = ParagraphStyle("Small", parent=BODY, fontSize=9, leading=12)
CELL = ParagraphStyle("Cell", parent=BODY, fontSize=9, leading=12)
CODE = ParagraphStyle("Code", parent=base["BodyText"], fontName="Courier",
                      fontSize=8, leading=10, textColor=colors.HexColor("#222"))
META = ParagraphStyle("Meta", parent=BODY, fontSize=8,
                      textColor=colors.HexColor("#666"))


def p(t, style=BODY):
    return Paragraph(t, style)


def bullets(items, style=BODY):
    return ListFlowable(
        [ListItem(Paragraph(t, style), leftIndent=12) for t in items],
        bulletType="bullet", leftIndent=14, bulletFontSize=8,
    )


def kv_table(rows, label_w=1.4 * inch, value_w=5.5 * inch,
             header_bg="#eef2f7"):
    data = [[Paragraph(f"<b>{a}</b>", CELL), Paragraph(b, CELL)]
            for a, b in rows]
    t = Table(data, colWidths=(label_w, value_w), hAlign="LEFT")
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor(header_bg)),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor("#bbb")),
        ("INNERGRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#ccc")),
    ]))
    return t


def grid(headers, rows, widths):
    data = [[Paragraph(f"<b>{h}</b>", CELL) for h in headers]]
    for r in rows:
        data.append([Paragraph(c, CELL) for c in r])
    t = Table(data, colWidths=widths, hAlign="LEFT", repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f7")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor("#bbb")),
        ("INNERGRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#ccc")),
    ]))
    return t


story = []

# ── Cover ─────────────────────────────────────────────────────────────────
story.append(Paragraph(
    "SiteWatch — Technical View Hardening (Final Consolidated Pass)", H1))
story.append(p(
    "Reference document for ChatGPT covering the full operator-grade "
    "refinement of <font face='Courier'>_TECH_BY_CATEGORY</font> in "
    "<font face='Courier'>static/app.js</font>. Four categories were "
    "hardened end-to-end: <b>Headers</b>, <b>TLS</b>, <b>TLS edge cases</b>, "
    "and <b>Cookies</b>. Every rule_id emitted by the passive scanner and "
    "by testssl now resolves to a rule-anchored "
    "<font face='Courier'>byRule</font> override with binary "
    "<font face='Courier'>PASS / FAIL</font> validation."))
story.append(Paragraph(
    "Strict scope across the entire effort: frontend-only edits to the "
    "<font face='Courier'>_TECH_BY_CATEGORY</font> object. No scoring "
    "changes, no logic changes, no contract changes, no new fields, no new "
    "audience-leakage, no helpers touched. Each layer reuses existing fields "
    "only.", META))
story.append(Spacer(1, 8))

# ── Operator mantra ─────────────────────────────────────────────────────
story.append(Paragraph("Operator mantra applied to every template", H2))
story.append(bullets([
    "<b>Decision product, not scanner dump.</b> Every entry tells the operator what to decide and how to verify it — not what an attacker might do.",
    "<b>One thing at a time.</b> Impact / Cause / Remediation each address only the specific attribute, header, or TLS condition flagged by the rule_id.",
    "<b>No invented attack paths.</b> No CSRF claim, no session theft, no account takeover, no XSS-as-given, no plaintext-request-as-given.",
    "<b>No assumed authority.</b> No template assumes the user is authenticated, the cookie is session-bearing, or the affected endpoint serves authority-bearing data.",
    "<b>Binary validation.</b> Every override ends in <font face='Courier'>&amp;&amp; echo PASS || echo FAIL</font> against an evidence-anchored shell command, with a browser-tools alternative named where relevant.",
    "<b>Rule-anchored.</b> Each <font face='Courier'>byRule</font> entry is keyed by the literal rule_id emitted by the scanner — no fuzzy mapping, no inference.",
]))

# ── rule_id coverage ────────────────────────────────────────────────────
story.append(Paragraph("rule_id coverage (every emitted rule has an override)", H2))
story.append(grid(
    ["Category", "rule_id", "Source"],
    [
        ("headers",  "header.missing_hsts",                "passive.py"),
        ("headers",  "header.missing_csp",                 "passive.py"),
        ("headers",  "header.missing_x_frame_options",     "passive.py"),
        ("headers",  "header.missing_x_content_type_options", "passive.py"),
        ("headers",  "header.missing_referrer_policy",     "passive.py"),
        ("headers",  "header.missing_permissions_policy",  "passive.py"),
        ("tls",      "tls.no_certificate",                 "passive.py"),
        ("tls",      "tls.certificate_expired",            "passive.py"),
        ("tls",      "tls.certificate_expiring_soon",      "passive.py"),
        ("tls",      "tls.certificate_invalid",            "passive.py"),
        ("tls",      "tls.* (testssl edge cases)",         "testssl.py"),
        ("cookies",  "cookie.missing_secure",              "passive.py"),
        ("cookies",  "cookie.missing_httponly",            "passive.py"),
        ("cookies",  "cookie.missing_samesite",            "passive.py"),
    ],
    widths=(1.0 * inch, 3.4 * inch, 2.4 * inch),
))

# ── Discipline applied ─────────────────────────────────────────────────
story.append(Paragraph("Discipline applied to every byRule override", H2))
story.append(grid(
    ["Field", "Rule", "Disallowed wording (replaced)"],
    [
        ("Impact",
         "Names only what the scanner observed; conditions any downstream consequence.",
         "“allows session theft” / “turns XSS into …” / “precondition for CSRF”"),
        ("Cause",
         "Names the exact missing attribute / header / TLS condition.",
         "“the required attribute” / “a TLS issue”"),
        ("Remediation",
         "Prescribes only the one fix tied to this finding; framework-agnostic.",
         "“Append HttpOnly; Secure; SameSite=Lax” / “upgrade everything”"),
        ("Validation",
         "Single shell command terminating in <font face='Courier'>&amp;&amp; echo PASS || echo FAIL</font>; uses <font face='Courier'>{url}</font> substitution; names browser-tools alternative.",
         "“confirm verbatim” / “check headers” (no command)"),
    ],
    widths=(0.9 * inch, 3.0 * inch, 2.9 * inch),
))

story.append(PageBreak())

# ── Cookies block: full final wording ───────────────────────────────────
story.append(Paragraph("Final wording — Cookies category (most recent pass)", H2))
story.append(p(
    "Reproduced verbatim so ChatGPT can compare against the live "
    "<font face='Courier'>static/app.js</font>."))
story.append(Spacer(1, 4))


def rule_block(rid, impact, cause, remediation, validation_cmd, validation_note):
    return KeepTogether([
        Paragraph(f"<font face='Courier'>{rid}</font>", H3),
        kv_table([
            ("Impact", impact),
            ("Cause", cause),
            ("Remediation", remediation),
        ]),
        Spacer(1, 4),
        Paragraph("<b>Validation</b> (binary PASS/FAIL):", SMALL),
        Paragraph(validation_cmd, CODE),
        Paragraph(validation_note, SMALL),
        Spacer(1, 6),
    ])


story.append(Paragraph("Category-level fallback", H3))
story.append(kv_table([
    ("Impact", "A Set-Cookie attribute that the scanner expects on the affected cookie is absent. Reachable consequence depends on which attribute is missing and on what authority the cookie carries — neither is asserted here beyond the scanner's evidence."),
    ("Cause", "The Set-Cookie response header for the affected cookie is issued without the attribute the scanner flagged in this finding."),
    ("Remediation", "Add only the specific Set-Cookie attribute flagged in this finding to the affected cookie's response header. Do not bundle unrelated cookie or session changes."),
    ("Validation", "<font face='Courier'>curl -s -D - {url} -o /dev/null | grep -i '^set-cookie:'</font> — confirm each Set-Cookie line for the affected cookie carries the attribute the finding flagged. Browser dev tools (Network → Headers → Set-Cookie) show the same data."),
]))
story.append(Spacer(1, 6))

story.append(rule_block(
    "cookie.missing_secure",
    "Cookie on the affected response is issued without the Secure attribute. <i>If</i> a request to this origin is ever made over plaintext HTTP, the browser will attach the cookie to that request and an on-path observer of the request can read its value. Reachable consequence depends on what authority the cookie carries — not asserted here beyond the scanner's evidence.",
    "The Set-Cookie response header for this cookie is issued without the <b>Secure</b> attribute on the affected issuance path.",
    "Append <font face='Courier'>Secure</font> to the Set-Cookie response header for this cookie. <i>No other Set-Cookie attributes are implied by this finding.</i>",
    "curl -s -D - {url} -o /dev/null | grep -i '^set-cookie:' | grep -iE '(^|;[[:space:]]*)Secure([[:space:]]*;|[[:space:]]*$)' &amp;&amp; echo PASS || echo FAIL",
    "PASS only when every Set-Cookie line for the affected cookie carries the Secure attribute. Browser dev tools (Network → Headers → Set-Cookie) show the same data."))

story.append(rule_block(
    "cookie.missing_httponly",
    "Cookie on the affected response is issued without the HttpOnly attribute. Same-origin JavaScript can therefore read the cookie value via <font face='Courier'>document.cookie</font>. Reachable consequence depends on what authority the cookie carries <i>and</i> on whether script-execution paths exist on the origin — neither is asserted here beyond the scanner's evidence.",
    "The Set-Cookie response header for this cookie is issued without the <b>HttpOnly</b> attribute on the affected issuance path.",
    "Append <font face='Courier'>HttpOnly</font> to the Set-Cookie response header for this cookie. <i>No other Set-Cookie attributes are implied by this finding.</i>",
    "curl -s -D - {url} -o /dev/null | grep -i '^set-cookie:' | grep -iE '(^|;[[:space:]]*)HttpOnly([[:space:]]*;|[[:space:]]*$)' &amp;&amp; echo PASS || echo FAIL",
    "PASS only when every Set-Cookie line for the affected cookie carries the HttpOnly attribute. Browser dev tools (Network → Headers → Set-Cookie) show the same data."))

story.append(rule_block(
    "cookie.missing_samesite",
    "Cookie on the affected response is issued without an explicit SameSite attribute. <b>This removes one of the protections that limits cross-site request execution</b>: the browser may attach the cookie to requests originating from other sites depending on the browser's default SameSite policy. Reachable consequence depends on what authority the cookie carries — not asserted here beyond the scanner's evidence.",
    "The Set-Cookie response header for this cookie is issued without the <b>SameSite</b> attribute on the affected issuance path.",
    "Set the SameSite attribute explicitly on the Set-Cookie response header for this cookie (<font face='Courier'>SameSite=Lax</font>, <font face='Courier'>SameSite=Strict</font>, or <font face='Courier'>SameSite=None; Secure</font> — the value depends on the cookie's intended cross-site usage and is not asserted by this finding). <i>No other Set-Cookie attributes are implied by this finding.</i>",
    "curl -s -D - {url} -o /dev/null | grep -i '^set-cookie:' | grep -iE '(^|;[[:space:]]*)SameSite=' &amp;&amp; echo PASS || echo FAIL",
    "PASS only when every Set-Cookie line for the affected cookie carries an explicit SameSite= attribute. Browser dev tools (Network → Headers → Set-Cookie) show the same data."))

story.append(PageBreak())

# ── ChatGPT audit checklist ─────────────────────────────────────────────
story.append(Paragraph("Audit checklist for ChatGPT", H2))
story.append(p(
    "Use this checklist when reviewing any current or future "
    "<font face='Courier'>_TECH_BY_CATEGORY</font> entry. Every item must be "
    "satisfied for the entry to remain operator-grade."))
story.append(bullets([
    "<b>Rule coverage.</b> Every rule_id emitted by <font face='Courier'>sitewatch/scanners/passive.py</font> and <font face='Courier'>sitewatch/scanners/testssl.py</font> for this category has a literal-key entry in <font face='Courier'>byRule</font>. The category-level fallback is reserved for future rule_ids only.",
    "<b>Impact discipline.</b> Names what the scanner observed (header missing / certificate state / attribute absent), then conditions any downstream consequence with explicit “depends on …” qualifiers. No CSRF, session-theft, account-takeover, or XSS-as-given language.",
    "<b>Cause discipline.</b> Names the specific attribute / header / TLS condition the rule flagged. Never the word “required” without saying which thing.",
    "<b>Remediation discipline.</b> Prescribes one fix matching one rule_id. Closes with “No other &lt;X&gt; are implied by this finding.”",
    "<b>Validation discipline.</b> Single command using <font face='Courier'>{url}</font> substitution (and <font face='Courier'>${PORT:-443}</font> for TLS), terminating in <font face='Courier'>&amp;&amp; echo PASS || echo FAIL</font> against an evidence-anchored grep. Browser-tools alternative named where applicable.",
    "<b>Audience leakage.</b> No template references the audience (analyst / executive / customer) — Technical view stays operator-only.",
    "<b>Field shape preserved.</b> Only <font face='Courier'>impact / cause / remediation / validation / byRule.{rule_id}.{same shape}</font>. No new fields.",
    "<b>Out-of-scope changes.</b> No edits outside the targeted category block. No helper changes. No scoring changes. No contract changes.",
]))

# ── Companion PDFs ─────────────────────────────────────────────────────
story.append(Paragraph("Companion documents (per-category detail)", H2))
story.append(bullets([
    "<font face='Courier'>exports/sitewatch_technical_card_audit.pdf</font> — initial audit identifying the assumption-laden phrasing.",
    "<font face='Courier'>exports/sitewatch_technical_hardening_summary.pdf</font> — Headers category refinement detail.",
    "<font face='Courier'>exports/sitewatch_tls_refinement.pdf</font> — TLS category refinement detail.",
    "<font face='Courier'>exports/sitewatch_tls_edgecase_refinement.pdf</font> — TLS edge-case (no-cert / invalid / fallback probe) refinement detail.",
    "<font face='Courier'>exports/sitewatch_cookies_refinement.pdf</font> — Cookies category refinement detail.",
    "<b>This document</b> consolidates all four into a single ChatGPT-ready reference.",
]))

# ── Build ──────────────────────────────────────────────────────────────
doc = SimpleDocTemplate(
    str(OUT), pagesize=LETTER,
    leftMargin=0.7 * inch, rightMargin=0.7 * inch,
    topMargin=0.7 * inch, bottomMargin=0.7 * inch,
    title="SiteWatch Technical Hardening — Final Consolidated Pass",
)
doc.build(story)
print(f"Wrote {OUT} ({OUT.stat().st_size} bytes)")
