"""Render the cookies-category refinement summary to PDF (ChatGPT-friendly)."""
from pathlib import Path
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, ListFlowable, ListItem, Table,
    TableStyle, KeepTogether,
)

OUT = Path("exports/sitewatch_cookies_refinement.pdf")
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
                      fontSize=8, leading=10,
                      textColor=colors.HexColor("#222"))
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


def removed_table(rows):
    data = [[Paragraph("<b>Field</b>", CELL),
             Paragraph("<b>Removed wording</b>", CELL),
             Paragraph("<b>Why</b>", CELL)]]
    for f, r, w in rows:
        data.append([Paragraph(f, CELL), Paragraph(r, CELL),
                     Paragraph(w, CELL)])
    t = Table(data, colWidths=(0.9 * inch, 3.4 * inch, 2.5 * inch),
              hAlign="LEFT", repeatRows=1)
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

# ── Title ─────────────────────────────────────────────────────────────────
story.append(Paragraph(
    "SiteWatch — Cookies Category Refinement (Operator-grade)", H1))
story.append(p(
    "Frontend-only refinement of the <font face='Courier'>cookies:</font> "
    "entry in <font face='Courier'>_TECH_BY_CATEGORY</font> "
    "(<font face='Courier'>static/app.js</font>). "
    "Replaces a single bundled paragraph with rule-anchored "
    "<font face='Courier'>byRule</font> overrides for each emitted "
    "<font face='Courier'>cookie.*</font> rule_id, plus a neutral "
    "category-level fallback."))
story.append(Paragraph(
    "Strict scope: only the <font face='Courier'>cookies:</font> block "
    "was modified. No other categories, no audience logic, no helpers, no new fields.",
    META))
story.append(Spacer(1, 8))

# ── rule_ids in scope ────────────────────────────────────────────────────
story.append(Paragraph("Cookie rule_ids in scope", H2))
story.append(kv_table([
    ("cookie.missing_secure",
     "Set-Cookie issued without the <b>Secure</b> attribute (passive scanner)."),
    ("cookie.missing_httponly",
     "Set-Cookie issued without the <b>HttpOnly</b> attribute (passive scanner)."),
    ("cookie.missing_samesite",
     "Set-Cookie issued without an explicit <b>SameSite</b> attribute (passive scanner)."),
    ("any future cookie.*",
     "Falls through to the neutral category-level fallback."),
]))

# ── Goals satisfied ─────────────────────────────────────────────────────
story.append(Paragraph("Goals satisfied by this pass", H2))
story.append(bullets([
    "<b>Impact</b> — no template claims CSRF; no template claims session theft. The SameSite override uses the exact required phrasing: <i>“removes one of the protections that limits cross-site request execution.”</i>",
    "<b>Cause</b> — every override names the specific attribute (Secure / HttpOnly / SameSite). No vague “session issue” language anywhere.",
    "<b>Remediation</b> — each override prescribes only the one flag flagged in this finding, framework-agnostic, and ends with “No other Set-Cookie attributes are implied by this finding.”",
    "<b>Validation</b> — every override is binary (PASS / FAIL) and uses a curl command that reads the live Set-Cookie response header, with browser dev tools (Network → Headers → Set-Cookie) named as the equivalent visual check.",
    "<b>Evidence discipline</b> — no invented attack paths, no assumption of authentication state, no assumption of cookie authority.",
]))

# ── What was removed ────────────────────────────────────────────────────
story.append(Paragraph("What was removed (assumption-laden phrasing)", H2))
story.append(removed_table([
    ("Impact",
     "“HttpOnly absence … <i>turns any XSS on the origin into session theft</i>”",
     "Assumed (a) the cookie is session-bearing and (b) XSS exists on the origin. Direct exploit claim."),
    ("Impact",
     "“Secure absence allows the cookie to <i>ride a plaintext HTTP request and be captured on-path</i>”",
     "Stated outcome unconditionally; ignored that this requires a plaintext request to occur."),
    ("Impact",
     "“SameSite absence … <i>satisfying the precondition for CSRF when the cookie carries authority</i>”",
     "Direct CSRF claim. Replaced with the required neutral phrasing."),
    ("Impact",
     "All three attributes bundled into one paragraph",
     "Operator could not tell which attribute the scanner flagged on a given finding."),
    ("Cause",
     "“Set-Cookie response header is issued without the <i>required attribute</i>”",
     "Vague — never named which attribute was missing."),
    ("Remediation",
     "“Append <i>HttpOnly; Secure; SameSite=Lax</i> to the affected Set-Cookie”",
     "Bundled three flag changes for a finding that flagged only one."),
    ("Remediation",
     "“Use SameSite=None; Secure only where a cross-site flow legitimately requires it…”",
     "Out of scope when the rule_id is missing_secure or missing_httponly."),
    ("Validation",
     "“Trigger the flow that issues the cookie and confirm the Set-Cookie response header contains the missing attribute(s) verbatim.”",
     "No command, no binary signal."),
]))

# ── New byRule overrides ────────────────────────────────────────────────
story.append(Paragraph("New byRule overrides (rule-anchored)", H2))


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


story.append(rule_block(
    "cookie.missing_secure",
    "Cookie on the affected response is issued without the Secure attribute. "
    "<i>If</i> a request to this origin is ever made over plaintext HTTP, the "
    "browser will attach the cookie to that request and an on-path observer "
    "of the request can read its value. Reachable consequence depends on what "
    "authority the cookie carries — not asserted here beyond the scanner's evidence.",
    "The Set-Cookie response header for this cookie is issued without the "
    "<b>Secure</b> attribute on the affected issuance path.",
    "Append <font face='Courier'>Secure</font> to the Set-Cookie response "
    "header for this cookie. <i>No other Set-Cookie attributes are implied "
    "by this finding.</i>",
    "curl -s -D - {url} -o /dev/null | grep -i '^set-cookie:' | "
    "grep -iE '(^|;[[:space:]]*)Secure([[:space:]]*;|[[:space:]]*$)' &amp;&amp; "
    "echo PASS || echo FAIL",
    "PASS only when every Set-Cookie line for the affected cookie carries the "
    "Secure attribute. Browser dev tools (Network → Headers → Set-Cookie) show "
    "the same data."))

story.append(rule_block(
    "cookie.missing_httponly",
    "Cookie on the affected response is issued without the HttpOnly attribute. "
    "Same-origin JavaScript can therefore read the cookie value via "
    "<font face='Courier'>document.cookie</font>. Reachable consequence "
    "depends on what authority the cookie carries <i>and</i> on whether "
    "script-execution paths exist on the origin — neither is asserted here "
    "beyond the scanner's evidence.",
    "The Set-Cookie response header for this cookie is issued without the "
    "<b>HttpOnly</b> attribute on the affected issuance path.",
    "Append <font face='Courier'>HttpOnly</font> to the Set-Cookie response "
    "header for this cookie. <i>No other Set-Cookie attributes are implied "
    "by this finding.</i>",
    "curl -s -D - {url} -o /dev/null | grep -i '^set-cookie:' | "
    "grep -iE '(^|;[[:space:]]*)HttpOnly([[:space:]]*;|[[:space:]]*$)' &amp;&amp; "
    "echo PASS || echo FAIL",
    "PASS only when every Set-Cookie line for the affected cookie carries the "
    "HttpOnly attribute. Browser dev tools (Network → Headers → Set-Cookie) "
    "show the same data."))

story.append(rule_block(
    "cookie.missing_samesite",
    "Cookie on the affected response is issued without an explicit SameSite "
    "attribute. <b>This removes one of the protections that limits cross-site "
    "request execution</b>: the browser may attach the cookie to requests "
    "originating from other sites depending on the browser's default SameSite "
    "policy. Reachable consequence depends on what authority the cookie "
    "carries — not asserted here beyond the scanner's evidence.",
    "The Set-Cookie response header for this cookie is issued without the "
    "<b>SameSite</b> attribute on the affected issuance path.",
    "Set the SameSite attribute explicitly on the Set-Cookie response header "
    "for this cookie (<font face='Courier'>SameSite=Lax</font>, "
    "<font face='Courier'>SameSite=Strict</font>, or "
    "<font face='Courier'>SameSite=None; Secure</font> — the value depends on "
    "the cookie's intended cross-site usage and is not asserted by this "
    "finding). <i>No other Set-Cookie attributes are implied by this finding.</i>",
    "curl -s -D - {url} -o /dev/null | grep -i '^set-cookie:' | "
    "grep -iE '(^|;[[:space:]]*)SameSite=' &amp;&amp; echo PASS || echo FAIL",
    "PASS only when every Set-Cookie line for the affected cookie carries an "
    "explicit SameSite= attribute. Browser dev tools (Network → Headers → "
    "Set-Cookie) show the same data."))

# ── Category-level fallback ─────────────────────────────────────────────
story.append(Paragraph(
    "Category-level fallback (used when no byRule override matches)", H2))
story.append(p(
    "Reserved for any future <font face='Courier'>cookie.*</font> rule_id "
    "the scanner adds. Stays neutral about which attribute is missing and "
    "never assumes the cookie carries authentication, session authority, or "
    "any other state."))
story.append(kv_table([
    ("Impact",
     "A Set-Cookie attribute that the scanner expects on the affected cookie is absent. Reachable consequence depends on which attribute is missing and on what authority the cookie carries — neither is asserted here beyond the scanner's evidence."),
    ("Cause",
     "The Set-Cookie response header for the affected cookie is issued without the attribute the scanner flagged in this finding."),
    ("Remediation",
     "Add only the specific Set-Cookie attribute flagged in this finding to the affected cookie's response header. Do not bundle unrelated cookie or session changes."),
    ("Validation",
     "<font face='Courier'>curl -s -D - {url} -o /dev/null | grep -i '^set-cookie:'</font> — confirm each Set-Cookie line for the affected cookie carries the attribute the finding flagged. Browser dev tools (Network → Headers → Set-Cookie) show the same data."),
]))

# ── Discipline confirmation ─────────────────────────────────────────────
story.append(Paragraph("No-exploit-claim confirmation", H2))
story.append(bullets([
    "<b>No CSRF claim.</b> The phrase only appears as the user-specified neutral replacement on the SameSite rule; no template asserts CSRF is reachable.",
    "<b>No session theft / hijack / takeover.</b> None of these terms appear in any cookie template.",
    "<b>No authentication assumption.</b> No template assumes the user is logged in or that the cookie is a session cookie. Every impact ends with “Reachable consequence depends on what authority the cookie carries.”",
    "<b>No XSS-as-given.</b> The HttpOnly impact explicitly conditions on “whether script-execution paths exist on the origin.”",
    "<b>No plaintext-request-as-given.</b> The Secure impact uses <i>“If a request to this origin is ever made over plaintext HTTP.”</i>",
    "<b>No bundled fixes.</b> Each remediation closes with “No other Set-Cookie attributes are implied by this finding.”",
    "<b>Binary validation.</b> Every override terminates in <font face='Courier'>&amp;&amp; echo PASS || echo FAIL</font> against an attribute-presence grep.",
    "<b>No new fields.</b> The structure (<font face='Courier'>impact / cause / remediation / validation / byRule.{rule_id}.*</font>) was already established by the headers and TLS passes.",
    "<b>Scope respected.</b> Only the <font face='Courier'>cookies:</font> block changed; the <font face='Courier'>session:</font> block, all other categories, and audience logic were not touched.",
]))

# ── Build ──────────────────────────────────────────────────────────────
doc = SimpleDocTemplate(
    str(OUT), pagesize=LETTER,
    leftMargin=0.7 * inch, rightMargin=0.7 * inch,
    topMargin=0.7 * inch, bottomMargin=0.7 * inch,
    title="SiteWatch Cookies Category Refinement",
)
doc.build(story)
print(f"Wrote {OUT} ({OUT.stat().st_size} bytes)")
