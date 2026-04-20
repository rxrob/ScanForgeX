"""Render the TLS edge-case refinement summary to PDF (ChatGPT-friendly)."""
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

OUT = Path("exports/sitewatch_tls_edgecase_refinement.pdf")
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


def kv_table(rows, label_w=1.4 * inch, value_w=5.5 * inch):
    data = [[Paragraph(f"<b>{a}</b>", CELL), Paragraph(b, CELL)]
            for a, b in rows]
    t = Table(data, colWidths=(label_w, value_w), hAlign="LEFT")
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eef2f7")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor("#bbb")),
        ("INNERGRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#ccc")),
    ]))
    return t


def diff_block(before_text, after_text):
    data = [
        [Paragraph("<b>Before</b>", CELL),
         Paragraph(before_text, CELL)],
        [Paragraph("<b>After</b>", CELL),
         Paragraph(after_text, CELL)],
    ]
    t = Table(data, colWidths=(0.9 * inch, 6.0 * inch), hAlign="LEFT")
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, 0), colors.HexColor("#fbe9e7")),
        ("BACKGROUND", (0, 1), (0, 1), colors.HexColor("#e8f5e9")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor("#bbb")),
        ("INNERGRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#ccc")),
    ]))
    return t


story = []

# ── Title ─────────────────────────────────────────────────────────────────
story.append(Paragraph(
    "SiteWatch — TLS Category Edge-Case Refinement", H1))
story.append(p(
    "Targeted follow-up to the TLS hardening pass. Tightens four specific "
    "items in the <font face='Courier'>tls:</font> entry of "
    "<font face='Courier'>_TECH_BY_CATEGORY</font> "
    "(<font face='Courier'>static/app.js</font>): "
    "<font face='Courier'>tls.no_certificate</font> wording, "
    "<font face='Courier'>tls.certificate_invalid</font> bundling, "
    "the TLS fallback validation, and port handling in validation commands."))
story.append(Paragraph(
    "Strict scope: only these four items were touched. "
    "<font face='Courier'>tls.certificate_expired</font>, "
    "<font face='Courier'>tls.certificate_expiring_soon</font>, all other "
    "categories, audience logic, and helpers remain unchanged.",
    META))
story.append(Spacer(1, 8))

# ── Goals ─────────────────────────────────────────────────────────────────
story.append(Paragraph("What this pass changes", H2))
story.append(bullets([
    "<b>1. tls.no_certificate</b> — fix wording so it does not claim a TLS handshake completes when no certificate is presented.",
    "<b>2. tls.certificate_invalid</b> — remove bundled sub-cases (hostname mismatch + chain issues) from cause and remediation; phrase neutrally.",
    "<b>3. TLS fallback validation</b> — replace vague <font face='Courier'>head -40</font> with a concrete openssl probe that prints the three baseline-relevant lines.",
    "<b>4. Port handling</b> — extract port from the URL when present; default to 443 when absent. No invented ports.",
]))

# ── Change 1 ──────────────────────────────────────────────────────────────
story.append(Paragraph("1 · tls.no_certificate — impact wording", H2))
story.append(diff_block(
    "Affected HTTPS listener <i>completes a TLS handshake</i> without "
    "presenting a server certificate. Conforming clients cannot establish "
    "a trusted channel to this endpoint.",
    "Affected HTTPS listener <i>does not present a server certificate "
    "during the TLS handshake. The handshake therefore cannot complete</i> "
    "and conforming clients cannot establish a trusted channel to this "
    "endpoint.",
))
story.append(Paragraph("<b>Reason</b>", H3))
story.append(p(
    "The previous wording was technically wrong: a standard TLS handshake "
    "cannot complete without a <font face='Courier'>Certificate</font> "
    "message from the server — the client aborts when the message is "
    "missing. The new wording reflects the actual TLS state machine: the "
    "handshake aborts, no trusted channel is established."))

# ── Change 2 ──────────────────────────────────────────────────────────────
story.append(Paragraph(
    "2 · tls.certificate_invalid — cause &amp; remediation de-bundled", H2))

story.append(Paragraph("Cause", H3))
story.append(diff_block(
    "The leaf served by the affected listener is <i>either issued for a "
    "hostname that does not match the requested SNI, or the intermediate "
    "chain served alongside it is incomplete or out of order</i>.",
    "The certificate chain served by the affected listener fails standard "
    "trust-store validation for the requested hostname. <i>The specific "
    "sub-case is not asserted here beyond the scanner's evidence — inspect "
    "the chain returned by the listener to determine which.</i>",
))

story.append(Paragraph("Remediation", H3))
story.append(diff_block(
    "Reconfigure the affected listener to <i>serve the correct leaf "
    "certificate for the requested hostname together with the full, "
    "ordered intermediate chain. Re-issue the leaf if its subject / SAN "
    "does not cover the hostname.</i> No protocol or cipher change is "
    "implied by this finding.",
    "<i>Inspect the chain returned by the affected listener (for example "
    "with </i><font face='Courier'>openssl s_client -showcerts</font><i>) "
    "to determine which validation step fails, then apply only the fix "
    "that corresponds to the observed sub-case.</i> No protocol or cipher "
    "change is implied by this finding.",
))

story.append(Paragraph("<b>Reason</b>", H3))
story.append(p(
    "The scanner reports “chain validation failed”; it does not "
    "distinguish hostname-mismatch from missing-intermediate from "
    "untrusted-root or expired-link. The previous wording bundled two "
    "specific sub-cases as if the scanner had proven one of them, and the "
    "remediation pre-emptively prescribed the fix for both. The new "
    "wording states the single fact the scanner did prove and tells the "
    "operator to inspect the actual chain before deciding which fix to "
    "apply."))

# ── Change 3 ──────────────────────────────────────────────────────────────
story.append(Paragraph("3 · TLS fallback validation", H2))
story.append(p(
    "Used only when no <font face='Courier'>byRule</font> override "
    "matches (for example <font face='Courier'>testssl.*</font> findings)."))
story.append(Paragraph("Before", H3))
story.append(Paragraph(
    "HOST=$(printf %s {url} | sed -E 's#https?://([^/:]+).*#\\1#'); "
    "PORT=$(printf %s {url} | sed -E 's#https?://[^:/]+:?([0-9]*).*#\\1#'); "
    "echo | openssl s_client -connect \"$HOST:${PORT:-443}\" -servername "
    "\"$HOST\" &lt;/dev/null 2&gt;/dev/null | head -40 — confirm the "
    "exact property flagged in the finding now satisfies the baseline.",
    CODE))
story.append(Paragraph("After", H3))
story.append(Paragraph(
    "HOST=$(printf %s {url} | sed -E 's#https?://([^/:]+).*#\\1#'); "
    "PORT=$(printf %s {url} | sed -E 's#https?://[^:/]+:?([0-9]*).*#\\1#'); "
    "echo | openssl s_client -connect \"$HOST:${PORT:-443}\" -servername "
    "\"$HOST\" &lt;/dev/null 2&gt;/dev/null | grep -E "
    "'Protocol|Cipher|Verify return code'",
    CODE))
story.append(p(
    "<b>PASS condition</b>: PASS only when the line corresponding to the "
    "property flagged in this finding satisfies the baseline (e.g. "
    "<i>Protocol = TLSv1.2 / TLSv1.3</i>, <i>Cipher excludes the flagged "
    "suite</i>, <i>Verify return code = 0</i>). Do not infer PASS for "
    "properties the finding did not flag."))
story.append(Paragraph("<b>Reason</b>", H3))
story.append(p(
    "The previous fallback used <font face='Courier'>head -40</font>, "
    "which gives the operator unstructured noise and no PASS/FAIL signal. "
    "The new pattern prints exactly the three baseline-relevant lines "
    "(Protocol, Cipher, Verify return code) without claiming which one "
    "matters for this finding — the scanner's <font face='Courier'>"
    "rule_id</font> is what determines that. PASS is anchored to whichever "
    "line corresponds to the flagged property, so a clean handshake never "
    "masquerades as a clean baseline."))

# ── Change 4 ──────────────────────────────────────────────────────────────
story.append(Paragraph("4 · Port handling in validation commands", H2))
story.append(p(
    "Both in-scope <font face='Courier'>byRule</font> validations now "
    "extract the port from the URL with the same pattern the fallback "
    "uses, defaulting to 443 only when absent. No port is hard-coded for "
    "rules in scope; no port is invented when the URL does not carry one."))
story.append(kv_table([
    ("Pattern",
     "<font face='Courier'>HOST=$(printf %s {url} | sed -E "
     "'s#https?://([^/:]+).*#\\1#'); PORT=$(printf %s {url} | sed -E "
     "'s#https?://[^:/]+:?([0-9]*).*#\\1#'); openssl s_client -connect "
     "\"$HOST:${PORT:-443}\" -servername \"$HOST\"</font>"),
    ("Default behaviour",
     "URL <font face='Courier'>https://example.com/path</font> → connects "
     "to <font face='Courier'>example.com:443</font>."),
    ("Non-default port",
     "URL <font face='Courier'>https://example.com:8443/path</font> → "
     "connects to <font face='Courier'>example.com:8443</font>."),
    ("Applied to",
     "TLS fallback validation, <font face='Courier'>tls.no_certificate</font> "
     "validation, <font face='Courier'>tls.certificate_invalid</font> "
     "validation."),
    ("NOT applied to",
     "<font face='Courier'>tls.certificate_expired</font> and "
     "<font face='Courier'>tls.certificate_expiring_soon</font> remain "
     "untouched (out of scope for this pass)."),
]))

# ── Discipline confirmation ──────────────────────────────────────────────
story.append(Paragraph("No-assumptions confirmation", H2))
story.append(bullets([
    "<b>No new fields.</b> Every command consumes only <font face='Courier'>finding.url</font> via the existing <font face='Courier'>{url}</font> substitution (shell-quoted by <font face='Courier'>_shellQuote</font>).",
    "<b>No invented ports.</b> Port comes from the URL when present; falls back to 443 only when absent.",
    "<b>No bundled sub-cases.</b> <font face='Courier'>tls.certificate_invalid</font> cause and remediation no longer pre-empt which validation step failed.",
    "<b>No protocol-state misstatements.</b> <font face='Courier'>tls.no_certificate</font> no longer claims a handshake completes when no certificate is sent.",
    "<b>PASS/FAIL preserved.</b> Every validation still terminates in <font face='Courier'>&amp;&amp; echo PASS || echo FAIL</font> (or, for the fallback, an explicit PASS condition tied to whichever printed line corresponds to the flagged property).",
    "<b>Scope respected.</b> Other TLS rules, other categories, audience logic, and helpers were not touched.",
]))

# ── Build ────────────────────────────────────────────────────────────────
doc = SimpleDocTemplate(
    str(OUT), pagesize=LETTER,
    leftMargin=0.7 * inch, rightMargin=0.7 * inch,
    topMargin=0.7 * inch, bottomMargin=0.7 * inch,
    title="SiteWatch TLS Edge-Case Refinement",
)
doc.build(story)
print(f"Wrote {OUT} ({OUT.stat().st_size} bytes)")
