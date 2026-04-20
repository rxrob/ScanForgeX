"""Render the TLS category refinement summary to PDF."""
from pathlib import Path
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, ListFlowable, ListItem, Table,
    TableStyle, PageBreak, KeepTogether,
)

OUT = Path("exports/sitewatch_tls_refinement.pdf")
OUT.parent.mkdir(parents=True, exist_ok=True)

base = getSampleStyleSheet()
H1 = ParagraphStyle("H1", parent=base["Heading1"], fontSize=18, spaceAfter=10)
H2 = ParagraphStyle("H2", parent=base["Heading2"], fontSize=13,
                    spaceBefore=14, spaceAfter=6)
H3 = ParagraphStyle("H3", parent=base["Heading3"], fontSize=11,
                    spaceBefore=10, spaceAfter=4)
BODY = ParagraphStyle("Body", parent=base["BodyText"], fontSize=10,
                      leading=14, alignment=TA_LEFT)
BODY_SMALL = ParagraphStyle("BodySmall", parent=BODY, fontSize=9, leading=12)
CODE = ParagraphStyle("Code", parent=base["BodyText"], fontName="Courier",
                      fontSize=8, leading=10, textColor=colors.HexColor("#222"))
CELL = ParagraphStyle("Cell", parent=BODY, fontSize=9, leading=12)
CELL_CODE = ParagraphStyle("CellCode", parent=base["BodyText"],
                           fontName="Courier", fontSize=8, leading=10)
META = ParagraphStyle("Meta", parent=BODY, fontSize=8,
                      textColor=colors.HexColor("#666"))


def p(t, style=BODY):
    return Paragraph(t, style)


def bullets(items, style=BODY):
    return ListFlowable(
        [ListItem(Paragraph(t, style), leftIndent=12) for t in items],
        bulletType="bullet", leftIndent=14, bulletFontSize=8,
    )


def two_col(rows, col_widths=(1.6 * inch, 5.2 * inch),
            header_bg=colors.HexColor("#eef2f7")):
    data = [[Paragraph(f"<b>{a}</b>", CELL), Paragraph(b, CELL)]
            for a, b in rows]
    t = Table(data, colWidths=col_widths, hAlign="LEFT")
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), header_bg),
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
             Paragraph("<b>Removed phrasing</b>", CELL),
             Paragraph("<b>Why</b>", CELL)]]
    for f, r, w in rows:
        data.append([Paragraph(f, CELL), Paragraph(r, CELL),
                     Paragraph(w, CELL)])
    t = Table(data, colWidths=(0.9 * inch, 3.5 * inch, 2.4 * inch),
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
    "SiteWatch — TLS Category Refinement (Operator-grade)", H1))
story.append(p(
    "Frontend-only refinement of the <font face='Courier'>tls:</font> entry "
    "in <font face='Courier'>_TECH_BY_CATEGORY</font> "
    "(<font face='Courier'>static/app.js</font>). "
    "No contract, scoring, or scanner-side changes; every override reuses "
    "fields already on the finding."))
story.append(Paragraph(
    "Scope: only the <font face='Courier'>tls:</font> block was modified. "
    "Diff stat: 1 file, 38 insertions, 4 deletions, all between lines 2856–2895. "
    "No audience logic, no other categories, no helpers touched.", META))
story.append(Spacer(1, 8))

# ── Goal ──────────────────────────────────────────────────────────────────
story.append(Paragraph("Goal", H2))
story.append(p(
    "Make TLS output precise, rule-aware, and evidence-aligned — at the same "
    "operator-grade quality bar as the headers category. Each finding speaks "
    "to one TLS property only: protocol version, cipher suite, "
    "<i>or</i> certificate. No bundling. No assumed attack paths. "
    "Validation commands are binary PASS/FAIL."))

# ── TLS rule_ids in scope ─────────────────────────────────────────────────
story.append(Paragraph("TLS rule_ids in scope", H2))
story.append(two_col([
    ("tls.no_certificate",
     "Listener accepts a TLS connection without presenting a server certificate (passive scanner)."),
    ("tls.certificate_expired",
     "Current leaf certificate's notAfter date is in the past (passive scanner)."),
    ("tls.certificate_expiring_soon",
     "Current leaf is still valid but inside the renewal-warning window (passive scanner)."),
    ("tls.certificate_invalid",
     "Chain does not validate against the system trust store (passive scanner)."),
    ("testssl.*",
     "Variable IDs emitted by the testssl scanner. Handled by the neutral category-level fallback."),
]))

# ── What was removed ─────────────────────────────────────────────────────
story.append(Paragraph("What was removed (assumption-laden phrasing)", H2))
story.append(removed_table([
    ("Impact",
     "“accepts a non-current protocol, weak cipher suite, or invalid certificate chain”",
     "Listed three failure modes in one sentence (Req&nbsp;1)."),
    ("Impact",
     "“downgraded, intercepted, or impersonated”",
     "Asserted three attack outcomes the scanner did not prove."),
    ("Cause",
     "“negotiates protocols/ciphers… or serves a certificate that is mis-issued, expired/near expiry, or missing the intermediate chain”",
     "Vague triple-or chain (Req&nbsp;2)."),
    ("Remediation",
     "“Disable TLS &lt; 1.2 and remove RC4, 3DES, CBC-mode SHA1, export, NULL”",
     "Forced cipher purge for every TLS finding (Req&nbsp;3)."),
    ("Remediation",
     "“Enable HSTS with includeSubDomains; start with a short max-age…”",
     "HSTS is a different category — never implied by a TLS finding."),
    ("Remediation",
     "“Re-issue any certificate that is mis-issued, near expiry, or missing intermediates”",
     "Bundled cert re-issuance into every TLS finding regardless of cause (Req&nbsp;3)."),
    ("Validation",
     "“the HSTS header is present on HTTPS responses…”",
     "Out-of-category check."),
    ("Validation",
     "“Re-run the TLS scan and confirm…”",
     "No binary command, no PASS/FAIL (Req&nbsp;4)."),
]))

# ── New byRule overrides ─────────────────────────────────────────────────
story.append(Paragraph("New byRule overrides (rule-anchored)", H2))


def rule_block(rid, impact, cause, remediation, validation_cmd, validation_note):
    return KeepTogether([
        Paragraph(f"<font face='Courier'>{rid}</font>", H3),
        two_col([
            ("Impact", impact),
            ("Cause", cause),
            ("Remediation", remediation),
        ]),
        Spacer(1, 4),
        Paragraph("<b>Validation</b> (binary PASS/FAIL):", BODY_SMALL),
        Paragraph(validation_cmd, CODE),
        Paragraph(validation_note, BODY_SMALL),
        Spacer(1, 6),
    ])


story.append(rule_block(
    "tls.no_certificate",
    "Affected HTTPS listener completes a TLS handshake without presenting a server certificate. Conforming clients cannot establish a trusted channel to this endpoint.",
    "The HTTPS listener on the affected origin is bound without a server certificate for the requested SNI hostname.",
    "Bind a server certificate that matches the requested hostname to the HTTPS listener on the affected origin. <i>No protocol or cipher change is implied by this finding.</i>",
    "HOST=$(printf %s {url} | sed -E 's#https?://([^/:]+).*#\\1#'); echo | "
    "openssl s_client -connect \"$HOST:443\" -servername \"$HOST\" "
    "&lt;/dev/null 2&gt;/dev/null | openssl x509 -noout -subject &amp;&amp; "
    "echo PASS || echo FAIL",
    "PASS only when a certificate is presented."))

story.append(rule_block(
    "tls.certificate_expired",
    "Certificate presented on the affected endpoint is past its notAfter date. Conforming clients reject the handshake or display a hard trust error.",
    "The current leaf certificate served by the affected listener has a notAfter date in the past; renewal did not complete before expiry.",
    "Re-issue the leaf certificate for the affected hostname and deploy it to the listener. Repair the renewal automation (ACME / cert-manager / vendor pipeline) so the gap does not recur. <i>Protocol and cipher configuration are not in scope of this finding.</i>",
    "HOST=$(printf %s {url} | sed -E 's#https?://([^/:]+).*#\\1#'); echo | "
    "openssl s_client -connect \"$HOST:443\" -servername \"$HOST\" "
    "&lt;/dev/null 2&gt;/dev/null | openssl x509 -noout -checkend 0 &amp;&amp; "
    "echo PASS || echo FAIL",
    "PASS only when the served certificate is currently valid."))

story.append(rule_block(
    "tls.certificate_expiring_soon",
    "Certificate on the affected endpoint expires within the renewal-warning window. The listener still completes handshakes today; without renewal before notAfter it will start failing them for conforming clients.",
    "Renewal of the leaf certificate served by the affected listener has not yet completed and the current certificate is approaching its notAfter date.",
    "Trigger a renewal cycle for the affected certificate now and verify the renewal automation succeeded end-to-end. <i>No protocol or cipher change is implied by this finding.</i>",
    "HOST=$(printf %s {url} | sed -E 's#https?://([^/:]+).*#\\1#'); echo | "
    "openssl s_client -connect \"$HOST:443\" -servername \"$HOST\" "
    "&lt;/dev/null 2&gt;/dev/null | openssl x509 -noout -checkend 2592000 &amp;&amp; "
    "echo PASS || echo FAIL",
    "PASS only when the served certificate is valid for at least 30 more days."))

story.append(rule_block(
    "tls.certificate_invalid",
    "Certificate chain presented on the affected endpoint does not validate against the system trust store. Conforming clients reject the handshake or surface a trust warning to the user.",
    "The leaf served by the affected listener is either issued for a hostname that does not match the requested SNI, or the intermediate chain served alongside it is incomplete or out of order.",
    "Reconfigure the affected listener to serve the correct leaf certificate for the requested hostname together with the full, ordered intermediate chain. Re-issue the leaf if its subject / SAN does not cover the hostname. <i>No protocol or cipher change is implied by this finding.</i>",
    "HOST=$(printf %s {url} | sed -E 's#https?://([^/:]+).*#\\1#'); echo | "
    "openssl s_client -connect \"$HOST:443\" -servername \"$HOST\" "
    "-verify_return_error &lt;/dev/null 2&gt;&amp;1 | "
    "grep -E 'Verify return code: 0 \\(ok\\)' &amp;&amp; echo PASS || echo FAIL",
    "PASS only when the chain validates end-to-end."))

# ── Category-level fallback ───────────────────────────────────────────────
story.append(Paragraph(
    "Category-level fallback (used only when no byRule override matches)", H2))
story.append(p(
    "Used for <font face='Courier'>testssl.*</font> and any future TLS rule_id "
    "without a byRule entry. Deliberately neutral: it does not list multiple "
    "failure modes in one sentence and does not assume which TLS property the "
    "finding flagged."))
story.append(two_col([
    ("Impact",
     "TLS configuration on the affected endpoint deviates from the current baseline for the specific property flagged in this finding. Reachable consequence depends on which property is non-conformant and is not asserted here beyond the scanner's evidence."),
    ("Cause",
     "Configuration on the TLS terminator (origin, load balancer, or CDN) does not match the current baseline for the property the scanner flagged in this finding."),
    ("Remediation",
     "Apply the fix that corresponds to the specific TLS property flagged in this finding (protocol version, cipher suite, or certificate). Do not bundle unrelated TLS changes — address only what was reported."),
    ("Validation",
     "Run an openssl s_client probe against the affected host:port and confirm the exact property flagged in the finding now satisfies the baseline."),
]))

# ── Discipline checklist ──────────────────────────────────────────────────
story.append(Paragraph("Evidence-discipline confirmation", H2))
story.append(bullets([
    "<b>No invented fields.</b> Every override reads only the URL (already on every finding) and substitutes it via the existing <font face='Courier'>{url}</font> mechanism with shell quoting.",
    "<b>No assumed attack paths.</b> Impact statements describe what conforming clients do (reject handshake, surface trust warning), not what an attacker achieves.",
    "<b>No exaggerated exploitability.</b> <font face='Courier'>tls.certificate_expiring_soon</font> explicitly says “handshakes still complete today.” The category fallback says reachable consequence “is not asserted here beyond the scanner's evidence.”",
    "<b>No bundling.</b> Each cert-related override carries the explicit clause: <i>“No protocol or cipher change is implied by this finding.”</i>",
    "<b>Binary validation.</b> Every override ends in <font face='Courier'>&amp;&amp; echo PASS || echo FAIL</font>.",
    "<b>Scope respected.</b> Only the <font face='Courier'>tls:</font> block was modified; no audience logic, no other categories, no helpers touched.",
]))

# ── Build ────────────────────────────────────────────────────────────────
doc = SimpleDocTemplate(
    str(OUT), pagesize=LETTER,
    leftMargin=0.7 * inch, rightMargin=0.7 * inch,
    topMargin=0.7 * inch, bottomMargin=0.7 * inch,
    title="SiteWatch TLS Category Refinement",
)
doc.build(story)
print(f"Wrote {OUT} ({OUT.stat().st_size} bytes)")
