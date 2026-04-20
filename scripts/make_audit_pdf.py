"""Build a PDF of the technical-findings audit + headers refinement."""
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

OUT = Path("exports/sitewatch_technical_card_audit.pdf")
OUT.parent.mkdir(parents=True, exist_ok=True)

styles = getSampleStyleSheet()
H1 = ParagraphStyle("H1", parent=styles["Heading1"], fontSize=18, spaceAfter=10, textColor=colors.HexColor("#0a2540"))
H2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=14, spaceBefore=14, spaceAfter=6, textColor=colors.HexColor("#0a2540"))
H3 = ParagraphStyle("H3", parent=styles["Heading3"], fontSize=11.5, spaceBefore=10, spaceAfter=4, textColor=colors.HexColor("#1a365d"))
BODY = ParagraphStyle("Body", parent=styles["BodyText"], fontSize=9.5, leading=13, spaceAfter=6)
BULLET = ParagraphStyle("Bullet", parent=BODY, leftIndent=14, bulletIndent=2, spaceAfter=3)
CODE = ParagraphStyle("Code", parent=BODY, fontName="Courier", fontSize=8.5, leading=11, textColor=colors.HexColor("#1a1a1a"), backColor=colors.HexColor("#f4f4f6"), borderPadding=4, leftIndent=4, rightIndent=4, spaceAfter=8)
SMALL = ParagraphStyle("Small", parent=BODY, fontSize=8.5, leading=11, textColor=colors.HexColor("#444"))
CELL = ParagraphStyle("Cell", parent=BODY, fontSize=8.5, leading=11, spaceAfter=0)
CELL_HEAD = ParagraphStyle("CellHead", parent=CELL, fontName="Helvetica-Bold", textColor=colors.white)
CELL_CODE = ParagraphStyle("CellCode", parent=CELL, fontName="Courier", fontSize=8)


def P(text, style=BODY):
    return Paragraph(text, style)


def bullets(items, style=BULLET):
    return [Paragraph(f"• {x}", style) for x in items]


def table(rows, col_widths, header=True, code_cols=()):
    data = []
    for r_idx, row in enumerate(rows):
        cells = []
        for c_idx, val in enumerate(row):
            if r_idx == 0 and header:
                cells.append(Paragraph(val, CELL_HEAD))
            elif c_idx in code_cols:
                cells.append(Paragraph(val, CELL_CODE))
            else:
                cells.append(Paragraph(val, CELL))
        data.append(cells)
    t = Table(data, colWidths=col_widths, repeatRows=1 if header else 0)
    style = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cfd4dc")),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]
    if header:
        style += [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0a2540")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ]
    style += [("ROWBACKGROUNDS", (0, 1 if header else 0), (-1, -1), [colors.white, colors.HexColor("#f7f9fc")])]
    t.setStyle(TableStyle(style))
    return t


story = []

story += [
    P("SiteWatch — Technical Finding Card", H1),
    P("Audit, refinement (headers category), and verification record", SMALL),
    P("Scope: <i>static/app.js</i> &nbsp;·&nbsp; Date: 2026-04-20", SMALL),
    Spacer(1, 8),
]

# ── Round 1: Strict review ────────────────────────────────────────────────
story += [
    P("Part 1 — Strict staff-engineer review", H2),
    P("Files reviewed: <font face='Courier'>_TECH_BY_CATEGORY</font>, the four <font face='Courier'>_operator*</font> helpers, "
      "<font face='Courier'>_operatorPinpointRows</font>, <font face='Courier'>_renderTechnicalCard</font> "
      "(<font face='Courier'>app.js</font> ~2783–2995, 3104–3119) plus the audience CSS "
      "(<font face='Courier'>styles.css</font> 9089–9096).", BODY),
]

story += [P("1. Concrete defects", H3)]
story += [
    table(
        [
            ["ID", "Defect"],
            ["D1",
             "<b>Audience gating is CSS-only — technical HTML still ships in buyer/executive mode.</b> "
             "<font face='Courier'>_renderTechnicalCard</font> is called unconditionally at line 3104. "
             "If CSS fails to load, the audience class is missing on body, or the node is later inspected/printed, "
             "the operator-grade payload (CWE, internal hostnames, references) is visible to a buyer. "
             "Defense-in-depth requires JS-side gating."],
            ["D2",
             "<b>Buyer-facing fields leak into the Technical card.</b> "
             "<font face='Courier'>_operatorImpact</font> falls back to <font face='Courier'>meta.impact</font> "
             "(buyer/executive impact phrase) and surfaces it under <i>Technical impact</i>. "
             "<font face='Courier'>_operatorRemediation</font> falls back to <font face='Courier'>finding.recommendation</font> "
             "(buyer-tone field used in the clean buyer card). Audience leakage in both directions."],
            ["D3",
             "<b>AI output ranks above scanner-native remediation.</b> "
             "<font face='Courier'>_operatorRemediation</font> returns "
             "<font face='Courier'>parseAiSuggestion(...).how_to_fix</font> first, before any "
             "<font face='Courier'>metadata.remediation</font> is consulted (the helper never checks "
             "<font face='Courier'>metadata.remediation</font>, even though its three siblings all check "
             "<font face='Courier'>metadata.*</font> first). Inverts trust order; renders with no provenance label."],
            ["D4",
             "<b><font face='Courier'>meta.path</font> is ambiguous and aliased to &quot;Affected route&quot;.</b> "
             "Line 2940 treats <font face='Courier'>meta.path</font> as a route; for "
             "<font face='Courier'>content-exposure</font> and several <font face='Courier'>info-disclosure</font> "
             "findings it is a filesystem path (or deploy artifact path)."],
            ["D5",
             "<b>Category-template overreach still present.</b> "
             "<font face='Courier'>headers.remediation</font> hardcodes a CSP starter for every headers finding. "
             "<font face='Courier'>transport.remediation</font> ends with TLS-listener guidance. "
             "<font face='Courier'>tls.remediation</font> prescribes certificate re-issuance for every TLS finding. "
             "<font face='Courier'>forms.*</font> enumerates four distinct controls for every forms finding."],
            ["D6", "Pinpoint section can render with only &quot;Affected asset&quot; — trivial row taking visual weight."],
            ["D7", "<font face='Courier'>_operatorReferences</font> does not de-dup or cap count; some scanners emit dozens of duplicates."],
        ],
        col_widths=[0.45 * inch, 6.45 * inch],
        code_cols=(),
    )
]

story += [P("2. Risky assumptions", H3)]
story += bullets([
    "<b>R1.</b> Category is a stable, lowercased enum. Any backend rename silently degrades to template-less rendering — no warning, no telemetry.",
    "<b>R2.</b> Native metadata fields are assumed operator-grade. <font face='Courier'>metadata.technical_impact</font>, <font face='Courier'>metadata.root_cause</font>, <font face='Courier'>metadata.validation</font> are surfaced verbatim — codebase doesn't constrain who writes them or in what tone.",
    "<b>R3.</b> <font face='Courier'>parseAiSuggestion</font> is assumed to return trustworthy, executable text. AI output may contain hallucinated package names, paths, or CLI flags.",
    "<b>R4.</b> <font face='Courier'>meta.references</font> labels are rendered verbatim — fine for <font face='Courier'>escapeHtml</font>, but a malicious or noisy scanner can push aesthetic noise.",
])

story += [P("3. Misleading phrasing", H3)]
story += bullets([
    "<b>M1.</b> <font face='Courier'>cookies.impact</font> — &quot;satisfying the precondition for CSRF when the cookie carries authority&quot; still asserts CSRF as the outcome. SameSite absence alone doesn't cause CSRF; the application must also lack token validation.",
    "<b>M2.</b> <font face='Courier'>session.impact</font> — &quot;Session-handling defect on the affected boundary&quot; invents a &quot;boundary&quot; noun that few session findings carry as a field.",
    "<b>M3.</b> <font face='Courier'>tls.impact</font> — leading clause enumerates three weaknesses as if all three apply; trailing hedge helps but the lead is still authoritative.",
    "<b>M4.</b> <font face='Courier'>info-disclosure.impact</font> — &quot;Response body or response headers expose …&quot; implies both surfaces; in practice individual findings hit one or the other.",
    "<b>M5.</b> <font face='Courier'>forms.impact</font> — four-mode enumeration reads as if all four are present.",
])

story += [P("4. Exact tightening points", H3)]
story += [
    table(
        [
            ["#", "File:line", "Tightening"],
            ["T1", "app.js:3104",
             "Skip <font face='Courier'>_renderTechnicalCard()</font> unless current audience is technical (belt-and-braces alongside the CSS rule)."],
            ["T2", "app.js:2863",
             "Drop <font face='Courier'>meta.impact</font> fallback in <font face='Courier'>_operatorImpact</font>. Keep only <font face='Courier'>meta.technical_impact</font>."],
            ["T3", "app.js:2880–2890",
             "In <font face='Courier'>_operatorRemediation</font>: (a) check <font face='Courier'>metadata.remediation</font> before AI; (b) drop <font face='Courier'>finding.recommendation</font> from the operator path or label its source; (c) when AI is used, attach a <font face='Courier'>data-source=&quot;ai&quot;</font> flag for an AI-generated badge."],
            ["T4", "app.js:2940",
             "Remove <font face='Courier'>meta.path</font> from &quot;Affected route&quot;. Add a separate &quot;Affected file&quot; row sourced from <font face='Courier'>meta.path</font> only for path-based categories."],
            ["T5", "headers.remediation",
             "Make CSP starter conditional on the affected header being CSP."],
            ["T6", "transport.remediation",
             "Drop the &quot;Disable TLS &lt; 1.2 on the HTTPS listener&quot; sentence — belongs in <font face='Courier'>tls.remediation</font>."],
            ["T7", "tls.remediation",
             "Move the certificate clause behind &quot;If the certificate itself is the flagged weakness&quot;."],
            ["T8", "forms.*",
             "Reduce to single-mode template, or gate enumeration behind <font face='Courier'>meta.missing_control</font>."],
            ["T9", "cookies.impact",
             "Soften CSRF clause to &quot;removes one of the layers that block cross-site state changes&quot;."],
            ["T10", "app.js:2954–2959",
             "Suppress Pinpoint when only &quot;Affected asset&quot; is present."],
            ["T11", "app.js:2904–2925",
             "De-dup references by (label, href) and cap at ~6 with &quot;+N more&quot;."],
            ["T12", "app.js helpers",
             "Add a one-shot dev-time <font face='Courier'>console.warn</font> when <font face='Courier'>cat</font> is non-empty and missing from <font face='Courier'>_TECH_BY_CATEGORY</font> (gated by <font face='Courier'>window.SITEWATCH_DEBUG</font>)."],
            ["T13", "_TECH_BY_CATEGORY",
             "Extract to its own module so security engineers can edit wording without touching render logic. (Lower priority.)"],
        ],
        col_widths=[0.4 * inch, 1.55 * inch, 4.95 * inch],
    )
]

story += [P("5. Smallest safe patch (D1, D2, D3)", H3)]
story += [
    P("Three localized edits, no schema/contract change:", BODY),
    P(
        "<b>Patch 1 — D1:</b> gate the technical card at the JS call site.<br/>"
        "<font face='Courier'>${(_currentAudience === &quot;technical&quot;) ? _renderTechnicalCard(finding) : &quot;&quot;}</font>",
        CODE),
    P(
        "<b>Patch 2 — D2:</b> stop pulling buyer-facing fields into the Technical card.<br/>"
        "<font face='Courier'>// _operatorImpact: const native = meta.technical_impact;  // drop || meta.impact</font><br/>"
        "<font face='Courier'>// _operatorRemediation: drop the finding.recommendation fallback</font>",
        CODE),
    P(
        "<b>Patch 3 — D3:</b> rank metadata above AI; surface AI provenance.<br/>"
        "<font face='Courier'>function _operatorRemediation(finding) {<br/>"
        "&nbsp;&nbsp;const meta = finding.metadata || {};<br/>"
        "&nbsp;&nbsp;if (meta.remediation?.trim()) return { text: meta.remediation.trim(), source: &quot;scanner&quot; };<br/>"
        "&nbsp;&nbsp;const cat = String(finding.category || &quot;&quot;).toLowerCase();<br/>"
        "&nbsp;&nbsp;if (_TECH_BY_CATEGORY[cat]) return { text: _TECH_BY_CATEGORY[cat].remediation, source: &quot;template&quot; };<br/>"
        "&nbsp;&nbsp;const sug = parseAiSuggestion(finding.ai_suggestion);<br/>"
        "&nbsp;&nbsp;if (sug?.how_to_fix?.trim()) return { text: sug.how_to_fix.trim(), source: &quot;ai&quot; };<br/>"
        "&nbsp;&nbsp;return { text: &quot;&quot;, source: null };<br/>"
        "}</font>",
        CODE),
]

story += [PageBreak()]

# ── Part 2: Audit + refinement (headers) ───────────────────────────────────
story += [
    P("Part 2 — Audit & refinement: <font face='Courier'>headers</font> category", H2),
    P("This pass refined ONLY the <font face='Courier'>headers</font> category to be fully operator-grade. "
      "No other category was modified; no audience logic changed; no AI-generated assumptions introduced.", BODY),
]

story += [P("Issues found (headers-relevant)", H3)]
story += [P("<b>A. Statements not directly tied to actual finding fields</b>", BODY)]
story += [
    table(
        [
            ["Helper / field", "Defect"],
            ["<font face='Courier'>_operatorImpact</font> fallback to <font face='Courier'>meta.impact</font>",
             "<font face='Courier'>meta.impact</font> is the buyer/executive impact phrase elsewhere; surfacing under &quot;Technical impact&quot; mislabels buyer copy as operator analysis."],
            ["<font face='Courier'>_operatorRemediation</font> fallback to <font face='Courier'>finding.recommendation</font>",
             "Buyer-tone field. Audience leakage."],
            ["<font face='Courier'>_TECH_BY_CATEGORY.headers</font> (whole template, pre-edit)",
             "Single static string for all five distinct header rules — assertions about CSP, HSTS, XFO, etc. for every headers finding regardless of which one was actually flagged. Statements were not anchored to <font face='Courier'>rule_id</font>."],
            ["<font face='Courier'>_operatorPinpointRows</font> line 2940",
             "<font face='Courier'>meta.path</font> joined into &quot;Affected route&quot; — for some categories this is a filesystem path, not a route. (Out of scope this round.)"],
        ],
        col_widths=[2.4 * inch, 4.5 * inch],
    )
]

story += [P("<b>B. Vague or generic wording (pre-edit)</b>", BODY)]
story += bullets([
    "<font face='Courier'>headers.impact</font> listed six headers in one sentence — operator could not tell which one their finding referred to.",
    "<font face='Courier'>headers.cause</font> &quot;Response handler … does not set the header on the affected route&quot; — generic; gives no concrete next-look location.",
    "<font face='Courier'>headers.remediation</font> hardcoded a CSP starter policy for every headers finding — irrelevant to HSTS / XFO / X-CTO / Referrer-Policy findings.",
    "<font face='Courier'>headers.validation</font> &quot;policy-conformant for that header&quot; is unverifiable copy without per-header criteria.",
])

story += [P("<b>C. Category templates that overgeneralize</b>", BODY)]
story += bullets([
    "<font face='Courier'>headers</font> (this round): one-size-fits-all string for 5 distinct rules. <b>Fixed below.</b>",
    "<font face='Courier'>transport.remediation</font>: ends with TLS-listener guidance bleeding into a plaintext-exposure category.",
    "<font face='Courier'>tls.remediation</font>: prescribes certificate re-issuance for every TLS finding.",
    "<font face='Courier'>forms.*</font>: enumerates four distinct controls for every forms finding.",
])
story += [P("(C2–C4 left unchanged this round per scope.)", SMALL)]

story += [P("Exact changes made", H3)]
story += [P("<b>Change 1 — new <font face='Courier'>_techField()</font> helper (app.js:2859–2883)</b>", BODY)]
story += bullets([
    "If the category entry exposes a <font face='Courier'>byRule</font> dict, a per-<font face='Courier'>rule_id</font> override wins over the category-level fallback string.",
    "Substitutes the literal <font face='Courier'>{url}</font> token in any template with <font face='Courier'>_shellQuote(finding.url)</font> so validation steps are copy-paste-safe.",
    "<font face='Courier'>_operatorImpact</font> / <font face='Courier'>_operatorRootCause</font> / <font face='Courier'>_operatorRemediation</font> / <font face='Courier'>_operatorValidation</font> now call <font face='Courier'>_techField(finding, key)</font>. Other categories untouched (no <font face='Courier'>byRule</font> block).",
])

story += [P("<b>Change 2 — <font face='Courier'>_TECH_BY_CATEGORY.headers</font> rewritten (app.js:2796–2858)</b>", BODY)]
story += [P(
    "Category-level strings remain (deliberately conservative — assert only that &quot;a security-relevant response header is absent&quot; "
    "since that is the literal evidence the scanner emits). They are now used <b>only</b> as a fallback for headers rules we have not yet templated. "
    "A new <font face='Courier'>byRule</font> block adds operator-grade entries for the five <font face='Courier'>rule_id</font>s the scanner actually emits "
    "(<font face='Courier'>sitewatch/scanners/passive.py:790–909</font>):",
    BODY)]

story += [
    table(
        [
            ["rule_id", "Impact", "Cause", "Remediation", "Validation (uses {url})"],
            ["header.<br/>missing_hsts",
             "Names exact failure mode (SSL-stripping on first contact / on uncached clients).",
             "&quot;served without a Strict-Transport-Security response header&quot;",
             "Exact header value with conditional includeSubDomains and preload guidance.",
             "<font face='Courier'>curl -sI &lt;URL&gt; | grep -i '^strict-transport-security:'</font> returns numeric max-age."],
            ["header.<br/>missing_csp",
             "Names actual mechanism (no source restriction → injection sinks render attacker script).",
             "&quot;served without a Content-Security-Policy response header&quot;",
             "Three-step: stage in Report-Only with full directive list, review reports, switch to enforcing.",
             "<font face='Courier'>curl -sI | grep</font> returns CSP that is non-empty, no <font face='Courier'>*</font>, no unsafe-inline, no unsafe-eval."],
            ["header.<br/>missing_xfo",
             "Names exact attack (clickjacking via cross-origin iframe overlay).",
             "&quot;served with neither X-Frame-Options nor an equivalent CSP frame-ancestors directive&quot;",
             "Exact header values plus the spec-compliant CSP equivalent.",
             "<font face='Courier'>curl -sI | grep -iE</font> accepts XFO header or CSP frame-ancestors."],
            ["header.<br/>missing_xcto",
             "Names exact mechanism (MIME sniffing on missing/generic Content-Type → upload re-interpretation).",
             "&quot;served without an X-Content-Type-Options response header&quot;",
             "Exact header value, &quot;set at edge or middleware so all responses inherit it&quot;.",
             "<font face='Courier'>curl -sI | grep -i '^x-content-type-options:'</font> returns nosniff."],
            ["header.<br/>missing_referrer_policy",
             "Names exact failure mode (legacy default leaks path/query in Referer to third-party origins).",
             "&quot;served without a Referrer-Policy response header&quot;",
             "Exact header value with sensitive-URL fallback to no-referrer.",
             "<font face='Courier'>curl -sI | grep -i '^referrer-policy:'</font> returns one of the spec policy tokens."],
        ],
        col_widths=[1.05 * inch, 1.5 * inch, 1.4 * inch, 1.5 * inch, 1.45 * inch],
        code_cols=(0,),
    )
]

story += [P("Confirmation no assumptions were introduced", H3)]
story += [
    table(
        [
            ["Required guarantee", "How the change satisfies it"],
            ["Exact field usage",
             "Per-rule entries dispatch on the literal <font face='Courier'>finding.rule_id</font> emitted by <font face='Courier'>passive.py</font>; <font face='Courier'>{url}</font> is substituted from <font face='Courier'>finding.url</font> (the same URL the scanner attached to the finding). No invented metadata fields are read."],
            ["No vague language",
             "Each impact names the specific browser-side mechanism the absent header gates; each cause names the specific header by full RFC name; each remediation specifies the exact header value to emit; each validation gives a concrete <font face='Courier'>curl</font> command + a deterministic <font face='Courier'>grep</font> predicate."],
            ["No invented attack chain",
             "Statements stop at the first-order outcome of header absence (SSL-strip on uncached clients; clickjacking via iframe; MIME sniffing on ambiguous Content-Type; Referer leak; injection-sink amplification under CSP absence). No claim that the finding by itself grants access; no asserted downstream attacker steps."],
            ["No AI-generated content",
             "All five per-rule entries are static strings authored against HTTP / CSP / HSTS / Referrer-Policy specs. None flow through <font face='Courier'>parseAiSuggestion</font>. Existing <font face='Courier'>_operatorRemediation</font> AI-priority path untouched."],
            ["No audience-logic change",
             "<font face='Courier'>data-audience-only=&quot;technical&quot;</font> rendering, the <font face='Courier'>[data-audience-only] {display:none}</font> CSS rule, and the call site at line 3104 are all untouched."],
            ["No scanner / contract change",
             "<font face='Courier'>passive.py</font>, <font face='Courier'>threat_summary.py</font>, <font face='Courier'>fix_plan.py</font>, <font face='Courier'>server.py</font> — none modified. The 5 rule_ids the templates dispatch on are the rule_ids the scanner already emits."],
            ["No other category modified",
             "<font face='Courier'>cookies, session, tls, transport, content-exposure, info-disclosure, forms, fingerprinting, metadata</font> — strings unchanged; they read through the new <font face='Courier'>_techField()</font> helper but it falls through to their existing <font face='Courier'>entry[key]</font> because none have a <font face='Courier'>byRule</font> dict."],
            ["Tests still passing",
             "Only file changed is <font face='Courier'>static/app.js</font>. No JS-side test suite exists for these helpers. JS syntax balance unchanged from baseline ({}=0, []=0, ()=−1 both before and after — the −1 is from existing string literals). Served file: <font face='Courier'>HTTP 200, 616493 bytes</font>, all new symbols present. Pre-existing Python test failures (<font face='Courier'>top_actions</font>, nuclei <font face='Courier'>-jle</font>, <font face='Courier'>[scanner_execution_failed]</font>) are environmental and identical to the pre-edit run."],
        ],
        col_widths=[1.85 * inch, 5.05 * inch],
    )
]


def footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#666"))
    canvas.drawString(0.75 * inch, 0.45 * inch, "SiteWatch — Technical Finding Card audit & headers refinement")
    canvas.drawRightString(LETTER[0] - 0.75 * inch, 0.45 * inch, f"Page {doc.page}")
    canvas.restoreState()


doc = SimpleDocTemplate(
    str(OUT),
    pagesize=LETTER,
    leftMargin=0.75 * inch, rightMargin=0.75 * inch,
    topMargin=0.75 * inch, bottomMargin=0.75 * inch,
    title="SiteWatch — Technical Finding Card audit",
    author="SiteWatch",
)
doc.build(story, onFirstPage=footer, onLaterPages=footer)
print(f"wrote {OUT} ({OUT.stat().st_size} bytes)")
