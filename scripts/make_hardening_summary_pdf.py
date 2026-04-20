"""Render the operator-grade Technical card hardening summary to PDF."""
from pathlib import Path
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib.enums import TA_LEFT
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, ListFlowable, ListItem, PageBreak
)

OUT = Path("exports/sitewatch_technical_hardening_summary.pdf")
OUT.parent.mkdir(parents=True, exist_ok=True)

styles = getSampleStyleSheet()
H1 = ParagraphStyle("H1", parent=styles["Heading1"], fontSize=18, spaceAfter=10)
H2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=13, spaceBefore=12, spaceAfter=6)
H3 = ParagraphStyle("H3", parent=styles["Heading3"], fontSize=11, spaceBefore=8, spaceAfter=4)
BODY = ParagraphStyle("Body", parent=styles["BodyText"], fontSize=10, leading=14, alignment=TA_LEFT)
CODE = ParagraphStyle("Code", parent=styles["BodyText"], fontName="Courier", fontSize=9, leading=12, textColor="#222")
META = ParagraphStyle("Meta", parent=styles["BodyText"], fontSize=8, textColor="#666")


def p(text):
    return Paragraph(text, BODY)


def bullets(items):
    return ListFlowable(
        [ListItem(Paragraph(t, BODY), leftIndent=12) for t in items],
        bulletType="bullet", leftIndent=14, bulletFontSize=8,
    )


story = []
story.append(Paragraph("SiteWatch — Operator-grade Technical Card Hardening", H1))
story.append(Paragraph(
    "Frontend-only hardening pass over <font face='Courier'>static/app.js</font>. "
    "No contract, scoring, or scanner-side changes; reuses existing fields only.", BODY,
))
story.append(Paragraph("Generated for ChatGPT review.", META))
story.append(Spacer(1, 12))

story.append(Paragraph("1. Audience leakage gate (D1)", H2))
story.append(p(
    "<font face='Courier'>_renderTechnicalCard</font> now returns an empty string when "
    "<font face='Courier'>_currentAudience() !== \"technical\"</font>, so operator-grade HTML "
    "is never present in a buyer's DOM. CSS hide alone leaks on print, DOM inspect, or if styles fail to load."
))
story.append(p(
    "Added a single <font face='Courier'>sw:audience-changed</font> listener that re-renders "
    "<b>both</b> surfaces that emit the technical card:"
))
story.append(bullets([
    "<font face='Courier'>renderFindings()</font> — the live findings list",
    "<font face='Courier'>renderScanDetail()</font> — scan-detail report cards",
]))
story.append(p(
    "The architect review specifically caught the scan-detail surface, which the initial fix had missed."
))

story.append(Paragraph("2. Buyer-field exclusion (D2)", H2))
story.append(p(
    "Removed buyer/executive copy from the operator surface so the technical card never restates marketing language as if it were operator evidence:"
))
story.append(bullets([
    "<font face='Courier'>_operatorImpact</font>: dropped <font face='Courier'>meta.impact</font>; reads only <font face='Courier'>meta.technical_impact</font>, falls back to category template.",
    "<font face='Courier'>_operatorRemediation</font>: dropped <font face='Courier'>finding.recommendation</font> entirely.",
]))
story.append(p(
    "Buyer/executive surfaces (lines ~1993, ~3182, ~3268) still legitimately use "
    "<font face='Courier'>finding.recommendation</font> — that is their correct data source."
))

story.append(Paragraph("3. Trust order with provenance (D3)", H2))
story.append(p(
    "<font face='Courier'>_operatorRemediation</font> now returns "
    "<font face='Courier'>{ text, source }</font> with strict trust order:"
))
story.append(bullets([
    "<b>scanner</b> — <font face='Courier'>metadata.remediation</font> (highest trust, scanner-native)",
    "<b>template</b> — <font face='Courier'>_TECH_BY_CATEGORY</font> entry (curated static text)",
    "<b>ai</b> — <font face='Courier'>parseAiSuggestion(...).how_to_fix</font> (last resort, badged)",
]))
story.append(p(
    "The renderer attaches <font face='Courier'>data-source</font> to the section and shows a visible "
    "\"AI-generated\" badge when the source is <i>ai</i>, signalling last-resort provenance."
))

story.append(Paragraph("4. Pinpoint correctness (D4–D6)", H2))
story.append(bullets([
    "New <font face='Courier'>_PATH_BASED_CATEGORIES</font> set (<i>content-exposure, info-disclosure, metadata</i>).",
    "<font face='Courier'>meta.path</font> no longer collapses into \"Affected route\" — it was being mis-labelled for path-anchored categories.",
    "Path-based categories now get a separate \"Affected file\" row pulled from <font face='Courier'>meta.path / meta.file / meta.artifact_path</font>.",
    "New <font face='Courier'>_pinpointHasEvidence</font> suppresses the Pinpoint section when the only row would be the asset name (decoration, not evidence).",
]))

story.append(Paragraph("5. References cleanup (D7)", H2))
story.append(p(
    "<font face='Courier'>_operatorReferences</font> now returns "
    "<font face='Courier'>{ items, hiddenCount }</font>:"
))
story.append(bullets([
    "Dedup by <font face='Courier'>label + href</font> to remove scanner-emitted duplicates.",
    "Cap at <b>6</b> visible references; renderer shows a <font face='Courier'>+N more</font> indicator for trimmed entries.",
]))

story.append(Paragraph("6. Dev observability", H2))
story.append(p(
    "Added one-shot <font face='Courier'>_warnUnmappedCategory(cat)</font> warning, gated on "
    "<font face='Courier'>window.SITEWATCH_DEBUG</font> so it is silent for end users. "
    "Surfaces categories that lack a <font face='Courier'>_TECH_BY_CATEGORY</font> entry during local development."
))

story.append(Paragraph("7. Tests &amp; environment", H2))
story.append(bullets([
    "OVERALL counters still 45 / 49 / 79 PASS — same as the pre-edit baseline.",
    "3 fail / 6 error items predate this change: nuclei <font face='Courier'>-jle</font> mock mismatch, "
    "<font face='Courier'>top_actions</font> schema, <font face='Courier'>[scanner_execution_failed]</font> prefix, "
    "and <font face='Courier'>SystemExit</font>-on-import in inline test runners.",
    "App restarted cleanly; <font face='Courier'>GET /</font> and <font face='Courier'>GET /app.js</font> both return HTTP 200.",
]))

story.append(Paragraph("Files touched", H2))
story.append(bullets([
    "<font face='Courier'>static/app.js</font> — all helper and renderer changes plus the audience re-render hook.",
]))

story.append(Paragraph("Constraints honoured", H2))
story.append(bullets([
    "No new scoring, analysis, or contract changes.",
    "Each layer reuses existing fields only; nothing fabricated.",
    "No audience leakage: technical HTML is gated in JS, not just CSS.",
    "Buyer-facing copy never appears as operator evidence.",
    "Remediation provenance is always explicit when the source is AI.",
]))

doc = SimpleDocTemplate(
    str(OUT), pagesize=LETTER,
    leftMargin=0.75 * inch, rightMargin=0.75 * inch,
    topMargin=0.75 * inch, bottomMargin=0.75 * inch,
    title="SiteWatch Technical Card Hardening Summary",
)
doc.build(story)
print(f"Wrote {OUT} ({OUT.stat().st_size} bytes)")
