"""Render the buyer-trial tenant-isolation hardening summary to PDF."""
from pathlib import Path
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_LEFT
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, ListFlowable, ListItem, Table,
    TableStyle, PageBreak,
)
from reportlab.lib import colors

OUT = Path("exports/sitewatch_tenant_isolation_hardening.pdf")
OUT.parent.mkdir(parents=True, exist_ok=True)

styles = getSampleStyleSheet()
H1 = ParagraphStyle("H1", parent=styles["Heading1"], fontSize=18, spaceAfter=10)
H2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=13, spaceBefore=12, spaceAfter=6)
H3 = ParagraphStyle("H3", parent=styles["Heading3"], fontSize=11, spaceBefore=8, spaceAfter=4)
BODY = ParagraphStyle("Body", parent=styles["BodyText"], fontSize=10, leading=14, alignment=TA_LEFT)
CODE = ParagraphStyle("Code", parent=styles["BodyText"], fontName="Courier", fontSize=9, leading=12, textColor="#222")
META = ParagraphStyle("Meta", parent=styles["BodyText"], fontSize=8, textColor="#666")


def p(t): return Paragraph(t, BODY)
def c(t): return f"<font face='Courier'>{t}</font>"
def bullets(items):
    return ListFlowable(
        [ListItem(Paragraph(t, BODY), leftIndent=12) for t in items],
        bulletType="bullet", leftIndent=14, bulletFontSize=8,
    )


story = []
story.append(Paragraph("SiteWatch — Buyer-Trial Tenant-Isolation Hardening", H1))
story.append(Paragraph(
    "Platform-layer fix pack closing every cross-tenant IDOR / aggregate-leak "
    "path surfaced by the buyer mock-trial (F-01..F-07) and architect review "
    "rounds 1–8. Backend-only changes in " + c("sitewatch/server.py") + " and "
    + c("sitewatch/db.py") + "; no contract or UI changes.", BODY,
))
story.append(Paragraph("Generated for ChatGPT review.", META))
story.append(Spacer(1, 12))

# ---------------------------------------------------------------- F-series
story.append(Paragraph("1. Original buyer-trial blockers (F-01 .. F-07)", H2))
data = [
    ["ID", "Issue", "Resolution"],
    ["F-01", "Cross-tenant asset / scan visibility on list endpoints",
     "list_assets / list_scans now use _tenant_clause(viewer_user_id, viewer_role)."],
    ["F-02", "Cross-tenant asset/scan/finding/share access by id",
     "user_can_access_asset gate + uniform 404 across every by-id route."],
    ["F-03", "Self-registration auto-promoted to admin",
     "Registration defaults to analyst; first-user bootstrap remains admin."],
    ["F-04", "/api/users readable by any authenticated caller",
     "Now gated on user.manage (admin-only)."],
    ["F-05", "Verification gate bypass on unverified assets",
     "_run_asset_verification + _asset_verification_detail enforce ownership."],
    ["F-06", "Export routes (PDF / JSON / TXT) reachable cross-tenant",
     "_scan_export_authorized helper added to all three export paths."],
    ["F-07", "Findings double-counted on dashboard",
     "Dashboard finding aggregate uses DISTINCT(rule_id, asset_id)."],
]
t = Table(data, colWidths=[0.45*72, 2.6*72, 3.5*72])
t.setStyle(TableStyle([
    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef")),
    ("FONT", (0, 0), (-1, 0), "Helvetica-Bold", 9),
    ("FONT", (0, 1), (-1, -1), "Helvetica", 9),
    ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
    ("LEFTPADDING", (0, 0), (-1, -1), 4),
    ("RIGHTPADDING", (0, 0), (-1, -1), 4),
]))
story.append(t)

# ---------------------------------------------------------------- Round 1-3
story.append(Paragraph("2. Architect rounds 1–3 — DB & helper layer", H2))
story.append(bullets([
    "Added " + c("_scan_export_authorized") + " and " + c("_finding_authorized") +
    " helpers; viewer-scoped " + c("/api/findings") + " and every list/detail route.",
    c("_load_authorized_finding") + " gates every by-id finding endpoint "
    "(history, status, assignee, comments, verify-scan, ticket, ticket-refresh, "
    "ai-suggest, ai-edit).",
    c("_share_scope_authorized") + " gates every share endpoint including "
    + c("_share_access_log") + "; " + c("_revoke_report_share") +
    " verifies share_id belongs to the path scan_id.",
    "Dashboard " + c("remediation_widget") + " SQL now joins on " + c("_tenant_clause") + ".",
    c("user_can_access_asset") + " no longer grants the NULL-owner bypass "
    "(admin-only now); " + c("_run_asset_verification") + " enforces ownership.",
    c("_seed_demo_workspace") + " and " + c("_ensure_test_target_asset") +
    " stamp " + c("owner_user_id") + " (seeding admin / first admin).",
    c("list_remediation_tasks") + ", " + c("compute_identity_exposure_level")
    + ", " + c("compute_remediation_trend") + " accept viewer params.",
]))

# ---------------------------------------------------------------- Round 4
story.append(Paragraph("3. Round 4 — trust-share IDOR", H2))
story.append(bullets([
    "Fixed " + c("_share_scope_authorized") + ": " + c("trust_asset.scope_id")
    + " is the asset id directly (was being looked up as a scan id).",
    "Added " + c("_share_scope_authorized(\"trust_asset\", asset_id)") +
    " to " + c("_trust_create_share") + " — cross-tenant trust-share creation "
    "now returns 404; owner returns 201.",
]))

# ---------------------------------------------------------------- Round 5-6
story.append(Paragraph("4. Rounds 5–6 — scan-mutation + asset-scoped reads", H2))
story.append(bullets([
    c("user_can_access_asset") + " gate added to: " + c("_queue_scan") + ", "
    + c("_cancel_scan_route") + ", " + c("_retry_scan") + ", "
    + c("_retry_scan_group_affected") + ".",
    c("/api/scan-groups/<id>") + " now verifies the caller owns every member "
    "asset (uniform 404 to avoid a group-id oracle).",
    "Same gate added to " + c("/api/protection/recommendations") + ", "
    + c("/api/trust/{scorecard,compliance,snapshot,weekly}") + ", "
    + c("/api/attack-chains") + ", " + c("/api/threat-summary") + ", "
    + c("/api/executive-summary") + ", " + c("/api/fix-plan") + ".",
]))

# ---------------------------------------------------------------- Round 7
story.append(Paragraph("5. Round 7 — workspace-aggregate leakage", H2))
story.append(p(
    "When asset_id is omitted on the synthesis endpoints above, the underlying "
    "compute helpers fall back to global findings — a cross-tenant aggregate leak. "
    "Added a uniform helper:"
))
story.append(Paragraph(
    "_require_asset_id_for_non_admin(asset_id) -> bool", CODE,
))
story.append(bullets([
    "Admins keep the workspace view (returns True).",
    "Non-admins without an asset_id receive HTTP 400 " + c("asset_required") + ".",
    "Applied to all 8 synthesis endpoints listed in section 4.",
]))

# ---------------------------------------------------------------- Round 8
story.append(Paragraph("6. Round 8 — demo seed/unseed lockdown", H2))
story.append(bullets([
    c("/api/demo/seed") + " and " + c("/api/demo/unseed") + " were gated on "
    + c("asset.manage") + " (analyst-held).",
    c("_seed_demo_workspace") + " uses unscoped " + c("db.list_assets()") +
    " and " + c("_unseed_demo_workspace") + " calls a global "
    + c("delete_demo_workspace()") + ".",
    "Both routes are now " + c("_require_admin()") + " — analysts receive 403.",
]))

# ---------------------------------------------------------------- Validation
story.append(PageBreak())
story.append(Paragraph("7. Validation matrix", H2))
story.append(Paragraph(
    "All probes performed with two freshly registered analyst accounts (A owns the "
    "asset, B is the foreign caller). Owner / admin paths return their normal "
    "200 / 201 / 409 codes; foreign callers receive the codes below.", BODY,
))
data = [
    ["Endpoint", "Foreign caller", "Expected"],
    ["GET /api/assets/<id>", "404", "404"],
    ["GET /api/scans/<id>", "404", "404"],
    ["GET /api/findings/<id>", "404", "404"],
    ["GET /api/scan-groups/<id>", "404", "404"],
    ["POST /api/scans (foreign asset_id)", "404", "404"],
    ["POST /api/scans/<id>/cancel", "404", "404"],
    ["POST /api/scans/<id>/retry", "404", "404"],
    ["POST /api/scan-groups/<id>/retry-affected", "404", "404"],
    ["POST /api/assets/<id>/verify", "404", "404"],
    ["POST /api/trust/share (foreign asset)", "404", "404"],
    ["GET /api/trust/scorecard?asset_id=<foreign>", "404", "404"],
    ["GET /api/attack-chains?asset_id=<foreign>", "404", "404"],
    ["GET /api/fix-plan?asset_id=<foreign>", "404", "404"],
    ["GET /api/trust/scorecard (no asset_id, analyst)", "400", "400"],
    ["GET /api/protection/recommendations (no asset_id)", "400", "400"],
    ["GET /api/threat-summary (no asset_id, analyst)", "400", "400"],
    ["GET /api/executive-summary (no asset_id, analyst)", "400", "400"],
    ["GET /api/fix-plan (no asset_id, analyst)", "400", "400"],
    ["POST /api/demo/seed (analyst)", "403", "403"],
    ["POST /api/demo/unseed (analyst)", "403", "403"],
]
t = Table(data, colWidths=[3.6*72, 1.2*72, 1.2*72])
t.setStyle(TableStyle([
    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef")),
    ("FONT", (0, 0), (-1, 0), "Helvetica-Bold", 9),
    ("FONT", (0, 1), (-1, -1), "Helvetica", 9),
    ("ALIGN", (1, 1), (-1, -1), "CENTER"),
    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
    ("LEFTPADDING", (0, 0), (-1, -1), 4),
    ("RIGHTPADDING", (0, 0), (-1, -1), 4),
]))
story.append(t)

story.append(Paragraph("8. Test coverage", H2))
story.append(bullets([
    c("tests/test_tenant_isolation.py") + " — 7/7 passing. Covers DB-helper "
    "scoping for assets, scans, findings, dashboard, remediation tasks, "
    "share-scope auth, and the NULL-owner admin-only rule.",
    "Live HTTP probes from a second tenant confirm every row in the "
    "validation matrix above.",
]))

story.append(Paragraph("9. Architect sign-off", H2))
story.append(p(
    "Architect round 8 returned <b>PASS</b>: \"the platform layer is sign-off "
    "ready for buyer-trial scope (F-01..F-07 plus the remaining cross-tenant "
    "demo endpoint gap).\""
))
story.append(p(
    "Recommended follow-ups (non-blocking): add HTTP-level regression tests "
    "for /api/demo/seed and /api/demo/unseed, and document the 404-vs-403 "
    "non-disclosure strategy per endpoint class."
))

doc = SimpleDocTemplate(
    str(OUT), pagesize=LETTER,
    leftMargin=0.7*72, rightMargin=0.7*72,
    topMargin=0.7*72, bottomMargin=0.7*72,
)
doc.build(story)
print(f"wrote {OUT}")
