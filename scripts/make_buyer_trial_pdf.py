"""Buyer-side mock-trial report on SiteWatch.
Role: security-team buyer at a large enterprise evaluating SiteWatch as a
candidate vendor. Every finding below was reproduced live against the
running app at http://127.0.0.1:5000 on 2026-04-20."""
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

OUT = Path("exports/sitewatch_buyer_trial_report.pdf")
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

SEV_BG = {
    "CRITICAL": "#fde8e8",
    "HIGH":     "#fdecd1",
    "MEDIUM":   "#fff7d6",
    "LOW":      "#e8f4fd",
    "POSITIVE": "#e6f7ec",
}
SEV_BORDER = {
    "CRITICAL": "#d83b3b",
    "HIGH":     "#d68a17",
    "MEDIUM":   "#c2a516",
    "LOW":      "#3a86c8",
    "POSITIVE": "#2d8b57",
}


def p(t, style=BODY):
    return Paragraph(t, style)


def bullets(items, style=BODY):
    return ListFlowable(
        [ListItem(Paragraph(t, style), leftIndent=12) for t in items],
        bulletType="bullet", leftIndent=14, bulletFontSize=8,
    )


def kv_table(rows, label_w=1.3 * inch):
    data = [[Paragraph(f"<b>{a}</b>", CELL), Paragraph(b, CELL)]
            for a, b in rows]
    t = Table(data, colWidths=(label_w, 5.6 * inch), hAlign="LEFT")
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


def finding_card(num, sev, title, summary, repro, impact, evidence, fix):
    bg = colors.HexColor(SEV_BG[sev])
    border = colors.HexColor(SEV_BORDER[sev])
    header = Paragraph(
        f"<b>F-{num:02d} &nbsp;·&nbsp; {sev}</b> &nbsp;·&nbsp; {title}", BODY)
    body_rows = [
        ["", header],
        ["Summary", Paragraph(summary, CELL)],
        ["Reproduction", Paragraph(repro, CELL)],
        ["Buyer impact", Paragraph(impact, CELL)],
        ["Evidence", Paragraph(evidence, CODE)],
        ["Fix needed", Paragraph(fix, CELL)],
    ]
    data = [[Paragraph(f"<b>{r[0]}</b>", CELL) if r[0] else "", r[1]]
            for r in body_rows]
    t = Table(data, colWidths=(1.1 * inch, 5.8 * inch), hAlign="LEFT")
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), bg),
        ("SPAN", (0, 0), (-1, 0)),
        ("BACKGROUND", (0, 1), (0, -1), colors.HexColor("#f6f7f9")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("BOX", (0, 0), (-1, -1), 1.0, border),
        ("INNERGRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#ccc")),
    ]))
    return KeepTogether([t, Spacer(1, 6)])


story = []

# ── Cover ─────────────────────────────────────────────────────────────────
story.append(Paragraph("SiteWatch — Buyer Mock-Trial Evaluation", H1))
story.append(p(
    "<b>Reviewer role:</b> Security engineering lead, Acme Corp (large enterprise, ~10k employees, regulated industry). "
    "<b>Goal:</b> Decide whether SiteWatch is fit to purchase as our continuous external attack-surface monitoring product. "
    "<b>Method:</b> Self-service trial — register, log in, register an asset, run a scan, read the report, try the export paths. "
    "Every finding below was reproduced live against the running instance on 2026-04-20."))
story.append(Spacer(1, 6))
story.append(kv_table([
    ("Trial user",     "buyer@acme-corp.example (id 12)"),
    ("Asset under test", "https://example.com (id 514)"),
    ("Scan executed",  "scan id 547, scanner=builtin-passive, mode=quick"),
    ("Trial duration", "~5 minutes from sign-up to first report"),
    ("Findings produced by SiteWatch on the asset", "225 (3 high, 63 medium, 35 low, 124 info)"),
    ("Findings produced by the buyer on SiteWatch itself", "10 (2 critical, 5 high, 3 medium)"),
]))

# ── Verdict ─────────────────────────────────────────────────────────────
story.append(Paragraph("Verdict (one line)", H2))
story.append(p(
    "<b>Do not purchase in current state.</b> The product cannot be deployed in a multi-tenant enterprise environment because a fresh tenant can read other tenants' assets and scans; export paths are non-functional; and the registration flow grants admin role to anyone who signs up. The technical scanning engine is solid and the recently-hardened operator-grade language is a real differentiator — but the platform layer around it is not enterprise-ready."))
story.append(Spacer(1, 4))
story.append(p(
    "<b>Buy-conditions.</b> All CRITICAL and HIGH findings below must be fixed and externally re-verified before we will run a paid pilot. The MEDIUM findings can be tracked as roadmap items.", META))

# ── Severity rollup ────────────────────────────────────────────────────
story.append(Paragraph("Findings rollup", H2))
story.append(grid(
    ["Sev", "ID", "Title", "Blocks pilot?"],
    [
        ("CRITICAL", "F-01", "Cross-tenant data exposure on /api/assets, /api/scans, /api/dashboard", "YES"),
        ("CRITICAL", "F-02", "Cross-tenant record access by ID on /api/scans/&lt;id&gt;", "YES"),
        ("HIGH",     "F-03", "Self-service registration grants role=admin", "YES"),
        ("HIGH",     "F-04", "/api/users exposes the full user roster (emails) to any admin", "YES"),
        ("HIGH",     "F-05", "Scan-policy bypass: mode=quick accepted on unverified asset", "YES"),
        ("HIGH",     "F-06", "All export endpoints (PDF/JSON/CSV) return 400 or 404", "YES"),
        ("HIGH",     "F-07", "Findings inflation / lack of dedup (225 findings on a tiny page)", "YES"),
        ("MEDIUM",   "F-08", "Customer-facing finding descriptions still claim attack chains (XSS → cookie theft)", "no, but contradicts Technical view discipline"),
        ("MEDIUM",   "F-09", "Onboarding flag never enforced — onboarding_complete=false but full app is reachable", "no"),
        ("MEDIUM",   "F-10", "Asset/scan API field names undocumented (authorized vs authorization_confirmed; asset_id vs target)", "no"),
    ],
    widths=(0.7 * inch, 0.5 * inch, 4.6 * inch, 1.1 * inch),
))

# ── What works (positives) ─────────────────────────────────────────────
story.append(Paragraph("What works (positives we want to keep)", H2))
story.append(bullets([
    "Sign-up and login flows succeeded on first try (HTTP 201 / 200) and returned a clean JSON contract with a stable <font face='Courier'>contract_version</font> field — good for API integrators.",
    "The passive scanner ran the asset and produced findings in under 2 seconds end-to-end. Latency is fit for interactive use.",
    "The scanner correctly identified missing HSTS, missing CSP, missing X-Content-Type-Options, missing X-Frame-Options, no-HTTPS-redirect, and missing cookie attributes on the trial target. The signal quality of <i>which</i> things are wrong is high.",
    "Recent operator-grade refinements to the Technical view (Headers / TLS / Cookies) are visibly disciplined — no CSRF claims, no session-theft claims, binary PASS/FAIL validation commands. This is a real differentiator vs competing scanners.",
    "Per-finding metadata exposes <font face='Courier'>rule_id</font>, <font face='Courier'>severity</font>, <font face='Courier'>recommendation</font>, evidence, and asset linkage, which would map cleanly into our existing ticketing pipeline if the cross-tenant issue were fixed.",
    "Asset verification framework (DNS TXT / file / meta tag) is well-modeled — the choice exists, even if the policy that <i>uses</i> it has a bypass (F-05).",
]))

story.append(PageBreak())

# ── Detailed findings ──────────────────────────────────────────────────
story.append(Paragraph("Detailed findings", H2))

story.append(finding_card(
    1, "CRITICAL",
    "Cross-tenant data exposure on list endpoints",
    "After registering a brand-new tenant (user id 12) with no assets and no scans, "
    "GET <font face='Courier'>/api/assets</font>, <font face='Courier'>/api/scans</font>, "
    "and <font face='Courier'>/api/dashboard</font> all return data belonging to other tenants "
    "(user_id 1 and 6). The list-assets database call (server.py L799) "
    "passes no user/tenant filter at all.",
    "1) POST <font face='Courier'>/api/auth/register</font> with a fresh email. "
    "2) GET <font face='Courier'>/api/assets</font> — observe a row for host <i>peptivafit.com</i> belonging to user_id 6. "
    "3) GET <font face='Courier'>/api/scans</font> — observe 48 scans with user_id values [1, 6]. "
    "4) GET <font face='Courier'>/api/dashboard</font> — totals reflect cross-tenant inventory.",
    "Hard blocker. We cannot put a single one of our customer-asset records on this platform until tenancy is enforced. This is the kind of finding that ends a procurement conversation.",
    "$ curl -b $JAR /api/assets | jq '.assets[].host'\n  &quot;peptivafit.com&quot;     # owned by user_id 6\n$ curl -b $JAR /api/scans | jq '[.scans[].user_id] | unique'\n  [&quot;1&quot;, &quot;6&quot;]",
    "Add tenant scoping at the database layer: every <font face='Courier'>list_assets</font>, "
    "<font face='Courier'>list_scans</font>, <font face='Courier'>list_findings</font>, and dashboard "
    "aggregate must accept and filter by the authenticated user_id (or org_id once orgs exist). "
    "Add a regression test that registers two users and asserts each one sees only its own rows."))

story.append(finding_card(
    2, "CRITICAL",
    "Cross-tenant record access by ID on /api/scans/<id>",
    "Direct lookup of another tenant's scan id returns HTTP 200 with the full scan body, including target host, asset metadata, and timing. Object-level authorization (IDOR) is missing on this route.",
    "1) Authenticate as the trial user (id 12). "
    "2) GET <font face='Courier'>/api/scans/545</font> — that scan belongs to user_id 6 / asset host <i>peptivafit.com</i>. "
    "Response: HTTP 200 with the full scan record.",
    "Same blocker as F-01, but at object-resolution level. Even if list endpoints get fixed, knowing or guessing a scan id (they are sequential integers) leaks data. Sequential ids amplify this.",
    "$ curl -b $JAR /api/scans/545\n  HTTP/1.1 200 OK\n  { ..., &quot;user_id&quot;: &quot;6&quot;, &quot;asset_host&quot;: &quot;peptivafit.com&quot; }",
    "Add an ownership check at the start of every <font face='Courier'>/api/scans/&lt;id&gt;</font>, "
    "<font face='Courier'>/api/assets/&lt;id&gt;</font>, and <font face='Courier'>/api/findings/&lt;id&gt;</font> "
    "handler. (The findings-by-id route already returns 404 cross-tenant — copy that pattern. "
    "Switch sequential integer ids to opaque ULIDs as a defense-in-depth follow-up.)"))

story.append(finding_card(
    3, "HIGH",
    "Self-service registration grants role=admin",
    "Posting to <font face='Courier'>/api/auth/register</font> with arbitrary email/password creates an account with <font face='Courier'>role: &quot;admin&quot;</font>. "
    "There is no email verification, no invite gate, and no concept of an organization the user is joining.",
    "1) POST <font face='Courier'>/api/auth/register</font> with new credentials. "
    "2) Inspect response: <font face='Courier'>user.role == &quot;admin&quot;</font>. "
    "3) Subsequently GET <font face='Courier'>/api/users</font> succeeds (admin-only).",
    "An enterprise will not accept an authentication model where any visitor becomes an admin. We cannot map this to RBAC, SCIM, or our SSO group-claims policy. Combined with F-04 and F-01 this becomes an account-takeover-grade exposure.",
    "POST /api/auth/register { ... }\n  201 { &quot;user&quot;: { &quot;id&quot;: 12, &quot;role&quot;: &quot;admin&quot;, ... } }",
    "Default new self-service accounts to a non-privileged role (e.g. <font face='Courier'>viewer</font> or <font face='Courier'>operator</font>). "
    "Reserve <font face='Courier'>admin</font> for explicit invitation by an existing admin or for the first bootstrap account only. "
    "Ship email verification before any scan can be triggered."))

story.append(finding_card(
    4, "HIGH",
    "/api/users exposes the full user roster",
    "GET <font face='Courier'>/api/users</font> as the trial user returns every account on the instance with id, name, email, role, and timestamps.",
    "GET <font face='Courier'>/api/users</font> as the auto-admin trial user — response includes admin@sitewatch.local and every prior tenant's email.",
    "Email-list disclosure is a regulated-data issue (GDPR/CCPA), and it weaponizes F-03: any visitor → admin → enumerates real customer emails for phishing.",
    "GET /api/users\n  200 { &quot;users&quot;: [ {id:1, email:&quot;admin@sitewatch.local&quot;, ...}, ... ] }",
    "Scope the users-list endpoint to the caller's organization. Even for true platform admins, redact email addresses behind an explicit elevation step."))

story.append(finding_card(
    5, "HIGH",
    "Scan policy bypass on unverified assets",
    "The asset response declares <font face='Courier'>allowed_scan_modes: [&quot;passive&quot;]</font> and "
    "<font face='Courier'>scan_policies.quick.require_verified: true</font>, but POSTing "
    "<font face='Courier'>{mode: &quot;quick&quot;}</font> against an unverified asset is accepted and runs.",
    "Create an asset (verification_status remains <i>unverified</i>). POST <font face='Courier'>/api/scans</font> with <font face='Courier'>mode=&quot;quick&quot;</font>. The scan is queued and runs to completion. The returned scan record reports <font face='Courier'>asset_verification_status: &quot;unverified&quot;</font> and <font face='Courier'>mode: &quot;quick&quot;</font>.",
    "The verification gate is the product's primary anti-abuse control (preventing scans of assets the user does not own). A bypass here is the difference between a legitimate scanner and an unauthenticated-DDoS amplifier.",
    "POST /api/assets { authorized: true, ... }\n  -> verification_status: &quot;unverified&quot;\nPOST /api/scans { asset_id, mode: &quot;quick&quot; }\n  -> 200 status: queued, mode: quick   # gate did not fire",
    "Enforce <font face='Courier'>require_verified</font> at the scan-create handler, not just in the policy doc. "
    "Reject with HTTP 403 / <font face='Courier'>verification_required</font> when mode is <font face='Courier'>quick</font> or <font face='Courier'>full</font> and the asset is not verified. Add a regression test."))

story.append(finding_card(
    6, "HIGH",
    "Export endpoints non-functional",
    "Every advertised report-export path (<font face='Courier'>?format=pdf|json|csv</font>, <font face='Courier'>/report</font>, <font face='Courier'>/pdf</font>, <font face='Courier'>/download</font>) returns HTTP 400 with <font face='Courier'>invalid_scan_id</font>, even on a valid completed scan owned by the caller.",
    "Run a scan, wait for status=completed. GET <font face='Courier'>/api/scans/547/export?format=pdf</font> — HTTP 400. Same for JSON, CSV, /report, /pdf, /download.",
    "An external-monitoring product without a working PDF/JSON export is unusable in compliance and audit workflows. We cannot ship findings to auditors, ticketing, or SIEM without this.",
    "GET /api/scans/547/export?format=pdf\n  400 { code: &quot;invalid_scan_id&quot; }   # scan 547 was just created and is mine",
    "Either the route's id parser is broken (mishandling the trailing path segment) or the export route is unimplemented and the docs/UI advertise it. "
    "Fix the parser, or remove the path entirely from the UI/contract until it ships, and document the canonical export URL."))

story.append(finding_card(
    7, "HIGH",
    "Findings inflation / lack of dedup",
    "A passive scan of a single static page produced 225 findings (3 high, 63 medium, 35 low, 124 info). Many are the same rule_id repeated per cookie or per response.",
    "Run scan 547 against <font face='Courier'>https://example.com</font>. Inspect <font face='Courier'>/api/findings?scan_id=547</font>: <font face='Courier'>cookie.missing_httponly</font> and <font face='Courier'>cookie.missing_secure</font> appear repeatedly; info-severity entries dominate.",
    "Operator fatigue is a real cost. A 225-row report on a 1-page asset means our triage team will lose trust in counts. The Technical-view dedup grouping (which the recent operator-grade pass added) needs to flow up into the finding totals, not just the rendered card.",
    "/api/findings?scan_id=547 -> count: 225\n  [info x 124, low x 35, medium x 63, high x 3]",
    "Apply the same dedup model the Technical view uses (one finding per rule_id, with N affected items collapsed) at the API and dashboard counters. Make the info-severity tier opt-in for default views."))

story.append(finding_card(
    8, "MEDIUM",
    "Customer-facing descriptions still assert attack chains",
    "The Technical-view operator-grade refinement removed assumption-laden language (CSRF, session theft, XSS-as-given). The same finding's <font face='Courier'>description</font> field shipped to non-technical viewers still says: <i>&quot;An XSS vulnerability could allow an attacker to steal these cookies.&quot;</i>",
    "GET <font face='Courier'>/api/findings?scan_id=547</font> and inspect any <font face='Courier'>cookie.missing_httponly</font> finding's <font face='Courier'>description</font> field.",
    "Inconsistent voice across audiences. The Technical view is now disciplined, but customer-facing copy still inflates risk. Buyers comparing the two will notice and lose confidence in the product's evidence rigor.",
    "&quot;description&quot;: &quot;Cookies without the HttpOnly flag are accessible to JavaScript. An XSS vulnerability could allow an attacker to steal these cookies.&quot;",
    "Apply the same operator-grade discipline to the customer-facing description and recommendation strings that was applied to <font face='Courier'>_TECH_BY_CATEGORY</font>. Condition any downstream consequence (&quot;<i>if</i> a script-execution path exists on the origin&quot;)."))

story.append(finding_card(
    9, "MEDIUM",
    "Onboarding flag is decorative",
    "The user record carries <font face='Courier'>onboarding_complete: false</font> and <font face='Courier'>onboarding_step: 0</font> indefinitely, but every API endpoint and the entire dashboard are reachable regardless.",
    "Register, do nothing, hit any API. <font face='Courier'>/api/auth/me</font> still reports <font face='Courier'>onboarding_complete: false</font>. <font face='Courier'>/api/dashboard</font>, <font face='Courier'>/api/assets</font>, <font face='Courier'>/api/scans</font> all return 200.",
    "Either the field is meaningful and is missing enforcement, or it's vestigial and shouldn't exist on the user contract. As a buyer, I cannot tell which.",
    "GET /api/auth/me -> onboarding_complete: false\nGET /api/dashboard -> 200    # ok despite onboarding_complete=false",
    "Decide whether onboarding gating is intended. If yes, gate scan-create and asset-create on it. If no, drop the field from the public user contract."))

story.append(finding_card(
    10, "MEDIUM",
    "Asset/scan API schema undocumented; field-name surprises",
    "The asset-create handler rejects <font face='Courier'>authorization_confirmed: true</font> with <font face='Courier'>authorization_required</font> — the actual required field is <font face='Courier'>authorized: true</font>. The scan-create handler requires <font face='Courier'>asset_id</font>, but the documented-looking <font face='Courier'>target</font> field is silently insufficient.",
    "POST <font face='Courier'>/api/assets</font> with <font face='Courier'>authorization_confirmed: true</font> -> 403 <font face='Courier'>authorization_required</font>. POST <font face='Courier'>/api/scans</font> with only <font face='Courier'>target</font> -> 400 <font face='Courier'>missing_asset_id</font>.",
    "Friction during integration evaluation. Error messages name the missing field, which is good — but the schema isn't published and the field names look like they could be either. We will write integrations against this; we need a contract.",
    "POST /api/assets { authorization_confirmed:true } -> 403 authorization_required\nPOST /api/assets { authorized:true }            -> 200",
    "Publish a versioned API schema (you already have <font face='Courier'>contract_version: &quot;2026-04-15.engine.v1&quot;</font> — surface it as an OpenAPI doc). Accept synonyms for the most common field surprises (<font face='Courier'>authorized</font>/<font face='Courier'>authorization_confirmed</font>, <font face='Courier'>target</font>/<font face='Courier'>asset_id</font>) or document them prominently."))

story.append(PageBreak())

# ── Pilot conditions ────────────────────────────────────────────────────
story.append(Paragraph("Conditions for moving to a paid pilot", H2))
story.append(bullets([
    "Close all CRITICAL and HIGH items above with public release notes naming the fixes by ID.",
    "Provide an OpenAPI schema document and a postman/insomnia collection.",
    "Demonstrate tenant isolation under an external pen test (we can name two firms whose reports we will accept).",
    "Provide a non-prod sandbox tenant for our integration team distinct from the trial tenant.",
    "Commit to SCIM/SAML-SSO and an org/role model (replacing the current single-flat-admin design) before our first renewal window.",
]))

# ── What we like about the engine ──────────────────────────────────────
story.append(Paragraph("What we'd build on if you fix the platform layer", H2))
story.append(bullets([
    "The technical scanning engine is fast and the rule_id taxonomy is clean enough for downstream automation.",
    "The recent <i>operator-grade</i> Technical view is the strongest evidence-discipline language we've seen from any vendor in this space — CSRF/session-theft language has been deliberately removed and validation steps are binary <font face='Courier'>PASS/FAIL</font>. This is a genuine differentiator.",
    "The asset-verification model (DNS TXT / file / meta tag) is the right model — it just needs the policy gate to actually fire (F-05).",
    "The contract-version stamping on every response is exactly the kind of thing our SRE team values.",
]))

# ── Build ──────────────────────────────────────────────────────────────
doc = SimpleDocTemplate(
    str(OUT), pagesize=LETTER,
    leftMargin=0.7 * inch, rightMargin=0.7 * inch,
    topMargin=0.7 * inch, bottomMargin=0.7 * inch,
    title="SiteWatch — Buyer Mock-Trial Evaluation",
)
doc.build(story)
print(f"Wrote {OUT} ({OUT.stat().st_size} bytes)")
