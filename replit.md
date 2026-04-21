# SiteWatch

A local security platform for authorized website assessment. Provides an asset inventory, passive scanner, queued external scanner execution (Nuclei, testssl.sh), and OWASP ZAP JSON report import.

## Architecture

- **Entry point**: `app.py` — loads config, initializes DB, starts the HTTP server
- **Server**: `sitewatch/server.py` — custom `ThreadingHTTPServer` using Python's standard `http.server`; serves both JSON API (`/api/*`) and static frontend (`static/`)
- **Database**: SQLite via `sitewatch/db.py`; file is `sitewatch.db`
- **Config**: `config.json` in project root; merged over defaults in `sitewatch/config.py`
- **Scanners**: `sitewatch/scanners/` — built-in passive scanner, Nuclei, testssl.sh wrappers
- **Logs**: `sitewatch.log`

## Runtime

- **Language**: Python 3.11 (stdlib + playwright for JS rendering)
- **Port**: 5000 (bound on `0.0.0.0` for Replit preview)
- **Workflow**: `Start application` — `python app.py`

## Config

Key settings in `config.json`:
- `host`: `"0.0.0.0"` (required for Replit preview)
- `port`: `5000`
- `allowlist_hosts`: domains permitted for scanning
- `scanner_tools`: paths to Nuclei and testssl.sh binaries

## Identity Risk Layer (Step 6)

- New passive detector `sitewatch/scanners/identity.py` exposes `analyse_identity_surface(...)`. Pure, deterministic, no network I/O. Classifies discovered URLs into `login` / `admin` / `control` / `dashboard` / `password_reset` / `sso_callback` buckets via path patterns + form/body signals from already-fetched pages.
- Posture signals (`password_field`, `mfa_marker`, `sso_marker`, `password_reset_marker`) return the literal sentinel string `"not_externally_confirmed"` whenever evidence is missing — never `False`/`None`/`unknown`.
- Surface dedup uses canonical key `scheme://host[:port]/path` (drops query + fragment), so `/login?next=a` and `/login?next=b` count as one surface.
- `PassiveScanner` calls the detector in Phase 4.5 after crawl + JS rendering. Forms/body maps are keyed by both `current_url` (pre-redirect) and `response_url` (post-redirect) so identity lookup keeps evidence on redirects. Detector failure is isolated — never crashes a scan.
- Findings emitted: `identity.public_admin_surface` (high), `identity.exposed_staging_or_control_panel` (high), `identity.multiple_auth_surfaces` (medium), `identity.auth_surface_discovered_via_js` (low), `identity.public_login_surface` (info). All carry `category="identity"`.
- Persisted as `scan_artifacts` row `artifact_type="identity-summary"` (counts + observed signals). Surfaced in `/api/scans/{id}` via existing `report.tool_outputs`.
- Risk score: `_SCORE_CATEGORY_META` rebalanced — tls 0.22, headers 0.18, auth 0.13, application 0.22, identity 0.12, scanHealth 0.13 (sum 1.00). `computeSecurityScore` handles `identity.*` rules with the same severity-cap pattern as nuclei/zap.
- UI: `renderIdentityRiskSection` plugged into `renderScanDetail` after attack surface. Stats row, signal chips that render the sentinel as the literal phrase "Not externally confirmed", top 3 findings, collapsible all-surfaces list, empty state. Honours `_reportCleanMode` (no internal scanner names leaked).

## Continuous Monitoring + Drift Detection (Step 7)

- `Database._build_scan_comparison` now emits `current_score` / `previous_score` / `score_delta` (via `_quick_score`) plus `identity_drift` (added/removed surfaces, per-bucket counts, `comparable` flag) for any `comparable` scan.
- `_compute_identity_drift` matches surfaces by canonical URL (the same key shipped in Step 6). Drift is silently degraded (`comparable=False`, empty add/remove) whenever either side lacks an `identity-summary` artifact — prevents false-positive alerts on first rollout / partial scans.
- `Database.list_asset_scan_history` attaches a per-scan `score` (0–100) for completed rows; `null` for non-completed states. No schema changes — score is computed on the fly under the existing `LIMIT 12`.
- `Database.generate_scan_alerts` adds `identity_surface_expansion`: **high** when a new admin/control/dashboard surface appears, **medium** when login surfaces grow by ≥2. Distinct title/message per trigger (`elevated_surface` vs `login_expansion`); deduped via existing `_alert_exists`.
- Executive statement enrichment lives in shared `Database._append_drift_clauses` and runs on **all** code paths (including the clean-scan early return), so a clean scan that introduced a new admin surface still calls it out. Mirrored in `pdf_report._build_exec_summary`.
- UI: `renderChangeTrackingSection` prefers the server-side authoritative `score_delta` over the local `_ctScoreDelta` and renders an "Identity changes" subsection with bucket pills (admin/control/dashboard tinted red, login blue) when surfaces were added or removed. CSS in `static/styles.css` (`.ct-group-identity`, `.ct-id-row`, `.ct-id-bucket-*`).

## Frontend state handling (Step 5 — defensive UI)

- `api()` reads body via `.text()` then `JSON.parse`, so non-JSON error pages (e.g. 502 from a proxy) no longer crash the helper. Errors carry `.status`.
- `loadData()` uses `Promise.allSettled`, keeping each section on its last-known-good state when a single endpoint fails. Failed endpoint names are surfaced once via `flash()`.
- `renderDashboard()`, `renderSeveritySummary()`, `renderChangeTrackingSection()`, `_ctScoreDelta()`, `renderArtifacts()`, `renderToolErrors()` are all defensive against missing/null/non-array payloads.
- `renderChangeTrackingSection()` shows an explicit "Change Tracking — pending/unavailable/cancelled" placeholder for non-completed scans instead of disappearing silently.
- `renderGroupedScanCard()` aggregate label only says "all clean" when all completed scanners produced zero findings; supports an "all cancelled" state. `cancelled` is part of the terminal-state set.
- `scanFailureLabel` / `scanStatusLabel` cover `cancelled`, `cancelling`, `requested`, `partial_complete`, `missing_terminal_status`, `scan_cancelled`.
- `startScanPoll()` is a single-flight setTimeout chain (no setInterval stacking) with epoch-isolated session ownership. `_scanPollEpoch` is bumped on every start/stop, so stale ticks from a prior scan can never clobber the current session's timer or fire a stale toast. Error toasts surface at most once per session via `_scanPollErrorShown` latch and reset on the next successful response. Backs off to 8s on errors, 3s on success.
- `loadSchedules` / `loadAlerts` flash a user-visible error instead of swallowing exceptions; both use `Array.isArray` guards before storing.

## Frontend (static/app.js)

- **System Status Bar**: `renderSystemStatus()` shows live status summary with color-coded indicator dot above metrics.
- **Next Best Action**: `renderNextBestAction()` shows a single recommended next step (failed scans → no assets → unverified assets → no scans → unreviewed findings).
- **Attention Panel**: `renderAttentionPanel()` — verb-pill layout for top 5 items. Shows "All systems clear" when empty.
- **Activity Timeline**: `renderActivityTimeline()` — last 8 scan events, clickable.
- **Scan Story Lines**: Each scan card shows a plain-English summary + "Next: Review report →" hint for important scans.
- **Failed Scan UX**: Cards show error text + "Review tool errors" button (stopPropagation guarded).
- **Asset Workflow Track**: Inline `Registered › Verified › Scanned › Reviewed` progress steps per asset row.
- **Client Report Mode** (`_reportCleanMode` toggle): Hides internal sections (scanner names, tool diagnostics, raw artifacts, audit trail). Activated by "Generate Client Report" button or share link.
- **Executive Summary**: Prose block generated from severity counts + comparison state.
- **Recommended Actions**: 3–5 plain-English prioritised action items.
- **Confidence Score**: `computeConfidenceScore()` — 0–100% derived from severity distribution + failed scan penalty. Labels: Strong/Minor Concerns/Needs Attention/High Risk.
- **Before/After Indicator**: "No new risks" or "N new issues" chip shown when comparison data is available.
- **Trust Indicators**: "✓ Assessment completed / Asset ownership verified / Comparison baseline established" chips.
- **Severity Impact Labels**: Critical→"Immediate risk", High→"High priority", Medium→"Moderate risk", Low→"Low impact".
- **Client Finding Cards**: "What this means / Why it matters / What to do" framing in clean mode.
- **Report Branding**: Editable company name, report title, and client name fields. Persisted server-side per scan via `POST /api/scans/:id/branding`; loaded from `scan.branding` on scan selection. Falls back to `localStorage` (`sw_report_meta`) for backward compatibility.
- **Report Status Tracking**: Draft → Sent → Viewed badges (persisted as `sw_report_statuses`). Share click → Sent. Hash link open → Viewed.
- **Share Report**: "Share Report" button opens a modal that creates real public share links (`/share/<token>`) with optional password and expiration. Lists/revokes existing shares. Public viewer (`static/share.html`) renders a client-friendly view with risk rating, severity counts, plain-language impact, recommended next steps, and AI fix suggestions. Sensitive data (evidence, fingerprints) is stripped server-side via `_client_view_payload()`. Permission: `report.share` (admin + analyst). Rate-limited; password unlock uses HMAC-signed cookie scoped to `/share/<token>`.
- **Next Steps**: Client-mode section at report bottom with 3–5 non-technical action items.
- **Generated On / Scan ID stamp**: Assessment date, scan ID, comparison reference shown in client mode header.
- **PDF Report Export**: Server-side PDF generation via `reportlab` at `/api/scans/:id/report.pdf`. Includes: branded cover page, executive summary, security score with category breakdown, severity distribution, change tracking, detailed findings with evidence/remediation, and recommended next steps. Available from both client and technical export panels.
- **Print CSS**: `@media print` hides nav/dashboard/scan-list, preserves report content with clean margins.
- **Scan polling**: `startScanPoll(scanId)` polls every 3s, guarded by `_scanPollId`.
- **Auth profiles**: Attachment gated on `asset.verification_status === "verified"`.
- **Comparison & Change Insights**: 2×2 grid (New/Recurring/Resolved/Not Rechecked), handles legacy_scan, baseline_required, comparable. Enhanced with: severity change detection (escalated/downgraded) for persistent findings, `change_insights` with computed `risk_trend` (increased/decreased/mixed/stable), plain-English `bullets` summaries ("+3 new issues detected", "2 issues resolved since last scan", "Overall risk increased"), and `severity_changes` list. Frontend "What changed" section shows risk trend indicator, insight bullet chips, severity change rows with ▲/▼ direction arrows, and color-coded badges. PDF "What Changed" section has color-coded classification table, risk trend label, insight bullets, and separate severity changes table with per-row coloring.
- **Findings**: Grouped by severity (critical→info) with observation_state badges; low/info groups auto-collapse. Active/Passive scanner type badges per finding card. Scan detail auto-splits into "Passive Scan Results" and "Active Scan Results" sections when both types are present. Compliance chips (OWASP Top 10, SOC2 TSC, HIPAA) per finding when applicable. Risk priority badge (Critical/High/Moderate/Low/Informational Priority) computed from severity + exploitability + exposure. Business impact text on every finding card.
- **Scan Schedules**: `section-schedules` — create/toggle/delete recurring scan schedules per asset. Frequencies: daily, weekly, biweekly, monthly. Data stored in `scan_schedules` table via `/api/schedules` endpoints. Background scheduler thread (`_scheduler_loop` in `scan_manager.py`) checks `due_schedules()` every 30s, atomically claims due schedules (advances `next_run_at` in same transaction), validates host allowlist + scanner availability + no active scan guard, then queues scan via `enqueue_scan()`. `mark_schedule_executed()` records `last_run_at` and `last_scan_id`. Scheduled scans tagged with `scan_reason="scheduled (schedule #N, frequency)"`.
- **Security Alerts**: `section-alerts` — auto-generated alerts for new/resolved/critical findings, score drops, and scan failures. Nav badge shows unread count. Dismiss/mark-read actions. Data in `alerts` table via `/api/alerts` endpoints. Alert types: `new_findings`, `critical_findings`, `resolved_findings`, `score_drop` (≥10 point drop), `scan_failure`. Dedup via `_alert_exists(scan_id, alert_type)`. Each alert includes delivery metadata in `metadata_json.delivery`.
- **Notification Channels & Alert Delivery**: External alert delivery to Slack, Microsoft Teams, and generic webhooks.
  - **Channel Types**: `slack` (Incoming Webhook URL), `teams` (Office 365 Connector webhook), `webhook` (any HTTPS endpoint with optional custom headers + signing secret).
  - **Rules Engine**: Each channel has `alert_rules_json` with `alert_types` filter (array of types to receive, empty = all) and `min_severity` filter (only deliver alerts at or above this severity). Rules matched via `match_channels_for_alert(alert_type, severity)` using SEVERITY_ORDER ranking.
  - **Message Formatting**: `_format_slack_payload()` (Block Kit with header, fields, top findings), `_format_teams_payload()` (MessageCard with themeColor), `_format_webhook_payload()` (structured JSON event payload).
  - **Delivery & Retry**: `deliver_to_channel()` sends HTTP POST, logs result. On failure, retries up to 3 times with exponential backoff (1, 5, 15 min). Retry processing runs in scheduler loop every 30s via `retry_failed_deliveries()`. Delivery dispatched asynchronously via `dispatch_alert_async()` in background threads.
  - **Delivery Logs**: `delivery_logs` table records every attempt with status (pending/sent/failed/retrying), response_code, response_body (truncated to 2000 chars), attempt_number, next_retry_at.
  - **Scan Failure Alerts**: `create_scan_failure_alert()` called from `scan_manager._worker_loop()` when scans fail; creates `scan_failure` alert type and dispatches to matching channels.
  - **Test Messages**: `send_test_message()` sends a test payload to verify channel configuration without creating a real alert or delivery log.
  - **Secure Secret Handling**: Channel configs stored in `notification_channels.config_json`; `_normalize_channel()` strips webhook URLs/secrets before sending to client (only shows truncated preview). Raw config only accessed server-side via `get_notification_channel_raw()`.
  - **Frontend UI**: Channel cards in Integrations section with Test/Edit/Logs/Delete buttons. Add channel drawer with type-specific fields (Slack/Teams webhook URL or generic webhook URL + headers + secret), alert type checkboxes, min severity selector, enabled toggle. Delivery log viewer drawer per channel. `+ Add channel` button.
  - **DB Tables**: `notification_channels` (id, channel_type, name, config_json, enabled, alert_rules_json, created_at, updated_at), `delivery_logs` (id, alert_id, channel_id, channel_type, status, response_code, response_body, attempt_number, created_at, next_retry_at).
  - **API Routes**: `GET /api/notification-channels`, `POST /api/notification-channels`, `POST /api/notification-channels/:id/test`, `POST /api/notification-channels/:id/delete`, `GET /api/notification-channels/:id/logs`, `GET /api/alerts/:id/deliveries`.
  - **Module**: `sitewatch/notifier.py` — all delivery logic, formatting, retry, and test message functions.
- **Asset Timeline**: Enhanced scan history per asset showing color-coded left border (green=completed, red=failed, amber=running, gray=queued), finding count per scan, delta chips between consecutive completed scans (+N red / -N green / ±0 neutral), and "scheduled" badge for scheduler-initiated scans.
- **First Scan Discovery Card**: Appears on the dashboard after the first completed scan using real data only — no placeholders. Pulls endpoint count, pages crawled, JS API routes, forms, external scripts, and detected frameworks from the `endpoint-inventory` and `coverage` artifacts of the first completed scan. Shows the full severity breakdown and top critical/high findings by name. Two action buttons: "Review your report" (navigates to Report with the scan loaded) and "Fix highest risk issues" (navigates to Findings). Dismissed via localStorage key `sw_fsd_dismissed`. API endpoint: `GET /api/first-scan-discovery` backed by `Database.get_first_scan_discovery()` in db.py.
- **Security Summary Statement**: Plain-English, single-sentence security posture summary generated from real severity counts. Dashboard-level statement via `_generate_security_summary_statement()` (from `dashboard_summary()`) displayed at top of workspace. Per-scan statement via `generate_scan_security_statement()` (from `_build_scan_summary()`) displayed in scan detail header replacing old `riskSummaryLine`. Both use conservative, non-exaggerated language. Color-coded severity tinting (critical red, high orange, medium amber, clear green) with `.security-summary-stmt` CSS. PDF Executive Summary section opens with the statement in a tinted callout box before the prose paragraph.
- **Remediation Workflow**: Full finding lifecycle management with ticketing integration.
  - **Finding Status**: Each finding has `remediation_status` (open → in_progress → fixed → verified / false_positive). Status badge shown on every finding card header. Dropdown + assignee field in remediation controls below each technical-mode finding card. Status changes recorded in `finding_status_history` table with timestamp and `changed_by`. `fixed` and `false_positive` transitions require a non-empty note (server-enforced).
  - **Ownership Tracking**: Findings have `assignee_name`, `assignee_email`, `assignee_user_id`, `owner_source` (manual/ticket/git-blame). Owner badge on finding cards. Unassigned queue filter. `assignee_user_id` links to `users` table for real-user ownership.
  - **Stale Risk Detection**: Severity-based thresholds (critical=3d, high=7d, medium=14d, low/info=30d). Stale badges on finding cards (amber/red for critical+high). Aging risk warning in remediation summary. `is_stale`/`stale_days` fields on every finding API response.
  - **Comments/Notes**: `finding_comments` table. Add notes via history drawer; merged into timeline with status changes.
  - **History Drawer**: Slide-out panel showing full activity timeline (status changes + notes) for a finding. Opened via "History" button on finding cards. Includes inline comment form.
  - **Verification Scans**: "Verify" button on fixed findings queues a new scan with `scan_reason="verification re-scan for finding #N: title"`.
  - **Ticketing Integration**: Create tickets in GitHub Issues, Jira, or Linear directly from finding cards. Duplicate ticket prevention (returns error unless `force_new=true`). `ticket_key`, `ticket_status_cached`, `ticket_last_synced_at` tracked per finding. Ticket refresh via `POST /api/findings/:id/ticket-refresh`. Integration configs stored in `integration_configs` table (secrets in `config_json`, never sent to client via `_normalize_integration_config`). GitHub uses `token` + `repo`; Jira uses `api_token` + `email` + `base_url` + `project_key`; Linear uses `api_key` + `team_id`.
  - **Remediation Summary**: Dashboard bar showing counts by status (open/in_progress/fixed/verified/false_positive) plus `stale_total`, `stale_critical`, `stale_high`, `unassigned`, `needs_verification` via `/api/remediation-summary`. Aging risk warning and queue buttons (needs owner / needs verification) in frontend.
  - **Finding Filters**: Server-side `remediation_status` filter on `GET /api/findings`. Client-side filters for unassigned and stale findings.
  - **PDF Report**: Remediation status table in Executive Summary with optional stale count warning. Per-finding remediation line with stale marker, owner name, ticket key+status (linked). Client mode (`?client=1` on PDF URL) uses plain-English labels ("Identified", "Being addressed", etc.) and hides ticket IDs/stale markers.
  - **Alert Enrichment**: Slack (Block Kit), Teams (MessageCard), and webhook payloads include action links (review finding, view scan, open ticket, assign/verify shortcuts), context fields (owner, status, stale days, ticket key, asset), and Teams `potentialAction` buttons. Alert types include `stale_critical`, `stale_high`, `finding_assigned`, `finding_fixed`, `finding_verified`.
  - **SSRF Protection**: `_is_safe_url()` in notifier.py validates webhook URLs via DNS resolution — rejects private/loopback/reserved IPs.
  - **API Routes**: `POST /api/findings/:id/status`, `POST /api/findings/:id/assignee`, `GET /api/findings/:id/history`, `POST /api/findings/:id/comments`, `POST /api/findings/:id/verify-scan`, `POST /api/findings/:id/ticket`, `POST /api/findings/:id/ticket-refresh`, `GET /api/integrations`, `POST /api/integrations`, `GET /api/remediation-summary`.
  - **DB Tables**: `finding_comments`, `finding_status_history`, `integration_configs`. Finding columns: `remediation_status`, `assignee`, `ticket_id`, `ticket_provider`, `ticket_url`, `assignee_name`, `assignee_email`, `assignee_user_id`, `owner_source`, `ticket_key`, `ticket_status_cached`, `ticket_last_synced_at`.
- **Multi-User & Team Features**: Full multi-user support with session auth, RBAC, audit log, and team dashboard.
  - **User Model**: `users` table (id, name, email UNIQUE NOCASE, password_hash, role, created_at, updated_at). Passwords hashed with PBKDF2-SHA256 (200k iterations). Default admin seeded on first run: `admin@sitewatch.local` / `admin`.
  - **Session Auth**: Cookie-based (`sw_session`), token = `secrets.token_urlsafe(48)`, 72h expiry. `sessions` table (id=token, user_id, created_at, expires_at). Public paths: `/api/auth/login`, `/api/auth/register`, `/api/auth/me`.
  - **RBAC Roles**: admin > analyst > developer > viewer. Permissions in `ROLE_PERMISSIONS` dict. Admin: all. Analyst: scan/assign/ticket/schedule/integration/alert/audit. Developer: finding status + comments + reports. Viewer: report generation only.
  - **Audit Log**: `audit_log` table (actor_user_id, actor_name, action_type, entity_type, entity_id, metadata_json). Instrumented on: status changes, assignments, ticket creation, scans, user management, logins. API: `GET /api/audit-log` with filters.
  - **Team Dashboard**: `GET /api/team-dashboard` — my_findings, unassigned, team_backlog, needs_verification.
  - **User Management**: Admin-only CRUD via `POST /api/users`, `POST /api/users/:id/update`, `POST /api/users/:id/delete`, `GET /api/users`.
  - **Alert Personalization**: Alerts include assignee name/email and actor name in notification payloads (Slack, Teams, webhook).
  - **Frontend Auth UI**: Login/register screen, session cookie handling, 401 auto-redirect to login, role-aware nav with user info + sign out, Team tab with dashboard stats + audit log viewer + user management (admin only).

## Passive Scanner Engine (sitewatch/scanners/passive.py)

Signal-driven, real-output scanner. No fake or generic results.

**Cross-page deduplication**: Findings are grouped by `rule_id` across all crawled pages. Each rule fires once; `metadata.page_count_affected` and `metadata.pages_affected` track how many pages triggered it. Evidence is accumulated across pages. Finding cards show an "N pages" chip when count > 1.

**Transport checks**:
- HTTP vs HTTPS scheme → `transport.insecure_http` (critical)
- HTTP → HTTPS redirect probe: fetches http:// version, checks 301/302 Location or final URL scheme → `transport.no_https_redirect` (high)
- TLS certificate inspection via `ssl.SSLContext.wrap_socket()`: expiry, days remaining, issuer → `tls.certificate_expired` (critical), `tls.certificate_expiring_soon` (medium), `tls.certificate_invalid` (critical)

**Header checks** (upgraded severities):
- Missing HSTS → high (was medium)
- Missing CSP → high (was medium)
- Missing XFO, XCTO → medium; Missing Referrer-Policy → low
- Server banner, X-Powered-By → info

**Cookie checks**: Secure flag, HttpOnly, SameSite — grouped across pages

**Content checks**: Active mixed content (scripts over HTTP) → high; Passive mixed content (images/CSS over HTTP) → medium; Directory listing, password-over-HTTP form, GET password form, inline http:// refs

**Tech fingerprinting**: CDN/hosting from response headers (Cloudflare, Vercel, Netlify, CloudFront, Fastly, Fly.io, Akamai); server software from Server header; framework from X-Powered-By

**Scan log**: Every check timed and logged with status (ok/finding/error/skip)

**JS-Rendered Crawling** (`sitewatch/scanners/js_renderer.py`):
- Playwright + Nix Chromium headless browser
- Phase 2.5 of scan pipeline: renders all crawled pages in Chromium after static crawl
- Intercepts XHR/fetch network requests with full request/response evidence
- Extracts DOM links, forms (including login form detection), external scripts
- Detects JS frameworks (React, Angular, Vue, Svelte, Next.js, Nuxt, Remix, Gatsby, jQuery)
- Discovered endpoints fed back into crawl queue for Phase 2.6 static analysis
- Graceful fallback when Playwright unavailable — scan runs static-only
- Chromium launch args: `--no-sandbox --disable-gpu --disable-dev-shm-usage`

**Evidence Capture**:
- Each finding includes `metadata.evidence_captures[]` with response headers and source (static_fetch or js_renderer)
- Evidence map built from static fetch headers + JS renderer network interceptions
- Finding cards display captured evidence with source badges and response header snippets

**Six structured artifacts** per scan:
1. `summary` — page count, finding count, URLs, JS renderer stats
2. `coverage` — pages_scanned, pages_discovered, pages_skipped, coverage_percent, endpoints_found, depth_limit
3. `limitations` — plain-English list of what was NOT tested (dynamically updated based on JS renderer availability)
4. `scan-log` — per-check log with timing (includes JS render entries)
5. `raw-data` — all response headers by page + endpoint list
6. `endpoint-inventory` — full endpoint inventory with static endpoints, JS API routes, forms, scripts, frameworks detected

**Frontend rendering** (app.js):
- `renderCoverageBlock()`: Coverage stats bar (pages scanned/skipped/endpoints/coverage%/depth) shown at top of scan report
- `renderLimitationsSection()`: Collapsible `<details>` listing what wasn't tested
- `renderRawDataToggle()`: Collapsible "Show technical details" with scan log + raw headers/endpoints
- Finding cards: "N pages" chip on findings that span multiple crawled URLs; evidence captures with source badges (Static Fetch / JS Renderer)
- Attack Surface section: JS API routes, forms (with login form detection), JS frameworks chips, "JS Renderer Active" status badge
- Filtered tool outputs: coverage/limitations/scan-log/raw-data/endpoint-inventory artifacts are extracted by type and rendered in dedicated sections, not in the generic Tool Output accordion

## Client Report — Presentation-Ready Upgrade (COMPLETE)

### Cover Page (`rc-*` CSS classes)
The `report-header-card-clean` is redesigned as a proper cover page in client mode:
- **Branding bar** (`rc-branding-bar`): company/firm name input (left), "CONFIDENTIAL" tag (right), separated by a 2px brand-color rule
- **Hero section** (`rc-cover-hero`): "SECURITY ASSESSMENT REPORT" eyebrow → large editable report title input (`rc-title-input`, 1.75rem 800-weight) → asset name → target URL
- **Risk overview row** (`rc-cover-risk-row`): colored risk pill (critical/high/moderate/low/clear variants) + large security score number (`rc-score-num`, 2rem) with label
- **Prepared for row** (`rc-prepared-row`): inline "Prepared for" label + editable client name input
- **Meta strip** (`rc-cover-meta-strip`): horizontal assessment #, date, asset type, environment, verification status, optional comparison scan
- Trust indicators (verified badges)
- Divider line → Executive summary → Recommended actions → meta grid → risk breakdown chart

**Print layout**: `report-header-card-clean` has `break-after: page` so the cover fills exactly one printed page; key findings start on page 2; full findings on page 3.

### Risk Breakdown Chart (`rbc-*`)
`renderRiskBreakdownChart(summary)` — rendered inside the cover card below the meta grid (client mode only):
- **Header row**: "Risk Breakdown" label + total findings count
- **Stacked bar** (`rbc-bar-track` + `rbc-bar` + `rbc-seg`): proportional colored segments with `print-color-adjust: exact` for PDF printing
- **Tile grid** (`rbc-tiles`): 4-column grid of severity tiles (Critical/High/Medium/Low), each with count + label in severity-matched colors and borders
- **Info note**: if informational findings exist, a small note below saying they're excluded from scored breakdown

### Key Findings Section (`kf-*`)
`renderKeyFindings(findings)` — rendered client-mode only, between the cover/exec card and the full findings list:
- Filters findings to `severity === "critical" || "high"`, takes top 6
- Returns empty string (no section rendered) if no priority findings exist
- **Section header**: "Key Findings" h3 + count badge pill
- **Card grid** (`kf-list`): 2-column grid of compact `kf-card` articles, each with:
  - Severity badge pill in red/amber
  - Finding title
  - One-line description
  - Business impact sentence
  - Fix hint (one sentence from `FINDING_HOW_TO_FIX[rule_id].summary` or `f.recommendation`)
- **Print**: `kf-section` has `break-before: page` + `break-after: page` (occupies its own spread before full findings); `kf-card` has `break-inside: avoid`

### Full Findings Section
Retitled "All Security Findings" in client mode (was "Security Findings"). Has class `rc-findings-section` in client mode which triggers `break-before: page` in print.

### Share link compatibility
No changes to the share link system — `#report:scanId` still works unchanged.

## "How to Fix" Per-Finding Guidance (COMPLETE)

**`FINDING_HOW_TO_FIX`** — lookup table in `static/app.js` (after `FINDING_INSIGHTS`) keyed by `rule_id`. Each entry has:
- `summary` — one focused sentence of actionable guidance (no vague advice)
- `example` — multi-line config/code block (nginx, Apache, bash, HTTP header, HTML, or text format)

**`renderHowToFix(finding)`** — returns an empty string when the rule_id has no entry (dynamic fingerprinting, nuclei/ZAP findings), otherwise returns a `<details class="htf-details">` collapsible block containing the summary paragraph and a dark `<pre class="htf-code-block">` code block.

**Coverage** — 20 specific rule IDs with tailored examples:
| Category | Rule IDs covered |
|----------|-----------------|
| Headers | `header.missing_hsts`, `missing_csp`, `missing_xfo`, `missing_xcto`, `missing_referrer_policy` |
| Transport | `transport.insecure_http`, `transport.no_https_redirect` |
| TLS | `tls.certificate_expired`, `expiring_soon`, `invalid`, `no_certificate` |
| Cookies | `cookie.missing_secure`, `missing_httponly`, `missing_samesite` |
| Content | `content.directory_listing`, `mixed_content_active`, `mixed_content_passive`, `http_reference` |
| Forms | `form.password_over_http`, `form.password_get_method` |
| Metadata | `metadata.missing_security_txt` |
| Info | `info.server_banner`, `info.powered_by_banner` |

**Rendered in both modes:**
- **Technical mode**: collapsible block below the Recommendation field
- **Client/clean mode**: collapsible block below the "What to do" field

**CSS** — `.htf-details`, `.htf-toggle` (branded uppercase label with animated ▶ chevron), `.htf-body`, `.htf-summary-text`, `.htf-code-block` (dark `#1e1e1e` background, monospace). Hidden in `@media print`.

## Change Tracking (COMPLETE)

**`renderChangeTrackingSection(scan, comparison)`** — new dedicated section visible in **both client and technical mode**. Placed after the security score block, before the report mode toggle. Only rendered for completed scans. Uses `scan.comparison` (already built by backend — no new API calls or backend changes).

**States handled:**
- `comparable` — shows full change breakdown: new / resolved / recurring / not-rechecked
- `baseline_required` — shows dashed card explaining this scan establishes the baseline for future comparison
- `legacy_scan` — shows note that comparison is unavailable for this scan

**When comparable, renders:**
- **Header chips**: `▲ N new`, `N still present`, `▼ N resolved`, `N not rechecked`
- **Score delta chip**: `▲/▼ N pts` computed by approximating previous findings as `recurring + resolved` and running `computeSecurityScore` on both sets
- **Status banner**: color-coded prose line (red = worse, green = better, amber = mixed, teal = no change)
- **"New Issues" group** (orange/red styled): finding rows with severity dot + severity label + title + URL + page count; resolved titles shown with strikethrough
- **"Resolved" group** (green styled): same format, titles struckthrough
- **Persistent note**: "N issues carried over unchanged" (no full list to avoid clutter)
- **Not-rechecked note**: if applicable

**Visual enhancements:**
- `finding-state-new` cards now also have `background: rgba(220,38,38,0.025)` for stronger contrast
- `_ctScoreDelta()` reconstructs approximate previous/current score from comparison finding lists — shows how the security posture changed between scans

**Data source**: `scan.comparison` from `/api/scans/{id}` — fields `new_findings`, `recurring_findings`, `resolved_findings`, `not_rechecked_findings`, `new_count`, `recurring_count`, `resolved_count`, `not_rechecked_count`, `previous_scan`, `status`, `reason`

## Structured Security Scoring System (COMPLETE)

**`computeSecurityScore(findings, summary, scan)`** — replaces the old single-value `computeConfidenceScore`. Returns:
- `overall`: `{ score, label, color }` — weighted average across 5 categories (used as Assessment Confidence in exec block)
- `categories`: object with keys `tls`, `headers`, `auth`, `application`, `scanHealth`; each has `{ score, label, color, positives[], negatives[] }`
- `hurtingScore`: top-8 deductions sorted by impact (with category, impact text, severity, deduct points)
- `isEmpty`: true if no deductions and scan health is clean

**Five scoring categories** (weights in overall):
1. **TLS Security** (25%) — `transport.*` and `tls.*` rule_ids; `testssl.*` findings via severity fallback (capped per severity)
2. **HTTP Headers** (20%) — `header.*`, `info.server_banner`, `info.powered_by_banner`
3. **Authentication Surface** (15%) — `cookie.*`, `form.*`
4. **Application Findings** (25%) — `content.*`, `metadata.*`; `nuclei.*` and `zap.*` via severity fallback
5. **Scan Health** (15%) — derived from scan metadata only (status, error count from scan-log artifact, pages crawled, coverage %)

**Positives**: derived from absence of expected rule_ids — only shown when the scanner ran and the check passed. No fabricated data.

**`renderSecurityScoreBlock(secScore, scan)`** — renders the visual breakdown section:
- Circular ring showing overall score with color-coded border
- Horizontal bar per category (score + label + colored fill + neg/pos detail rows)
- "What's hurting your score" prioritized list with category badge, impact text, point deduction
- Weight note footer

**Placement**: between exec risk block and report mode toggle, visible in both client and technical modes. Only shown for completed scans.

## Attack Surface Mapping (COMPLETE)

**Backend**: `db.get_attack_surface(asset_id?)` — aggregates pages, coverage artifact endpoints, and fingerprinting findings from completed passive scans; classifies risky endpoints; extracts domains, open ports, external services; route: `GET /api/attack-surface[?asset_id=N]`

**Frontend JS** (all in app.js):
- `_classifyEndpoint(url)` — flags unencrypted, non-standard port, sensitive path, query params
- `_parseAttackSurfaceFromScan(scan)` — derives full attack surface from already-loaded scan detail object (pages + coverage artifact endpoints + fingerprinting findings); no extra API call
- `renderAttackSurfaceSection(scan)` — renders inline attack surface block inside the scan report (shows in both client and technical mode); placed after coverage block, before findings
- `renderAttackSurfaceDashboardCard(data)` — renders dashboard summary card from API response
- `loadAndRenderAttackSurfaceCard()` — async; calls `/api/attack-surface`, renders dashboard card; called from `renderDashboard()`

**HTML**: `<div id="attack-surface-card">` in index.html (after activity-timeline)

**CSS**: `.as-*` classes — section layout, stat chips, domain/port chips, endpoint rows with risk flag badges, service rows, collapsible details; `.as-dashboard-card` — dashboard summary card with headline stats and footer chips

## Notes

- **Nuclei** binary at `tools/nuclei/nuclei` (v3.3.7); templates at `/home/runner/nuclei-templates` symlinked to `.sitewatch-runtime/nuclei/home/nuclei-templates`. Scan manager enriches Nuclei scans with discovered page URLs from prior passive scans (scope-validated: only in-scope http/https URLs matching the asset's root host are passed). Frontend tags findings as Active (nuclei/zap) or Passive (builtin-passive) with color-coded badges.
- `testssl.sh` is available at `tools/testssl.sh/testssl.sh`
- A SQL syntax bug in `db.py:list_assets` (missing `(` on first subquery) was fixed during initial setup

## AI Remediation Guidance (added 2026-04-16)

- **Service**: `sitewatch/ai_service.py` — `generate_remediation_suggestion(finding)` uses Replit AI Integrations (OpenAI-compatible, model `gpt-5`). Sanitizes inputs (caps length, strips control chars) and outputs to mitigate prompt injection. Returns structured JSON: `what_this_means`, `how_to_fix`, `example`. Never raises; surfaces failures via `ok=False`.
- **DB columns** (on `findings`): `ai_suggestion` (JSON text), `ai_generated_at`, `ai_edited` (bool), `ai_model`, `ai_updated_by`. Migrations via `_ensure_column`.
- **DB method**: `Database.set_finding_ai_suggestion(finding_id, suggestion_json, model, actor, edited, force)` — returns `"manual_lock"` if `ai_edited=True` and `force=False`.
- **Permission**: `finding.ai` (admin, analyst, developer). Mirrored in frontend `hasPermission()`.
- **Routes**:
  - `POST /api/findings/:id/ai-suggest` — generate + persist (set `ai_edited=False`). Body: `{"force": true}` to overwrite a manually edited entry. 409 on `manual_lock`, 503 if AI not configured, 502 if AI call fails.
  - `PUT /api/findings/:id/ai-suggest` — save manual edit. Body: `{"suggestion": {what_this_means, how_to_fix, example}}`. Sets `ai_edited=True`. Server gained a `do_PUT` dispatcher (previously only GET/POST).
- **GET findings** automatically include all `ai_*` fields via `_normalize_finding_row`.
- **Frontend**: `renderAiSuggestion()` adds a purple-bordered block under each finding card with "Recommended Fix (AI-assisted)", inline edit textareas, Edited badge, model + timestamp metadata. Handlers `handleAiGenerate / openAiEditor / handleAiSave` are wired through the existing `setupRemediationDelegation()` event delegation.
- **PDF**: `pdf_report.py` Detailed Findings section emits "Recommended Fix (AI-assisted)" with `What this means / How to fix / Example` rows when `ai_suggestion` present.
- **Audit**: `finding.ai_generate` and `finding.ai_edit` actions logged with actor + model.
- **Env**: `AI_INTEGRATIONS_OPENAI_BASE_URL`, `AI_INTEGRATIONS_OPENAI_API_KEY` (auto-set by Replit AI Integrations; no user-provided key needed; billed to Replit credits).

## Multi-Tenant Client Portal (added 2026-04-16)

- **DB tables**: `clients`, `client_members`, `client_invites`, `client_sessions`. `assets.client_id` and `scans.client_id` columns; SQLite triggers auto-propagate client_id from assets→scans on INSERT/UPDATE.
- **Roles/perms**: `client_viewer` role has empty internal permissions (cannot reach `/api/*` admin surface). New `client.manage` permission granted to admin/analyst.
- **Cookies**: internal users use `sw_session`; client portal uses separate `sw_client` (HttpOnly, SameSite=Lax, 72h).
- **Server routes**:
  - Public (no internal auth): `POST /api/client/auth/request` (magic link, rate-limited per socket IP, neutral response, dev-mode link in body), `GET /client/auth/verify?token=…` (consumes single-use token, sets `sw_client`, redirects to `/client`)
  - Client-authed: `GET /api/client/me`, `/api/client/assets`, `/api/client/scans`, `/api/client/scans/:id` (uses `_client_view_payload` — strips evidence/internal IDs), `/api/client/scans/:id/report.pdf` (forces `client_mode=True` → no evidence/rule_id in PDF). All filtered server-side via `list_assets_for_client` / `list_scans_for_client` / `scan_belongs_to_client`. Cross-tenant scan IDs return 404.
  - Admin (`client.manage`): `GET/POST /api/clients`, `GET /api/clients/:id/members`, `POST /api/clients/:id/invite` (returns `invite_link`), `POST /api/clients/:id/members/:mid/revoke`, `POST /api/assets/:id/assign-client` (body `{"client_id": N|null}`).
- **Frontend**: `static/client.html` is the standalone portal SPA (login screen + asset/report list + scan detail with risk rating, severity grid, change summary, AI-aware findings, PDF download). Admin "Clients" tab in `static/app.js` (`initClientsTab`) provides create/list/invite/revoke/assign workflows; tab is gated by `client.manage`.
- **Audit**: `client.create`, `client.invite`, `client.member.revoke`, `asset.assign_client`, `client.login.request`, `client.login.success`, `client.scan.view`, `client.report.download`.
- **Single-use magic links**: `client_invites.consumed_at` enforced; expired/consumed tokens redirect with `?err=invalid_or_expired`. Login-link TTL 30 minutes; invite-link TTL 7 days; client session TTL 72 hours; revoking a member also deletes their active sessions.

## SQLite-backed Background Job Queue (added 2026-04-16)
- **Goal**: Replace in-memory `queue.Queue` with a durable, observable job queue that survives restarts and supports retries, dedup, and an admin UI.
- **Schema**: `jobs` table — `id, type, status, payload_json, priority, dedupe_key, attempt_count, max_attempts, run_after, locked_at, locked_by, last_error, related_entity_type/id, created/started/completed_at`. Indexed on `(status, run_after, priority)`, `(type, status)`, `dedupe_key`, `completed_at`.
- **DB methods** (`sitewatch/db.py`): `enqueue_job`, `claim_next_job` (atomic `BEGIN IMMEDIATE` + `UPDATE`), `complete_job`, `fail_job` (with optional retry), `cancel_job`, `retry_job`, `list_jobs`, `count_jobs_by_status`, `reap_stuck_jobs`, `cleanup_old_jobs`.
- **Worker pool** (`sitewatch/job_queue.py`): `JobQueue` class with N daemon worker threads polling for due jobs, exponential backoff (30s base, doubling, 15min cap), watchdog reaping `running` jobs whose worker died after a 30-min grace window, and a 6-hour retention loop deleting `completed/cancelled` after 7 days and `failed` after 30. Handlers registered by type: `register("scan", handler)`.
- **Integration with ScanManager**: `ScanManager(start_inline_workers=False)` skips the legacy in-memory worker threads. `scan_manager.set_job_queue(jq)` wires the persistent queue. `enqueue_scan(...)` now pushes to the `jobs` table with `dedupe_key=f"scan:{scan_id}"`. The job handler calls a new public `execute_scan_payload(payload)` extracted from the original `_worker_loop` body. The legacy worker loop remains as a fallback when no JobQueue is wired.
- **Routes** (`sitewatch/server.py`): `GET /api/jobs?status=&type=&limit=&offset=` returns `{jobs, summary}`; `POST /api/jobs/<id>/cancel` (queued only); `POST /api/jobs/<id>/retry` (failed/cancelled only). All gated on `audit.view`. Cancel/retry are audit-logged as `job.cancel` / `job.retry`.
- **UI** (`static/index.html` + `initJobsTab` in `static/app.js`): Jobs admin tab showing status summary, filterable table, cancel/retry buttons, and a nav badge counting `queued+running`. Polls every 8s.
- **Bootstrap** (`app.py`): Constructs `JobQueue(num_workers=config.queue.max_concurrent_scans)`, registers the scan handler, calls `scan_manager.set_job_queue(jq)`, then `jq.start()`. Shuts down cleanly with `jq.stop()` before `scan_manager.shutdown()`.
- **Smoke tests**: Admin login → enqueue scan via `/api/scans` → job appears in `/api/jobs` as `running` then `completed`. Cancel queued job → status flips to `cancelled`. Retry failed/cancelled job → reset to `queued`. After server restart, recovered scans (per `fail_incomplete_scans`) and queued jobs persist correctly.

### Post-review hardening (2026-04-16)
- **Heartbeats**: Each running job now has a heartbeat thread that refreshes `locked_at` every 30s via `database.heartbeat_job(job_id, worker_id)`. The watchdog grace was tightened to 5 minutes; long-running scans no longer get falsely reaped.
- **Restart recovery**: Removed `database.fail_incomplete_scans(...)` from `app.py` (it conflicted with the durable queue by marking scans failed while their jobs were still queued). Replaced with `database.requeue_running_jobs()` which re-queues any jobs left in `running` from a dead process.
- **Legacy scan watchdog gated**: `ScanManager._watchdog_loop()` now skips `expire_stale_scans()` when `self.job_queue` is wired, eliminating divergence between `scans` and `jobs` tables.
- **RBAC**: Added dedicated `job.manage` permission (admin only). `/api/jobs/<id>/cancel` and `/api/jobs/<id>/retry` require it. UI hides Cancel/Retry buttons for non-admins; the Jobs tab itself remains visible to anyone with `audit.view` (read-only).

### Logging standardization (2026-04-18)
- **Tagged events**: All privileged HTTP denials emit `[AUTH_DENIED]` (user/role/permission/route/method/reason). HTTP exception paths emit `[HTTP_ERROR]`. Background subsystems tag `[JOB_ERROR]` / `[JOB_WARN]` / `[JOB_FAILED]` / `[JOB_REAPED]` (job_queue), `[NOTIFY_RETRY]` / `[NOTIFY_FAILED]` (notifier), `[AI_ERROR]` (ai_service), `[SCAN_ERROR]` (scan_manager).
- **Auth-deny coverage**: top-level do_GET/do_PUT/do_POST guards, `_require_permission`, `_require_admin` (both branches), and onboarding endpoints all route through `_log_auth_denied(...)`. Architect PASS.
- **Formatter**: `sitewatch/logging_setup.py` provides StructuredFormatter (default) and JSONFormatter (toggle via `SITEWATCH_LOG_JSON=1`). Helpers `log_event/log_info/log_warn/log_error` emit `[TAG] key=val ... message`. Existing `logger.warning/error` calls were prefix-tagged in place — no signature changes — to keep diff minimal and risk low.

### System Health panel (2026-04-18)
- **Endpoint**: `GET /api/admin/system-health` (admin-gated). Single source of truth for the admin "System health" page under Team/Settings.
- **Payload**: `scanners[]` (availability, installed_path, missing_dependencies, last_success, last_failure, last_run_at, avg_duration_ms, run counts) + `job_queue` (queued/running/failed/completed/cancelled, by_status, recent_failures[5], oldest_queued_at) + `binary_dependencies` (hexdump/openssl/dig/nslookup via shutil.which) + `nuclei_templates` (template count + last bootstrap).
- **DB helpers**: `db.get_job_queue_health()` aggregates jobs by status with recent failure list. `db.get_scanner_runtime_stats()` extended with `last_success`.
- **UI**: Renamed legacy "Scanner diagnostics" to "System health"; queue + dependency summary cards render above per-scanner cards; both feed from the same endpoint to eliminate the previous schema mismatch. Architect PASS.

## Hardening: scan-time DNS revalidation + redirect/Playwright SSRF guards

- `sitewatch/assets.py` exposes `UnsafeTargetError`, `assert_url_safe()`, `safe_urlopen()` (with `_SafeRedirectHandler` re-validating every 30x hop), and `safe_create_connection()`. `safe_urlopen` now wires its `context=` SSL kwarg through `HTTPSHandler(context=...)` (urllib's `opener.open` ignores `context`).
- Wired into `sitewatch/scanners/passive.py` (`_fetch`, http→https redirect probe, cert-probe socket dial), `sitewatch/verification.py::_default_fetch_text`, and `sitewatch/scanners/js_renderer.py` (Playwright `page.goto` is now host-gated — no headless-browser SSRF bypass).
- `notifier.py` and admin-controlled outbound calls in `sitewatch/server.py` (GitHub/Jira/Linear) intentionally left as-is — admin-supplied URLs, different threat model.
- Regression tests: `tests/test_security_regression.py` — stdlib-only; runnable via `TARGET_URL=https://... python3 tests/test_security_regression.py`. Six classes: IDOR scoped reads, SSRF target blocks, public-payload redaction (15 patterns × 3 surfaces), share-token edge cases, auth/session enforcement (anonymous + forged-cookie + logout invalidation), rate-limit thresholds. Exits non-zero on any regression. 109/109 local pass.

**Tier 2 — Attack-chain synthesis layer**: `sitewatch/attack_chains.py` (pure functions, no I/O). Five detectors turn existing findings + attack surface + protection state into prioritized breach narratives:
- `auth_surface_unprotected` — public login/admin endpoints with no active blocking
- `regression_chain` — regressed finding plus another reachable identity surface
- `compounded_identity_exposure` — ≥2 medium identity-category findings
- `sensitive_endpoint_exposed` — passive scanner found `/.env`, `/config`, `/backup`, etc.
- `credential_interception` — unencrypted endpoint plus identity finding(s)

Each chain returns `{key, title, severity, confidence, why_it_matters, prerequisites, likely_next_step, fix_order, evidence}`. Sorted by severity then confidence. Wired as `GET /api/attack-chains[?asset_id=N]` in `server.py` next to the trust endpoints (same `report.view` permission, same IDOR guard). Pulls from `db.list_findings`, `db.get_attack_surface`, `db.get_asset` — no new tables. Unit tests at `tests/test_attack_chains.py` (29/29 pass).

**Tier 3 — Fix prioritization & decision engine**: `sitewatch/fix_plan.py` (pure functions, no I/O). Builds on findings + attack chains + asset/protection state without rebuilding any of them. Four phases:

1. *Per-finding priority scoring* — `compute_priority(finding, ctx)` returns `{score, label, factors[]}` from six transparent factors: severity base (critical=80/high=55/medium=30/low=10), exposure (+8 identity-category, +6 if URL is on the public attack surface, -4 if `threat_blocking_active`), exploitability (±confidence), chain participation (+20 first chain, +5 per additional, +10 if any chain is critical), regression (+25 if `remediation_status='regressed'`), recency (+5 ≤7d, -5 if open ≥60d and ≤medium). Label bands: Immediate ≥85, High ≥60, Medium ≥35, Low <35.
2. *Chain-aware indexing* — `index_chains_by_finding(chains)` inverts the chain payload's `evidence.finding_ids` into `{finding_id: [chain, ...]}`; `chain_impact_sentence(chains)` produces the human line "Fixing this breaks N attack paths: ...".
3. *Recommended Fix Plan* — `_FIX_GROUP_ORDER` enforces dependency order: regressed → identity/auth surface → sensitive-endpoint leaks → critical chains → other criticals/highs → mediums → lows. Each step carries `depends_on_step` so the previous group must precede the next.
4. *Business impact mapping* — `business_impact(finding, chains)` maps category + chain keys onto three dimensions (account_takeover / data_exposure / service_disruption) with plain-language `why_it_matters` and `if_ignored` sentences.

Wired as `GET /api/fix-plan[?asset_id=N]` in `server.py` next to `/api/attack-chains` (same `report.view` permission, same IDOR existence check, same error envelope). Reuses `db.list_findings`, `db.get_attack_surface`, `db.get_asset`, and `attack_chains.compute_attack_chains` — no new tables. Excludes terminal statuses (`fixed`, `verified`, `false_positive`, `accepted_risk`). Finding titles run through `trust._safe_finding_title` to scrub URLs/IPs/paths.

Unit tests at `tests/test_fix_plan.py` (41/41 pass) cover scoring monotonicity, chain/regression boosts, label bands, business-impact mapping, group ordering, dependency chaining, and exclusion of terminal statuses. Live validation against asset 437 (Peptiva, 170 open findings, 2 active chains): regressed cookie finding in 2 chains scores **111/Immediate** while the equivalent fresh non-chain finding scores **35/Medium**; the four-step plan correctly opens with "Stop the bleeding (regressions)". Regression suite extended to **110 tests** (added anonymous probe of `/api/fix-plan`).

## Platform Admin Tools (added 2026-04-21)
Super_admin (rob@scanforgex.com) UI for tenant management — was previously
forced to hand-edit SQLite to onboard or remove customers.

DB layer (`sitewatch/db.py`):
- `users.is_active` column (idempotent migration). `authenticate_user`
  rejects rows where `is_active = 0`.
- `set_user_active(user_id, bool)`, `purge_tenant(user_id)` (cascade
  deletes assets→scans→findings/pages/artifacts/events/alerts/shares→
  schedules, plus notification_channels, client_members, clients,
  sessions; nulls audit_log.actor_user_id; deletes the user row),
  `list_tenants_with_stats()` (excludes super_admin).

API (`sitewatch/server.py`, gated by `_require_super_admin`):
- `GET  /api/platform/tenants` — list with asset/scan counts, last seen.
- `POST /api/platform/onboard` — body `{name, email, role}`; returns
  `{user, temp_password}` ONCE (not stored). Uses `secrets.token_urlsafe(12)`.
- `POST /api/platform/tenants/{id}/suspend|reactivate` — flip is_active.
- `POST /api/platform/tenants/{id}/purge` — requires `confirm_email`
  matching the tenant; cannot target self or other super_admins.

Frontend (`static/index.html`, `static/app.js`):
- New `#section-platform` card and "Platform" nav link / top-right button
  visible only when `state.currentUser.role === "super_admin"`.
- Tenant table with suspend/reactivate/purge buttons, onboard modal that
  surfaces the temp password with copy-to-clipboard.

Tests: `tests/test_platform_admin.py` — 8 tests covering DB cascade,
suspend gating of `authenticate_user`, HTTP gating (regular admin gets
403), onboard temp-password login, suspend→login lockout→reactivate,
purge email-confirmation, self-target protection. All pass.
