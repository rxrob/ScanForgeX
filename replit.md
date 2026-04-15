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

- **Language**: Python 3.11 (no external packages — stdlib only)
- **Port**: 5000 (bound on `0.0.0.0` for Replit preview)
- **Workflow**: `Start application` — `python app.py`

## Config

Key settings in `config.json`:
- `host`: `"0.0.0.0"` (required for Replit preview)
- `port`: `5000`
- `allowlist_hosts`: domains permitted for scanning
- `scanner_tools`: paths to Nuclei and testssl.sh binaries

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
- **Report Branding**: Editable company name, report title, and client name fields (persisted in `localStorage` as `sw_report_meta`).
- **Report Status Tracking**: Draft → Sent → Viewed badges (persisted as `sw_report_statuses`). Share click → Sent. Hash link open → Viewed.
- **Share Report**: "Share Report" button copies `#report:SCAN_ID` hash link. Opening link auto-activates clean mode and marks as Viewed.
- **Next Steps**: Client-mode section at report bottom with 3–5 non-technical action items.
- **Generated On / Scan ID stamp**: Assessment date, scan ID, comparison reference shown in client mode header.
- **Enhanced Export (client mode)**: "Copy Executive Summary" (clipboard) + "Download / Print Report" (window.print).
- **Print CSS**: `@media print` hides nav/dashboard/scan-list, preserves report content with clean margins.
- **Scan polling**: `startScanPoll(scanId)` polls every 3s, guarded by `_scanPollId`.
- **Auth profiles**: Attachment gated on `asset.verification_status === "verified"`.
- **Comparison**: 2×2 grid (New/Recurring/Resolved/Not Rechecked), handles legacy_scan, baseline_required, comparable.
- **Findings**: Grouped by severity (critical→info) with observation_state badges; low/info groups auto-collapse.

## Notes

- The `nuclei` scanner is marked unavailable (binary not installed); `testssl.sh` is available at `tools/testssl.sh/testssl.sh`
- A SQL syntax bug in `db.py:list_assets` (missing `(` on first subquery) was fixed during initial setup
