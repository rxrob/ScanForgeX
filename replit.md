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
- **Next Best Action**: `renderNextBestAction()` shows a single recommended next step (failed scans → no assets → unverified assets → no scans → unreviewed findings). Disappears when nothing actionable.
- **Attention Panel**: `renderAttentionPanel()` — verb-pill + description layout ("FIX FAILED SCAN", "VERIFY ASSET", "REVIEW FINDINGS") for top 5 items. Shows "All systems clear" state when empty.
- **Activity Timeline**: `renderActivityTimeline()` shows last 8 events from scan history (queued/started/completed/failed), clickable to navigate to scan detail.
- **Scan Priority Cues**: Scan cards show priority tags ("review", "clean", "failed") with left-border color accents.
- **Scan Story Lines**: Each scan card shows a human-readable summary ("No issues found", "N findings detected — review recommended", or the error text for failed scans). Important scans show "Next: Review report →" hint.
- **Failed Scan UX**: Failed scan cards show the actual error text and a "Review tool errors" action button (with `stopPropagation` to prevent double-trigger).
- **Asset Workflow Track**: Each asset row shows inline progress steps (Registered › Verified › Scanned › Reviewed) with green/muted styling.
- **Risk Framing**: Scan detail header includes a one-line risk summary per comparison status.
- **Collapsible Findings**: Low/info groups auto-collapse when high-impact findings present (>8 total findings with critical/high).
- **Scan form**: Structured pre-submission summary shows asset, scanner, mode, policy, auth profile, and eligibility (Ready/Blocked). Submit disabled when ineligible.
- **Scan polling**: `startScanPoll(scanId)` polls every 3s for queued/running scans. Guards with `_scanPollId` to prevent leaks.
- **Auth profiles**: Attachment gated on `asset.verification_status === "verified"`.
- **Comparison**: 2×2 grid (New/Recurring/Resolved/Not Rechecked), handles legacy_scan, baseline_required, comparable states.
- **Findings**: Grouped by severity (critical→info) with observation_state badges.

## Notes

- The `nuclei` scanner is marked unavailable (binary not installed); `testssl.sh` is available at `tools/testssl.sh/testssl.sh`
- A SQL syntax bug in `db.py:list_assets` (missing `(` on first subquery) was fixed during initial setup
