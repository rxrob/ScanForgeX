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

- **Scan form**: Structured pre-submission summary shows asset, scanner, mode, policy, auth profile, and eligibility (Ready/Blocked) before submit. Submit disabled when ineligible. `updateScannerNote()` re-evaluates on asset/scanner/mode changes.
- **Post-submit**: Flash message includes scan ID. State auto-selects the new scan and refreshes all data.
- **Scan polling**: `startScanPoll(scanId)` polls `/api/scans/{id}` every 3s for queued/running scans. Stops on terminal state, scan switch, or error. `stopScanPoll()` called in `loadScanDetail()` before loading any scan to prevent leaked timers.
- **In-progress banner**: `renderScanDetail()` shows a pulsing progress banner for queued/running scans.
- **Scan list**: Shows scan IDs, selected scan outline, and active (in-progress) border accent.
- **Auth profiles**: Attachment gated on `asset.verification_status === "verified"`.
- **Comparison**: 2×2 grid (New/Recurring/Resolved/Not Rechecked), handles legacy_scan, baseline_required, and comparable states.
- **Findings**: Grouped by severity (critical→info) with observation_state badges.

## Notes

- The `nuclei` scanner is marked unavailable (binary not installed); `testssl.sh` is available at `tools/testssl.sh/testssl.sh`
- A SQL syntax bug in `db.py:list_assets` (missing `(` on first subquery) was fixed during initial setup
