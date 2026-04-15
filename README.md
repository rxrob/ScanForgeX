# SiteWatch

SiteWatch is a local security platform for **authorized** website assessment. It gives you a searchable asset inventory, a built-in passive scanner, queued external scanner execution, and a way to import **OWASP ZAP JSON reports** so you can review findings in one interface.

## What it does

- Registers websites you own or have permission to assess.
- Restricts new assets and scan runs to hostnames listed in `config.json`.
- Runs a built-in passive scan that checks:
  - insecure transport
  - missing common security headers
  - weak cookie flags
  - password forms over HTTP or using GET
  - mixed content and a few exposure patterns
- Queues scan jobs and tracks `queued`, `running`, `completed`, and `failed` states.
- Applies queue guardrails so duplicate active scans, queue overload, and rapid repeat submissions are rejected early.
- Runs **Nuclei** and normalizes JSONL findings into the shared SiteWatch schema.
- Runs **testssl.sh** with a focused passive-safe TLS profile and normalizes findings into the same schema.
- Imports ZAP JSON reports and turns alerts into searchable findings.
- Stores assets, scans, raw scanner artifacts, pages, and normalized findings in SQLite.
- Shows scanner install status plus exact install commands in the UI.
- Includes a safe `example.com` validation target so you can test live execution without adding a custom asset first.
- Lets you open scan detail views with severity summaries, target timelines, grouped findings/tool output/tool errors, exports, and a diff against the previous completed scan for the same asset + scanner + mode.

## Quick start

1. Edit `config.json` and add the domains you are authorized to assess under `allowlist_hosts`.
2. If you want external scanning, install the binaries you plan to use and make sure they are on your `PATH` or update `scanner_tools` in `config.json`.
3. Start the platform:

```bash
python3 app.py
```

4. Open [http://127.0.0.1:8080](http://127.0.0.1:8080).
5. Check the scanner catalog to confirm `nuclei` and `testssl.sh` are installed, or copy the provided install commands.
6. Add an asset or use the built-in safe validation target, choose a scanner, pick `Quick` or `Full` mode, and queue a job.
7. Click any scan card to inspect severity summaries, grouped output, target history, exports, and scan-to-scan differences.

## Scanner notes

- `builtin-passive` is always available and is the safest default starting point.
- `Quick` mode is the default and is tuned for fast, repeatable validation.
- `Full` mode is available for `nuclei` and `testssl.sh` when you want broader coverage and are comfortable with longer runtimes.
- `nuclei` is run with JSONL export plus conservative defaults such as omitted raw request/response bodies, update checks disabled, and throttled concurrency.
- `testssl.sh` is run with `OFFENSIVE=false`, JSON export, and a focused protocol check profile so live validation stays passive-safe and easier to debug.

## Notes about ZAP

ZAP is not installed in this workspace, so this MVP does **report ingestion** rather than driving ZAP directly. A normal flow is:

1. Run ZAP yourself against an owned/authorized target.
2. Export the JSON report.
3. Paste or load that JSON into SiteWatch.

## Project layout

- [app.py](/Users/rob/Desktop/PenTesting/app.py)
- [config.json](/Users/rob/Desktop/PenTesting/config.json)
- [sitewatch/config.py](/Users/rob/Desktop/PenTesting/sitewatch/config.py)
- [sitewatch/db.py](/Users/rob/Desktop/PenTesting/sitewatch/db.py)
- [sitewatch/scan_manager.py](/Users/rob/Desktop/PenTesting/sitewatch/scan_manager.py)
- [sitewatch/scanners/base.py](/Users/rob/Desktop/PenTesting/sitewatch/scanners/base.py)
- [sitewatch/scanners/models.py](/Users/rob/Desktop/PenTesting/sitewatch/scanners/models.py)
- [sitewatch/scanners/nuclei.py](/Users/rob/Desktop/PenTesting/sitewatch/scanners/nuclei.py)
- [sitewatch/scanners/passive.py](/Users/rob/Desktop/PenTesting/sitewatch/scanners/passive.py)
- [sitewatch/scanners/registry.py](/Users/rob/Desktop/PenTesting/sitewatch/scanners/registry.py)
- [sitewatch/scanners/subprocess_runner.py](/Users/rob/Desktop/PenTesting/sitewatch/scanners/subprocess_runner.py)
- [sitewatch/scanners/testssl.py](/Users/rob/Desktop/PenTesting/sitewatch/scanners/testssl.py)
- [sitewatch/scanners/zap_report.py](/Users/rob/Desktop/PenTesting/sitewatch/scanners/zap_report.py)
- [sitewatch/server.py](/Users/rob/Desktop/PenTesting/sitewatch/server.py)
- [static/index.html](/Users/rob/Desktop/PenTesting/static/index.html)
- [static/app.js](/Users/rob/Desktop/PenTesting/static/app.js)
- [static/styles.css](/Users/rob/Desktop/PenTesting/static/styles.css)

## Extending it

Good next steps if you want to keep building:

- Add authentication and user roles if multiple testers will use it.
- Add a screenshot or HTML snapshot store for each page result.
- Add remediation workflow fields such as owner, due date, and status history.
- Add connectors for Nmap or a live ZAP daemon for assets you explicitly control.

## Testing

Run the included unit tests with:

```bash
python3 -m unittest discover -s tests
```
