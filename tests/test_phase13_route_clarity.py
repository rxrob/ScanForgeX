"""
Phase 13 — surgical pass for deployment truth and route clarity.

Audit revealed three loose ends after Phase 12:

    1. There was no in-page proof of which build (commit) the browser
       was actually running. Operators had to guess whether a fix had
       merged to the live deployment.
    2. The legacy `#section-*` shell and the super_admin Admin Console
       (`#/dashboard`, `#/scans`, ...) looked similar enough that an
       operator could land on one and think they were on the other.
    3. When a super_admin clicked Dashboard or Scans in the main
       workspace nav, navigateTo() routed them to `section-welcome` /
       `section-findings` (the legacy shell) instead of bouncing to the
       Admin Console hash routes they were supposed to use.

Phase 13 closes those three gaps with the smallest possible surface
area:

    * `_serve_static` substitutes a `__SW_BUILD__` token in
      `index.html` with `"<phase> / <short-hash>"`, computed once at
      import time from `git rev-parse --short HEAD` (override-able via
      `SW_BUILD_PHASE` / `SW_BUILD_COMMIT` env vars).
    * `mountDashboard` and `mountScans` prepend a visible
      "Admin Console / Build / Route" banner plus an explicit
      `<h1>Admin Console Dashboard</h1>` or `<h1>Admin Console Scans</h1>`
      heading, and the scans search input gets a visible
      `<label for="scans-f-q">Search scans</label>` above it.
    * `navigateTo()` redirects super_admin users away from
      `section-welcome` / `section-findings` to `#/dashboard` /
      `#/scans` so the workspace nav lands them in the Admin Console.

These tests lock all three so a future refactor that drops any of them
will fail loudly.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
APP_JS = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
INDEX_HTML = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
SERVER_PY = (ROOT / "sitewatch" / "server.py").read_text(encoding="utf-8")


class BuildMarkerInjection(unittest.TestCase):
    """Server-side substitution of __SW_BUILD__ in index.html."""

    def test_index_html_has_build_meta_placeholder(self):
        # The meta tag must exist with the literal placeholder so the
        # server has something to substitute. If a future edit removes
        # it, the rendered Admin Console silently falls back to "dev".
        self.assertRegex(
            INDEX_HTML,
            r'<meta\s+name="sw-build"\s+content="__SW_BUILD__"',
            "index.html must declare <meta name=\"sw-build\" content=\"__SW_BUILD__\">",
        )

    def test_server_computes_build_label_at_import(self):
        # The label is computed once at module load. We don't pin the
        # exact string (it embeds the live git hash) but we lock the
        # shape: a Phase prefix and a short hash, joined by " / ".
        self.assertIn("def _compute_build_label", SERVER_PY)
        self.assertIn("SW_BUILD_LABEL = _compute_build_label()", SERVER_PY)
        self.assertIn('"git", "rev-parse", "--short", "HEAD"', SERVER_PY)
        self.assertIn('SW_BUILD_PHASE', SERVER_PY)

    def test_serve_static_substitutes_placeholder_in_index(self):
        # _serve_static must perform the byte-level replace ONLY for
        # index.html — JS/CSS bytes must not be mutated.
        snippet = SERVER_PY[SERVER_PY.find("def _serve_static") :]
        snippet = snippet[: snippet.find("\n    def ", 1)]
        self.assertIn('target.name == "index.html"', snippet)
        self.assertIn(b'b"__SW_BUILD__"'.decode(), snippet)
        self.assertIn("SW_BUILD_LABEL", snippet)


class AdminConsoleVisibleHeadings(unittest.TestCase):
    """Banner + h1 headings + visible Search scans label."""

    def test_admin_console_banner_helper_present(self):
        # The banner helper must declare the literal phrase
        # "Admin Console" and render a Route badge. The Build chip is
        # conditional (see test_build_chip_hidden_when_hash_unknown).
        self.assertIn("function _adminConsoleBanner(", APP_JS)
        banner_block = APP_JS[APP_JS.find("function _adminConsoleBanner(") :]
        banner_block = banner_block[: banner_block.find("\n  }\n") + 5]
        self.assertIn(">Admin Console<", banner_block)
        self.assertIn(">Route ", banner_block)

    def test_build_chip_hidden_when_hash_unknown(self):
        # If the deployment image lacks git, the server falls back to
        # "Phase 13 / unknown". We must NOT render that string to an
        # operator — _swBuildInfo() validates the trailing token is a
        # short hash and _adminConsoleBanner() emits the Build chip
        # only when hasHash is true.
        self.assertIn("function _swBuildInfo(", APP_JS)
        info_block = APP_JS[APP_JS.find("function _swBuildInfo(") :]
        info_block = info_block[: info_block.find("\n  }\n") + 5]
        # Rejects placeholder, validates the hex-hash shape.
        self.assertIn('"__SW_BUILD__"', info_block)
        self.assertIn("[0-9a-f]{6,40}", info_block)
        self.assertIn("hasHash", info_block)
        # Banner only emits the Build chip when the hash is real.
        banner_block = APP_JS[APP_JS.find("function _adminConsoleBanner(") :]
        banner_block = banner_block[: banner_block.find("\n  }\n") + 5]
        self.assertIn("info.hasHash", banner_block)

    def test_dashboard_renders_banner_and_h1(self):
        # mountDashboard must emit the banner with the dashboard route
        # and an h1 saying "Admin Console Dashboard". Top Priorities
        # heading was already added in Phase 12.
        block = APP_JS[APP_JS.find("async function mountDashboard()") :]
        block = block[: block.find("\n  async function ", 1)]
        self.assertIn('_adminConsoleBanner("#/dashboard")', block)
        self.assertIn("Admin Console Dashboard", block)
        self.assertIn("Top Priorities", block)

    def test_scans_renders_banner_h1_and_search_label(self):
        block = APP_JS[APP_JS.find("function mountScans()") :]
        # Stop at the next top-level function in the admin module
        # (either `function ` or `async function `).
        end = block.find("\n  function ", 1)
        end_async = block.find("\n  async function ", 1)
        if end_async != -1 and (end == -1 or end_async < end):
            end = end_async
        block = block[:end]
        self.assertIn('_adminConsoleBanner("#/scans")', block)
        self.assertIn("Admin Console Scans", block)
        # The Phase 12 input has aria-label="Search scans"; Phase 13
        # adds a *visible* <label for="scans-f-q">Search scans</label>
        # because aria-label alone is not visible to a sighted reviewer
        # doing a deployment-truth check.
        self.assertRegex(
            block,
            r'<label\s+for="scans-f-q"[^>]*>\s*Search scans\s*</label>',
            "mountScans must render a visible <label for=\"scans-f-q\">Search scans</label>",
        )


class SuperAdminNavRedirect(unittest.TestCase):
    """navigateTo() bounces super_admin Dashboard/Scans to the console."""

    def test_redirect_table_targets_admin_console_routes(self):
        # The redirect table is the single source of truth. Pin both
        # entries so a refactor that drops Scans (the more common
        # operator entry point) fails the test.
        self.assertIn("_SUPER_ADMIN_ROUTE_REDIRECT", APP_JS)
        self.assertRegex(
            APP_JS,
            r'"section-welcome"\s*:\s*"#/dashboard"',
        )
        self.assertRegex(
            APP_JS,
            r'"section-findings"\s*:\s*"#/scans"',
        )

    def test_navigate_to_checks_super_admin_role_first(self):
        # The role gate must run BEFORE the legacy section toggle so a
        # super_admin clicking Dashboard never flashes the legacy view.
        block = APP_JS[APP_JS.find("function navigateTo(sectionId)") :]
        block = block[: block.find("\nfunction ", 1)]
        # The redirect block must come before the PAGE_SECTIONS loop.
        redirect_idx = block.find("_SUPER_ADMIN_ROUTE_REDIRECT")
        sections_idx = block.find("PAGE_SECTIONS.forEach")
        self.assertGreater(redirect_idx, 0)
        self.assertGreater(sections_idx, redirect_idx)
        self.assertIn('String(u.role || "") === "super_admin"', block)
        self.assertIn("window.location.hash = target", block)


class LegacyShellNotConfusable(unittest.TestCase):
    """Admin Console must always identify itself as such."""

    def test_banner_appears_only_inside_admin_views(self):
        # The banner helper is only called from mountDashboard /
        # mountScans (Admin Console). It must not be invoked from any
        # legacy section render path.
        calls = re.findall(r"_adminConsoleBanner\(", APP_JS)
        # 1 declaration + 2 invocations = 3 occurrences total.
        self.assertEqual(
            len(calls), 3,
            f"_adminConsoleBanner should appear 3x (decl + dashboard + scans), got {len(calls)}",
        )

    def test_banner_offers_explicit_exit(self):
        # An "Exit Admin Console" affordance must be present in the
        # banner so an operator who lands there by accident has an
        # obvious way back to the legacy shell.
        self.assertIn('id="admin-console-exit-banner"', APP_JS)
        self.assertIn(">Exit Admin Console<", APP_JS)


if __name__ == "__main__":
    unittest.main()
