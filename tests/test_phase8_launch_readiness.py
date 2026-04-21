"""Phase 8 launch-readiness checks.

These tests are intentionally narrow: they encode the contracts that Phase 8
shipped so a careless future change cannot silently undo the polish. They do
not run scanners, do not need network, and complete in <1s.

Coverage:
  * theme-calm is applied to the admin shell (index.html), and the customer
    share viewer is NOT auto-themed (kept on warm "paper" palette).
  * Coverage-limited callout is rendered consistently for all three audience
    modes (Engineering / Management / Executive) by a single shared helper.
  * The new performance indexes added in db.py are actually created on
    startup and discoverable via sqlite_master.
"""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from sitewatch.db import Database


REPO = Path(__file__).resolve().parent.parent
APP_JS = (REPO / "static" / "app.js").read_text(encoding="utf-8")
INDEX_HTML = (REPO / "static" / "index.html").read_text(encoding="utf-8")
SHARE_HTML = (REPO / "static" / "share.html").read_text(encoding="utf-8")


class CalmThemeAppliedTests(unittest.TestCase):
    """Phase 8 part 1: calm theme is the default skin for the admin shell."""

    def test_admin_shell_body_has_theme_calm(self):
        self.assertIn('<body class="theme-calm">', INDEX_HTML)

    def test_share_page_does_not_force_theme_calm(self):
        # The share viewer intentionally keeps the warm paper palette so
        # customer-facing reports stay visually distinct from the operator
        # shell. If someone adds theme-calm here we want to know.
        self.assertNotIn('class="theme-calm"', SHARE_HTML)


class AudienceCoverageNoteTests(unittest.TestCase):
    """Phase 8 part 2: coverage note appears in every audience mode."""

    def test_shared_helper_exists(self):
        self.assertIn("function renderAudienceCoverageNote(", APP_JS)

    def test_helper_handles_each_audience(self):
        # The helper switches intro copy by audience key — make sure all
        # three are still wired so we never silently drop one.
        for key in ("engineering:", "management:", "executive:"):
            self.assertIn(key, APP_JS,
                          f"audience key {key!r} missing from coverage helper")

    def test_helper_invoked_in_report_render(self):
        # Wired into the report header so all 3 audience modes get it,
        # not just management.
        self.assertIn("renderAudienceCoverageNote(scan, _reportAudience)",
                      APP_JS)

    def test_management_block_no_longer_duplicates_callout(self):
        # The previous in-block coverage paragraph was hoisted to the
        # shared helper. Make sure we did not regress to the duplicate.
        self.assertNotIn(
            "Interpret remediation status with that limitation in mind.</p>",
            APP_JS,
        )

    def test_no_offensive_vocabulary_in_audience_strings(self):
        # Same constraint we hold elsewhere: no scary/offensive vocabulary
        # surfaces in customer-visible audience copy.
        forbidden = ("bypass", "evade", "exploit mode", "attack mode")
        snippet_idx = APP_JS.find("function renderAudienceCoverageNote(")
        self.assertGreater(snippet_idx, 0)
        snippet = APP_JS[snippet_idx:snippet_idx + 1500].lower()
        for word in forbidden:
            self.assertNotIn(word, snippet,
                             f"forbidden word {word!r} in coverage helper")


class PhaseEightIndexesTests(unittest.TestCase):
    """Phase 8 part 4: new performance indexes are created on startup."""

    def test_new_indexes_present(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "p8.sqlite")
            with sqlite3.connect(db.path) as conn:
                rows = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='index'"
                ).fetchall()
            names = {r[0] for r in rows}
        for expected in (
            "idx_findings_scan",
            "idx_scans_asset_requested",
            "idx_aat_asset_checked",
        ):
            self.assertIn(expected, names,
                          f"expected index {expected} missing")


if __name__ == "__main__":
    unittest.main()
