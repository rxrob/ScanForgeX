"""
Phase 11 — highest-value remaining UX/product gaps.

Surgical pass after Phases 9–10. Only two real changes this phase:

    1. Scans page final pass — the scan row meta strip now includes
       completed-time, run duration, and partial-error count (when
       present) so an operator can audit a job from the list without
       opening its detail page.

    2. Terminology unification — the admin sidebar and workspace nav
       used "Scan Access" while the setup panel, header button, badges,
       and coverage-limited warnings all say "Assessment Access".
       Standardize the visible label to "Assessment Access" in both
       nav entries. The route keys (#/scan-access, #section-scan-access)
       stay the same so deep links / bookmarks keep working.

Regression locks also confirm that the Phase 9/10 contracts survive:
scans-list still before findings-list, attention panel still above
summary-cards and live-queue, user-delete still requires typed email,
Jobs/ZAP still super_admin.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
INDEX_HTML = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
APP_JS = (ROOT / "static" / "app.js").read_text(encoding="utf-8")


class ScansPageMetaTests(unittest.TestCase):
    """Part 1 — scan row meta strip carries the operator-relevant fields."""

    def _scan_row_template(self) -> str:
        # The scan-row template literal sits just after the scan-item-meta
        # opening div. Slice a generous window around it.
        anchor = '<div class="scan-item-meta">'
        idx = APP_JS.find(anchor)
        self.assertNotEqual(idx, -1, "scan-item-meta template not found")
        return APP_JS[idx : idx + 2000]

    def test_meta_includes_completed_time(self):
        tpl = self._scan_row_template()
        self.assertIn("completed ", tpl,
            "scan row meta should show 'completed {timeAgo}' for completed scans")
        self.assertIn("scan.completed_at", tpl)

    def test_meta_includes_duration(self):
        tpl = self._scan_row_template()
        self.assertIn("duration ", tpl,
            "scan row meta should show run duration (computed from "
            "started_at → completed_at)")
        self.assertIn("scan.started_at", tpl)

    def test_meta_includes_partial_error_count(self):
        tpl = self._scan_row_template()
        self.assertIn("partial_error_count", tpl,
            "scan row meta should surface how many scanner steps did "
            "not complete on partial runs")
        self.assertIn("did not complete", tpl)

    def test_meta_still_has_runtime_cap(self):
        # Regression lock — don't accidentally drop the runtime cap
        # badge when adding the new fields.
        tpl = self._scan_row_template()
        self.assertIn("max_runtime_seconds", tpl)


class TerminologyUnificationTests(unittest.TestCase):
    """Part 3 — 'Scan Access' visible label standardized to 'Assessment Access'."""

    def test_admin_nav_uses_assessment_access_label(self):
        self.assertRegex(
            INDEX_HTML,
            r'data-admin-route="scan-access"[^>]*>\s*Assessment Access\s*<',
            "Admin sidebar nav must show 'Assessment Access' (not "
            "'Scan Access') to match the setup panel heading and "
            "badges everywhere else in the app.",
        )

    def test_workspace_nav_uses_assessment_access_label(self):
        self.assertRegex(
            INDEX_HTML,
            r'data-nav-target="section-scan-access"[^>]*>\s*Assessment Access\s*<',
            "Workspace nav overflow must show 'Assessment Access'.",
        )

    def test_route_keys_preserved(self):
        # Renaming the label must not break route keys or section ids
        # — those are contractual for deep links and JS bindings.
        self.assertIn('data-admin-route="scan-access"', INDEX_HTML)
        self.assertIn('href="#/scan-access"', INDEX_HTML)
        self.assertIn('id="section-scan-access"', INDEX_HTML)
        self.assertIn('href="#section-scan-access"', INDEX_HTML)

    def test_no_visible_scan_access_label_remains(self):
        # Anchor tag inner-text check: no `<a ...>Scan Access</a>`.
        self.assertNotRegex(
            INDEX_HTML,
            r'<a[^>]*>\s*Scan Access\s*</a>',
            "Visible 'Scan Access' anchor label still present — must be "
            "renamed to 'Assessment Access' for terminology consistency.",
        )


class DashboardPriorityRegressionTests(unittest.TestCase):
    """Part 4 regression — Phase 10 dashboard ordering still holds."""

    def test_attention_panel_above_summary_cards(self):
        attention = INDEX_HTML.find('id="attention-panel"')
        cards = INDEX_HTML.find('id="summary-cards"')
        self.assertGreater(attention, 0)
        self.assertGreater(cards, 0)
        self.assertLess(attention, cards)

    def test_attention_panel_above_live_queue(self):
        attention = INDEX_HTML.find('id="attention-panel"')
        live = INDEX_HTML.find('id="live-queue"')
        self.assertLess(attention, live)


class ScansVsFindingsRegressionTests(unittest.TestCase):
    def test_scans_list_before_findings_list(self):
        scans = INDEX_HTML.find('id="scans-list"')
        findings = INDEX_HTML.find('id="findings-list"')
        self.assertLess(scans, findings)

    def test_scans_pager_exists(self):
        # Pagination visibility is a Phase 11 acceptance criterion —
        # confirm the container id exists in the JS (it's rendered
        # dynamically after a scan-list load).
        self.assertIn('id="scans-pager"', APP_JS)


class CompanyAdminRegressionTests(unittest.TestCase):
    def test_jobs_still_super_admin(self):
        self.assertRegex(
            INDEX_HTML,
            r'href="#section-jobs"[^>]*data-lock="super_admin"',
        )

    def test_zap_import_still_super_admin(self):
        self.assertRegex(
            INDEX_HTML,
            r'href="#section-zap"[^>]*data-lock="super_admin"',
        )


class DangerousActionRegressionTests(unittest.TestCase):
    def test_user_delete_still_requires_typed_email(self):
        idx = APP_JS.find("js-delete-user")
        self.assertNotEqual(idx, -1)
        block = APP_JS[idx : idx + 1500]
        self.assertIn("Type the email exactly to confirm", block)
        self.assertNotIn('confirm("Delete this user?")', block)

    def test_scan_delete_still_requires_typed_delete(self):
        self.assertRegex(
            APP_JS,
            r'data-delete-scan-id[\s\S]{0,4000}?prompt\([^)]*DELETE',
        )


if __name__ == "__main__":
    unittest.main()
