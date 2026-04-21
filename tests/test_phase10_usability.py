"""
Phase 10 — Practical usability pass.

Locks in the four contracts established in Phase 10:

    1. Dashboard prioritization — the attention panel renders directly
       below the hero, before the summary-cards metric row, the live
       queue, and the activity timeline. Its population logic covers
       failed scans, unverified assets, findings to review,
       coverage-limited (partial_complete) scans, and stale verified
       assets.

    2. Company-admin simplification — operator-heavy nav entries (Jobs,
       ZAP Import) are gated to super_admin, not admin, so tenant
       admins do not see internal queue / import tooling in the nav
       overflow.

    3. Dangerous-action safety audit — high-impact destructive actions
       still require an explicit, typed confirmation. Specifically, the
       team-user delete handler was upgraded from plain confirm() to a
       typed-email prompt. Existing typed confirmations (DELETE for
       scan delete, PURGE for company purge) remain intact.

    4. Scans vs findings separation — the scans-list card still
       renders before the findings-list card inside section-findings,
       preserving the scan-job-first feel established in Phase 9.

These are static asserts against the on-disk HTML/JS; they do not boot
the app. Mirrors the style of tests/test_phase9_ux_polish.py.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
INDEX_HTML = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
APP_JS = (ROOT / "static" / "app.js").read_text(encoding="utf-8")


def _index_of(needle: str, haystack: str = INDEX_HTML) -> int:
    idx = haystack.find(needle)
    assert idx != -1, f"expected to find {needle!r} in document"
    return idx


class DashboardPrioritizationTests(unittest.TestCase):
    """Part 1 — attention panel comes first on the dashboard."""

    def test_attention_panel_renders_before_summary_cards(self):
        attention = _index_of('id="attention-panel"')
        cards = _index_of('id="summary-cards"')
        self.assertLess(
            attention, cards,
            "attention-panel must render before the summary-cards metric row "
            "so 'what needs attention now' is the first thing on the dashboard",
        )

    def test_attention_panel_renders_before_live_queue(self):
        attention = _index_of('id="attention-panel"')
        live_queue = _index_of('id="live-queue"')
        self.assertLess(
            attention, live_queue,
            "attention-panel must render above the live-queue bar",
        )

    def test_attention_panel_renders_before_activity_timeline(self):
        attention = _index_of('id="attention-panel"')
        timeline = _index_of('id="activity-timeline"')
        self.assertLess(
            attention, timeline,
            "attention-panel must render above the activity-timeline",
        )

    def test_attention_panel_directly_follows_hero(self):
        hero = _index_of('id="section-welcome"')
        attention = _index_of('id="attention-panel"')
        self.assertLess(hero, attention)
        between = INDEX_HTML[hero:attention]
        # Nothing visible should sit between the hero and the attention
        # panel. Other render targets (dashboard-fix-first, remediation,
        # workspace-summary, etc.) should come AFTER the attention panel.
        for later_id in (
            'id="dashboard-fix-first"',
            'id="workspace-summary"',
            'id="summary-cards"',
            'id="first-run-card"',
        ):
            self.assertNotIn(
                later_id, between,
                f"{later_id} must not sit between hero and attention-panel",
            )

    def test_attention_panel_covers_partial_scan_signal(self):
        self.assertIn(
            'partial_complete', APP_JS,
            "renderAttentionPanel should surface coverage-limited "
            "(partial_complete) scans",
        )
        self.assertIn(
            "Coverage limited", APP_JS,
            "attention panel should label partial_complete items as "
            "'Coverage limited'",
        )

    def test_attention_panel_covers_stale_asset_signal(self):
        self.assertIn(
            "Stale coverage", APP_JS,
            "renderAttentionPanel should surface verified assets that "
            "have not been scanned recently as 'Stale coverage'",
        )
        self.assertIn(
            "THIRTY_DAYS_MS", APP_JS,
            "stale-coverage signal should use an explicit 30-day window",
        )


class CompanyAdminSimplificationTests(unittest.TestCase):
    """Part 2 — operator-heavy nav entries are gated to super_admin."""

    def _nav_entry(self, target: str) -> str:
        m = re.search(
            r'<a[^>]*data-nav-target="' + re.escape(target) + r'"[^>]*>',
            INDEX_HTML,
        )
        self.assertIsNotNone(
            m, f"expected nav entry for {target}",
        )
        return m.group(0)

    def test_jobs_nav_is_super_admin_only(self):
        entry = self._nav_entry("section-jobs")
        self.assertIn(
            'data-lock="super_admin"', entry,
            "Jobs (internal queue inspector) must be gated to super_admin, "
            "not exposed to tenant admins",
        )
        self.assertNotIn('data-lock="admin"', entry)

    def test_zap_import_nav_is_super_admin_only(self):
        entry = self._nav_entry("section-zap")
        self.assertIn(
            'data-lock="super_admin"', entry,
            "ZAP Import (operator tooling) must be gated to super_admin",
        )
        self.assertNotIn('data-lock="admin"', entry)

    def test_platform_nav_remains_super_admin(self):
        # Regression: the super_admin gate on Platform was the baseline
        # company-admin simplification and must stay intact.
        entry = self._nav_entry("section-platform")
        self.assertIn('data-lock="super_admin"', entry)

    def test_tenant_admin_surfaces_remain_available(self):
        # Clients, Team, Alerts, Schedules, Integrations must stay at
        # data-lock="admin" — those are legitimate tenant-admin tools.
        for target in ("section-clients", "section-team"):
            entry = self._nav_entry(target)
            self.assertIn(
                'data-lock="admin"', entry,
                f"{target} must remain tenant-admin accessible "
                "(lock=admin, not super_admin)",
            )


class DangerousActionSafetyTests(unittest.TestCase):
    """Part 3 — high-impact destructive actions require typed confirmation."""

    def test_user_delete_requires_typed_email(self):
        # Locate the js-delete-user click handler.
        anchor = "js-delete-user"
        idx = APP_JS.find(anchor)
        self.assertNotEqual(idx, -1)
        # The handler block is small (< ~40 lines); slice forward.
        block = APP_JS[idx : idx + 1500]
        self.assertIn(
            "Type the email exactly to confirm", block,
            "Delete-user must prompt for the user's email to confirm, "
            "not just a generic confirm('Delete this user?')",
        )
        self.assertIn("prompt(", block)
        # Guard against regression to the old one-click confirm.
        self.assertNotIn('confirm("Delete this user?")', block)

    def test_scan_delete_still_requires_typed_delete(self):
        # Regression lock — Phase 8/9 typed-DELETE gate on scan delete
        # must not be weakened during the Phase 10 pass.
        self.assertRegex(
            APP_JS,
            r'data-delete-scan-id[\s\S]{0,4000}?prompt\([^)]*DELETE',
            "scan-delete handler must still prompt for typed DELETE",
        )

    def test_company_purge_still_requires_typed_purge(self):
        self.assertIn("Type PURGE to confirm", APP_JS)

    def test_cancel_scan_still_requires_confirm(self):
        self.assertRegex(
            APP_JS,
            r'Cancel scan #\$\{scanId\}',
            "cancel-scan must still go through confirm() with the scan id",
        )


class ScansVsFindingsSeparationTests(unittest.TestCase):
    """Part 4 — scans-list still renders before findings-list."""

    def test_scans_list_before_findings_list(self):
        scans = _index_of('id="scans-list"')
        findings = _index_of('id="findings-list"')
        self.assertLess(
            scans, findings,
            "Inside section-findings, the scans-list card must render "
            "before the findings-list card so the Scans tab feels "
            "scan-job-first",
        )

    def test_section_findings_anchor_preserved(self):
        # Deep links and JS bindings rely on the section id remaining
        # "section-findings" even though the tab label is "Scans".
        self.assertIn('id="section-findings"', INDEX_HTML)


class NoOffensiveVocabularyTests(unittest.TestCase):
    """Phase 9 regression lock — copy must stay professional."""

    def test_no_attack_or_exploit_mode_vocabulary(self):
        for bad in ("attack mode", "exploit mode"):
            self.assertNotIn(bad, INDEX_HTML.lower())
            self.assertNotIn(bad, APP_JS.lower())


if __name__ == "__main__":
    unittest.main()
