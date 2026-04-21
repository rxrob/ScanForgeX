"""Phase 9 UX polish checks.

Narrow regression locks for the practical UX cleanup pass. The review
flagged lots of concerns, most of which were already solved in earlier
phases (tabbed shell, role-based nav locks, attention panel, audience
modes, calm theme, platform monitoring). These tests encode the contracts
that were *still* addressed in Phase 9 so they don't silently drift:

  * Scans tab is scan-job-first — the scans list card appears above the
    findings search card inside #section-findings.
  * Filter <select>s expose aria-labels, so the generic "All …" options
    still have an accessible name.
  * Destructive actions (cancel scan, delete scan, bulk delete scans) all
    pass through a confirmation prompt in app.js.
  * Role-based nav locks remain on Platform / Clients / Team / Jobs so
    company admins can't wander into operator-only surfaces from the UI.
  * No offensive scanner vocabulary ("attack mode" / "exploit mode") has
    leaked into the admin shell. (The shared `bypass` word is allowed
    inside technical CSRF/validation copy, so we scan for the specific
    offensive-mode phrasings instead.)
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
INDEX_HTML = (REPO / "static" / "index.html").read_text(encoding="utf-8")
APP_JS = (REPO / "static" / "app.js").read_text(encoding="utf-8")


def _section_slice(html: str, section_id: str) -> str:
    start = html.find(f'id="{section_id}"')
    assert start != -1, f"section {section_id} not found"
    end = html.find("</section>", start)
    return html[start:end]


class ScansTabIsScanJobFirstTests(unittest.TestCase):
    def test_scans_list_is_rendered_before_findings_list_in_scans_tab(self):
        sec = _section_slice(INDEX_HTML, "section-findings")
        scans_idx = sec.find('id="scans-list"')
        findings_idx = sec.find('id="findings-list"')
        self.assertGreater(scans_idx, 0, "scans-list missing from Scans tab")
        self.assertGreater(findings_idx, 0, "findings-list missing from Scans tab")
        self.assertLess(scans_idx, findings_idx,
                        "Scans card must render above Findings search in the Scans tab")

    def test_scan_filters_expose_accessible_names(self):
        sec = _section_slice(INDEX_HTML, "section-findings")
        for filter_id in ("scan-filter-status", "scan-filter-scanner",
                          "filter-severity", "filter-rem-status"):
            needle = f'id="{filter_id}"'
            idx = sec.find(needle)
            self.assertGreater(idx, 0, f"{filter_id} missing")
            # aria-label must be on the same opening tag.
            tag = sec[idx:sec.find(">", idx)]
            self.assertIn("aria-label=", tag,
                          f"{filter_id} missing aria-label")


class DestructiveActionsAreConfirmedTests(unittest.TestCase):
    def test_cancel_scan_requires_confirmation(self):
        # The cancel-scan handler must prompt before firing the POST.
        handler = _match_handler(APP_JS, "data-cancel-scan-id")
        self.assertIn("confirm(", handler,
                      "cancel scan handler must call confirm() before issuing /cancel")

    def test_delete_scan_requires_typed_confirmation(self):
        handler = _match_handler(APP_JS, "data-delete-scan-id")
        # Stronger gate than confirm() — user must type DELETE.
        self.assertIn('Type DELETE', handler)
        self.assertIn('"DELETE"', handler,
                      "delete scan must compare against literal DELETE string")

    def test_platform_bulk_delete_requires_typed_confirmation(self):
        # Bulk delete (platform page) is the highest-impact action and
        # must keep its typed gate.
        self.assertIn("Permanently delete", APP_JS)
        self.assertIn("Type DELETE", APP_JS)


class RoleBasedNavLocksPreservedTests(unittest.TestCase):
    def test_platform_nav_is_super_admin_only(self):
        # The Platform tab/link must carry data-lock="super_admin" so
        # the nav-locks script hides it for anyone else.
        self.assertRegex(
            INDEX_HTML,
            r'href="#section-platform"[^>]*data-lock="super_admin"',
            "Platform nav entry lost its super_admin lock",
        )

    def test_operator_only_tabs_still_locked(self):
        # Clients, Team, Protection are tenant-admin surfaces; they
        # remain data-lock="admin" so a tenant admin can still reach
        # them but rank-and-file company members cannot.
        #
        # Jobs was raised to data-lock="super_admin" in Phase 10 (see
        # test_phase10_usability.CompanyAdminSimplificationTests) — the
        # internal job-queue inspector is platform-operator-only. Any
        # lock at or stricter than "admin" (admin OR super_admin) is
        # therefore acceptable here; we just assert the tab is not
        # unlocked.
        for target in ("#section-clients", "#section-team",
                       "#section-protection"):
            self.assertRegex(
                INDEX_HTML,
                re.escape(f'href="{target}"') + r'[^>]*data-lock="admin"',
                f"{target} lost its admin lock",
            )
        self.assertRegex(
            INDEX_HTML,
            re.escape('href="#section-jobs"') + r'[^>]*data-lock="(admin|super_admin)"',
            "Jobs tab must remain locked (admin or super_admin)",
        )


class VocabularyAndCopyTests(unittest.TestCase):
    def test_no_offensive_scanner_mode_vocabulary(self):
        # "attack mode" / "exploit mode" is the vocabulary we've been
        # steering away from. "bypass" is allowed inside technical
        # finding copy (e.g. CSRF "bypasses client-side rules") so we
        # don't ban the bare word globally.
        for phrase in ("attack mode", "exploit mode",
                       "attack-mode", "exploit-mode"):
            self.assertNotIn(phrase.lower(), APP_JS.lower(),
                             f"forbidden phrase {phrase!r} in app.js")
            self.assertNotIn(phrase.lower(), INDEX_HTML.lower(),
                             f"forbidden phrase {phrase!r} in index.html")

    def test_remediation_status_label_is_explicit(self):
        # Phase 9 renamed "All statuses" in the findings filter to
        # "All remediation statuses" so there are no two generic
        # "All statuses" selects fighting for context on the same page.
        sec = _section_slice(INDEX_HTML, "section-findings")
        self.assertIn("All remediation statuses", sec)


def _match_handler(js: str, data_attr: str) -> str:
    """Return the handler block attached to a `[data-...]` selector.

    The handlers use the pattern
        root.querySelectorAll("[data-xxx]").forEach((btn) => { ... });
    so we grab from the selector line up to the matching `});`.
    """
    key = f'[{data_attr}]'
    idx = js.find(key)
    assert idx != -1, f"{data_attr} not found in app.js"
    # Walk forward until we see `});` twice (inner arrow + outer forEach),
    # then take a generous slice so confirm() / prompt() calls are included.
    return js[idx: idx + 3000]


if __name__ == "__main__":
    unittest.main()
