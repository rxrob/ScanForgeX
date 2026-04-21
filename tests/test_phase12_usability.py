"""
Phase 12 — fix the real live-UI gaps in the admin console.

Audit after the Phase 5–11 pass revealed a parallel admin console UI
(`#/dashboard`, `#/scans`, `#/findings`, …) mounted by the renderer
functions `mountDashboard` / `mountScans` / `mountPlatform`. The
reviewer who saw "unfixed" issues was looking at this UI, not the
legacy `#section-*` shell. Two real gaps remained there:

    1. Admin dashboard (`#/dashboard`) rendered five flat KPIs and four
       nav links but no prioritization — an operator landing on the
       dashboard could not tell what actually needed attention. Add a
       "Top Priorities" card that shows the highest-signal items
       (critical/high open findings, most recent failed scans, most
       recent partial_complete scans, unverified assets) above the
       KPIs, or "All systems clear" when nothing is pending.

    2. Admin scans (`#/scans`) stored a freetext `q` filter and the
       backend accepted `/api/scans/list?q=` but the toolbar exposed no
       input for it, so an operator had no way to text-search scans.
       Add a visible `#scans-f-q` search input wired into Apply + the
       existing filter state; pressing Enter applies the filter.

Regression locks confirm that the Phase 5–11 contracts survive in both
UIs: admin scans still has pagination, the disabled bulk bar still
ships disabled (no casual delete), and the "Admin Console" entry
button is still gated to super_admin (no operator-heavy exposure to
tenant admins).
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
APP_JS = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
INDEX_HTML = (ROOT / "static" / "index.html").read_text(encoding="utf-8")


class AdminDashboardTopPrioritiesTests(unittest.TestCase):
    """Part 1 — admin dashboard surfaces priorities, not just counts."""

    def _mount_dashboard_body(self) -> str:
        # Slice the mountDashboard function body so every assertion is
        # scoped to the admin-view dashboard renderer rather than the
        # legacy section-dashboard attention panel we already shipped.
        # Brace-count rather than regex-match the closing `}` because
        # the body contains template-literal braces that break a naive
        # `\}\n` terminator.
        start = APP_JS.find("async function mountDashboard")
        self.assertNotEqual(start, -1, "mountDashboard function must exist")
        open_brace = APP_JS.find("{", start)
        depth = 0
        i = open_brace
        in_str = None
        in_tmpl = 0
        while i < len(APP_JS):
            ch = APP_JS[i]
            prev = APP_JS[i - 1] if i > 0 else ""
            if in_str:
                if ch == in_str and prev != "\\":
                    in_str = None
            elif in_tmpl:
                if ch == "`" and prev != "\\":
                    in_tmpl -= 1
                elif ch == "$" and APP_JS[i + 1:i + 2] == "{":
                    # skip interpolation — treat as template content,
                    # brace depth inside it does not affect our body.
                    depth_t = 1
                    i += 2
                    while i < len(APP_JS) and depth_t:
                        if APP_JS[i] == "{": depth_t += 1
                        elif APP_JS[i] == "}": depth_t -= 1
                        i += 1
                    continue
            else:
                if ch in ('"', "'"):
                    in_str = ch
                elif ch == "`":
                    in_tmpl += 1
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        return APP_JS[open_brace + 1:i]
            i += 1
        self.fail("could not find end of mountDashboard function")

    def test_top_priorities_card_rendered(self) -> None:
        body = self._mount_dashboard_body()
        self.assertIn("admin-top-priorities", body,
            "admin dashboard must render a Top Priorities card with id=admin-top-priorities")
        self.assertIn("Top Priorities", body,
            "admin dashboard must include the visible heading 'Top Priorities'")

    def test_priorities_fetch_failed_partial_and_open_criticals(self) -> None:
        body = self._mount_dashboard_body()
        self.assertIn("status=failed", body,
            "priorities must include recent failed scans")
        self.assertIn("status=partial_complete", body,
            "priorities must include recent partial_complete scans")
        self.assertIn("severity=critical", body,
            "priorities must include open critical findings")
        self.assertIn("severity=high", body,
            "priorities must include open high findings")
        self.assertIn("remediation_status=open", body,
            "findings pulled for priorities must be filtered to open items")

    def test_all_systems_clear_fallback_exists(self) -> None:
        body = self._mount_dashboard_body()
        self.assertIn("All systems clear", body,
            "empty-priority state must reassure with 'All systems clear' copy")

    def test_priorities_rendered_above_kpi_grid(self) -> None:
        body = self._mount_dashboard_body()
        # Priority items must appear *above* the KPI grid in the final
        # innerHTML template so an operator sees them first. Take the
        # *last* root.innerHTML assignment (the final render), since
        # the function first sets a loading placeholder.
        last_idx = body.rfind("root.innerHTML = `")
        self.assertGreaterEqual(last_idx, 0, "mountDashboard must assign root.innerHTML")
        tmpl = body[last_idx:]
        # The template interpolates a prebuilt priorityHtml fragment,
        # so look for the interpolation marker rather than the class.
        i_pri = tmpl.find("${priorityHtml}")
        i_kpi = tmpl.find("admin-kpi-grid")
        self.assertGreaterEqual(i_pri, 0, "priorityHtml must be interpolated into final template")
        self.assertGreaterEqual(i_kpi, 0, "KPI grid must still be in final template")
        self.assertLess(i_pri, i_kpi,
            "Top Priorities must render above the KPI grid, not below it")

    def test_phase_1_shell_self_deprecating_copy_removed(self) -> None:
        body = self._mount_dashboard_body()
        self.assertNotIn("Phase 1 shell", body,
            "internal 'Phase 1 shell' copy must not ship to end users")
        self.assertNotIn("bridge back to the legacy view", body,
            "internal scaffolding copy must not ship to end users")


class AdminScansSearchInputTests(unittest.TestCase):
    """Part 2 — admin scans toolbar exposes the freetext search filter."""

    def _toolbar(self) -> str:
        m = re.search(
            r"function renderScansToolbar\s*\(\s*\)\s*\{(.+?)\n\s{0,4}\}\n",
            APP_JS,
            re.DOTALL,
        )
        self.assertIsNotNone(m, "renderScansToolbar must exist")
        return m.group(1)

    def test_search_input_element_rendered(self) -> None:
        tb = self._toolbar()
        self.assertIn('id="scans-f-q"', tb,
            "admin scans toolbar must render an #scans-f-q search input")
        self.assertRegex(tb, r'type="search"',
            "scans-f-q must be a search-type input (semantic + clear button)")

    def test_search_input_hydrates_from_state(self) -> None:
        tb = self._toolbar()
        self.assertRegex(tb, r'value="\$\{escapeHtml\(f\.q \|\| ""\)\}"',
            "search input must be bound to SCANS_STATE.filters.q and HTML-escaped")

    def test_apply_reads_q_into_state(self) -> None:
        # The Apply handler must write the search box value back into
        # SCANS_STATE.filters.q so it is included in the next request.
        m = re.search(
            r"const applyScansFilters\s*=\s*\(\)\s*=>\s*\{(.+?)\};",
            APP_JS,
            re.DOTALL,
        )
        self.assertIsNotNone(m, "applyScansFilters handler must exist")
        handler = m.group(1)
        self.assertIn("SCANS_STATE.filters.q", handler,
            "Apply must copy the search input into SCANS_STATE.filters.q")
        self.assertIn('document.getElementById("scans-f-q")', handler,
            "Apply must read the #scans-f-q input by id")

    def test_enter_key_applies_search(self) -> None:
        # Pressing Enter inside the search input should apply filters
        # so an operator can search without clicking Apply.
        self.assertRegex(
            APP_JS,
            # DOTALL via [\s\S] so the check crosses the intervening
            # semicolons of preventDefault();
            r'qInput\.onkeydown\s*=[\s\S]*?ev\.key === "Enter"[\s\S]*?applyScansFilters\(\)',
            "pressing Enter in #scans-f-q must apply filters",
        )


class RegressionLocksTests(unittest.TestCase):
    """Phase 5–11 contracts still hold in the admin console."""

    def test_admin_scans_bulk_bar_still_disabled_placeholder(self) -> None:
        # Bulk-actions on admin scans must still ship disabled so no
        # casual one-click scan-delete is reachable from the list.
        m = re.search(
            r"function _renderBulkBar\s*\([^)]*\)\s*\{(.+?)\}\s*\n",
            APP_JS,
            re.DOTALL,
        )
        self.assertIsNotNone(m, "_renderBulkBar must exist")
        body = m.group(1)
        self.assertIn("disabled", body,
            "bulk actions button on admin scans list must remain disabled")
        self.assertIn("Bulk actions ship in a follow-up", body,
            "placeholder copy must make the disabled state explicit")

    def test_admin_scans_pager_still_present(self) -> None:
        # Phase 5 added the pager; keep it wired.
        self.assertIn('id="scans-pager"', APP_JS,
            "admin scans must still render its pagination control")
        self.assertRegex(APP_JS, r'id="scans-prev"[^>]*>Prev',
            "pager must still expose Prev")
        self.assertRegex(APP_JS, r'id="scans-next"[^>]*>Next',
            "pager must still expose Next")

    def test_admin_console_entry_gated_to_super_admin(self) -> None:
        # The admin console button (which routes to #/dashboard and
        # all the admin-view surfaces) must remain super_admin-only so
        # tenant/company admins are never exposed to operator-heavy
        # metrics and controls.
        self.assertRegex(
            APP_JS,
            r'\(u\.role \|\| ""\)\s*!==\s*"super_admin".*?return false',
            "Admin Console entry must be gated to super_admin only",
        )

    def test_assessment_access_terminology_unified(self) -> None:
        # Phase 11 renamed visible "Scan Access" to "Assessment Access"
        # in the admin sidebar and workspace nav. Lock it so future
        # edits do not regress the terminology.
        sidebar_links = re.findall(
            r'admin-nav-link[^>]*data-admin-route="scan-access"[^>]*>([^<]+)</a>',
            INDEX_HTML,
        )
        self.assertTrue(sidebar_links, "admin sidebar scan-access link must exist")
        for label in sidebar_links:
            self.assertIn("Assessment Access", label,
                "admin sidebar must display 'Assessment Access' terminology")


if __name__ == "__main__":
    unittest.main()
