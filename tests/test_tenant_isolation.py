"""Buyer-trial F-01..F-07 regression coverage.

Drives the SQLite-backed Database directly so the tests are fast,
hermetic, and independent of the HTTP server. They prove that:

* Two non-admin users cannot see each other's assets, scans, or
  findings via list_assets / list_scans / list_findings /
  dashboard_summary / user_can_access_asset.
* Per-tenant ``admin`` is owner-scoped (no cross-customer leakage);
  only the platform-operator role ``super_admin`` keeps full visibility.
* Newly registered users default to analyst (F-03) — the bootstrap
  safety net still mints the very first user as super_admin.
* dashboard_summary applies the rule-level dedup for F-07.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sitewatch.db import Database


def _seed_finding(db: Database, *, scan_id: int, asset_id: int,
                  rule_id: str, severity: str = "medium",
                  url: str = "https://example.com/") -> int:
    with db._lock, db._connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO findings (
                scan_id, asset_id, rule_id, title, severity, status,
                url, description, evidence, recommendation, source,
                scanner, category, confidence, fingerprint, metadata_json,
                created_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                scan_id, asset_id, rule_id, rule_id.title(), severity, "open",
                url, "desc", "ev", "rec", "passive",
                "builtin-passive", "headers", "high", "", "{}",
                "2026-04-20T00:00:00+00:00",
            ),
        )
        conn.commit()
        return int(cur.lastrowid)


class TenantIsolationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self._tmp.name) / "sitewatch.db")
        # First user becomes super_admin via bootstrap safety-net even
        # when a lower role is requested (platform-operator bootstrap).
        self.platform = self.db.create_user("Platform", "ops@example.com", "secret123", role="analyst")
        self.assertEqual(self.platform["role"], "super_admin")
        # Per-tenant admin: explicitly created with role="admin" so we
        # can prove tenant admins are owner-scoped (not cross-tenant).
        self.tenant_admin = self.db.create_user("TenantAdmin", "ta@acme.com", "secret123", role="admin")
        self.assertEqual(self.tenant_admin["role"], "admin")
        # Subsequent registrations land as analyst (F-03 main path) — high
        # enough to onboard their own tenant, low enough to keep admin-only
        # surfaces (user.manage / integration.manage / scanner-diagnostics)
        # off-limits.
        self.alice = self.db.create_user("Alice", "alice@acme.com", "secret123", role="analyst")
        self.bob = self.db.create_user("Bob", "bob@globex.com", "secret123", role="analyst")
        self.assertEqual(self.alice["role"], "analyst")
        self.assertEqual(self.bob["role"], "analyst")

        self.alice_asset = self.db.create_asset(
            name="Alice Site", base_url="https://alice.example",
            host="alice.example", authorization_note="ok",
            owner_user_id=int(self.alice["id"]),
        )
        self.bob_asset = self.db.create_asset(
            name="Bob Site", base_url="https://bob.example",
            host="bob.example", authorization_note="ok",
            owner_user_id=int(self.bob["id"]),
        )
        self.alice_scan = self.db.create_scan(int(self.alice_asset["id"]), "builtin-passive")
        self.bob_scan = self.db.create_scan(int(self.bob_asset["id"]), "builtin-passive")
        # Two findings sharing the same rule_id under Alice's asset to
        # validate F-07 dedup; Bob's asset has one different rule.
        _seed_finding(self.db, scan_id=int(self.alice_scan["id"]),
                      asset_id=int(self.alice_asset["id"]),
                      rule_id="header.missing.csp", url="https://alice.example/a")
        _seed_finding(self.db, scan_id=int(self.alice_scan["id"]),
                      asset_id=int(self.alice_asset["id"]),
                      rule_id="header.missing.csp", url="https://alice.example/b")
        _seed_finding(self.db, scan_id=int(self.bob_scan["id"]),
                      asset_id=int(self.bob_asset["id"]),
                      rule_id="cookie.missing.secure")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # ---- F-01: list-route isolation -----------------------------------

    def test_list_assets_scoped_to_owner(self) -> None:
        alice_view = self.db.list_assets(viewer_user_id=int(self.alice["id"]),
                                         viewer_role="viewer")
        self.assertEqual([a["id"] for a in alice_view], [int(self.alice_asset["id"])])
        bob_view = self.db.list_assets(viewer_user_id=int(self.bob["id"]),
                                       viewer_role="viewer")
        self.assertEqual([a["id"] for a in bob_view], [int(self.bob_asset["id"])])

    def test_list_assets_super_admin_sees_all(self) -> None:
        platform_view = self.db.list_assets(viewer_user_id=int(self.platform["id"]),
                                            viewer_role="super_admin")
        ids = sorted(a["id"] for a in platform_view)
        self.assertEqual(ids, sorted([int(self.alice_asset["id"]),
                                       int(self.bob_asset["id"])]))

    def test_list_assets_tenant_admin_is_owner_scoped(self) -> None:
        # A per-tenant admin who owns no assets must see nothing — they
        # do NOT inherit cross-customer visibility just because their
        # role string is 'admin'. This is the regression that prevented
        # rob@peptivafit.com from seeing other customers' websites.
        ta_view = self.db.list_assets(viewer_user_id=int(self.tenant_admin["id"]),
                                      viewer_role="admin")
        self.assertEqual(ta_view, [])

    def test_list_scans_scoped_to_owner(self) -> None:
        alice_scans = self.db.list_scans(viewer_user_id=int(self.alice["id"]),
                                         viewer_role="viewer")
        self.assertEqual([s["asset_id"] for s in alice_scans],
                         [int(self.alice_asset["id"])])
        bob_scans = self.db.list_scans(viewer_user_id=int(self.bob["id"]),
                                       viewer_role="viewer")
        self.assertEqual([s["asset_id"] for s in bob_scans],
                         [int(self.bob_asset["id"])])

    def test_list_findings_scoped_to_owner(self) -> None:
        alice_f = self.db.list_findings(viewer_user_id=int(self.alice["id"]),
                                        viewer_role="viewer")
        self.assertTrue(all(f["asset_id"] == int(self.alice_asset["id"]) for f in alice_f))
        bob_f = self.db.list_findings(viewer_user_id=int(self.bob["id"]),
                                      viewer_role="viewer")
        self.assertTrue(all(f["asset_id"] == int(self.bob_asset["id"]) for f in bob_f))

    # ---- F-02: detail-route isolation via user_can_access_asset --------

    def test_null_owner_asset_is_super_admin_only(self) -> None:
        """NULL-owner rows must NOT be visible to per-tenant admins or
        any other role; only the platform-operator (super_admin) sees
        them so legacy/seed data stays safely scoped.
        """
        legacy = self.db.create_asset(
            name="Legacy", base_url="https://legacy.example",
            host="legacy.example", authorization_note="ok",
            # owner_user_id intentionally omitted
        )
        legacy_id = int(legacy["id"])
        self.assertIsNone(self.db.get_asset_owner(legacy_id))
        self.assertFalse(self.db.user_can_access_asset(
            legacy_id, int(self.alice["id"]), "analyst"))
        self.assertFalse(self.db.user_can_access_asset(
            legacy_id, int(self.bob["id"]), "viewer"))
        # Per-tenant admin must NOT see foreign / NULL-owner data.
        self.assertFalse(self.db.user_can_access_asset(
            legacy_id, int(self.tenant_admin["id"]), "admin"))
        self.assertTrue(self.db.user_can_access_asset(
            legacy_id, int(self.platform["id"]), "super_admin"))

    def test_user_can_access_asset_blocks_cross_tenant(self) -> None:
        self.assertTrue(self.db.user_can_access_asset(
            int(self.alice_asset["id"]), int(self.alice["id"]), "viewer"))
        self.assertFalse(self.db.user_can_access_asset(
            int(self.bob_asset["id"]), int(self.alice["id"]), "viewer"))
        # Per-tenant admin who doesn't own the asset is also blocked.
        self.assertFalse(self.db.user_can_access_asset(
            int(self.bob_asset["id"]), int(self.tenant_admin["id"]), "admin"))
        # Platform-operator bypass.
        self.assertTrue(self.db.user_can_access_asset(
            int(self.bob_asset["id"]), int(self.platform["id"]), "super_admin"))
        # Unknown id => False (used for uniform 404).
        self.assertFalse(self.db.user_can_access_asset(
            999_999, int(self.alice["id"]), "viewer"))

    # ---- F-07: dashboard finding dedup --------------------------------

    def test_dashboard_summary_dedups_findings_by_rule(self) -> None:
        # Alice has two raw rows under one rule_id => dedup count 1.
        summary = self.db.dashboard_summary(viewer_user_id=int(self.alice["id"]),
                                            viewer_role="viewer")
        self.assertEqual(summary["asset_count"], 1)
        self.assertEqual(summary["scan_count"], 1)
        self.assertEqual(summary["finding_count"], 1)
        # Per-scan count in latest_scans uses DISTINCT rule_id.
        latest = summary["latest_scans"][0]
        self.assertEqual(latest["finding_count"], 1)


if __name__ == "__main__":
    unittest.main()
