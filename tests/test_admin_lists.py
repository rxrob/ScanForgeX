"""Tests for the Phase-2 admin list endpoints (Assets, Findings, Reports).

Covers:
* Pagination math + filters for each new DB helper.
* Tenant isolation: non-super_admin sees only their own scope.
* HTTP route gating: unauthenticated callers get 401/403.
* Specifically for Reports: share_state filter ('shared' / 'unshared')
  reflects the report_shares table without leaking across tenants.
"""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path

from sitewatch.config import load_config
from sitewatch.db import Database
from sitewatch.scan_manager import ScanManager
from sitewatch.server import create_server


def _login(base: str, email: str, password: str = "secret123"):
    cj = CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    body = json.dumps({"email": email, "password": password}).encode()
    req = urllib.request.Request(
        f"{base}/api/auth/login", data=body,
        headers={"Content-Type": "application/json"},
    )
    opener.open(req).read()
    return opener


def _get(opener, base: str, path: str):
    try:
        r = opener.open(f"{base}{path}")
        return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, None


class _DbFixture(unittest.TestCase):
    """Shared fixture: two tenant admins (t1, t2), a client owned by t1,
    assets in two environments, a couple of completed scans w/ findings,
    and one active report share on t1's first scan."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self._tmp.name) / "sw.db")
        self.t1 = self.db.create_user(
            "T1", "t1@x.test", "secret123", role="admin")
        self.t2 = self.db.create_user(
            "T2", "t2@x.test", "secret123", role="admin")
        self.client1 = self.db.create_client(
            name="Acme", owner_user_id=int(self.t1["id"]),
        )
        self.a1 = self.db.create_asset(
            name="t1-prod", base_url="https://t1prod.test", host="t1prod.test",
            authorization_note="auth", owner_user_id=int(self.t1["id"]),
        )
        self.a1b = self.db.create_asset(
            name="t1-stage", base_url="https://t1stage.test", host="t1stage.test",
            authorization_note="auth", owner_user_id=int(self.t1["id"]),
        )
        self.a2 = self.db.create_asset(
            name="t2-prod", base_url="https://t2prod.test", host="t2prod.test",
            authorization_note="auth", owner_user_id=int(self.t2["id"]),
        )
        # Stage env on a1b, leave a1 + a2 as 'production' default.
        with self.db._connect() as conn:
            conn.execute(
                "UPDATE assets SET environment='staging' WHERE id = ?",
                (int(self.a1b["id"]),),
            )
            conn.execute(
                "UPDATE assets SET verification_status='verified' WHERE id = ?",
                (int(self.a1["id"]),),
            )
            conn.commit()
        # Assign a1 to client1 so the client filter has something to match.
        self.db.assign_asset_to_client(
            asset_id=int(self.a1["id"]),
            client_id=int(self.client1["id"]),
        )
        # Two completed scans for t1, one for t2.
        self.s1 = self.db.create_scan(
            asset_id=int(self.a1["id"]), scanner="builtin-passive",
            target="https://t1prod.test", mode="passive")
        self.s1b = self.db.create_scan(
            asset_id=int(self.a1b["id"]), scanner="nuclei",
            target="https://t1stage.test", mode="full")
        self.s2 = self.db.create_scan(
            asset_id=int(self.a2["id"]), scanner="builtin-passive",
            target="https://t2prod.test", mode="passive")
        with self.db._connect() as conn:
            for sid in (int(self.s1["id"]), int(self.s1b["id"]), int(self.s2["id"])):
                conn.execute(
                    "UPDATE scans SET status='completed', completed_at=? WHERE id=?",
                    ("2026-01-01T00:00:00", sid),
                )
            # Two findings on s1 (one critical, one low) and one on s2.
            conn.execute(
                "INSERT INTO findings (scan_id, asset_id, rule_id, title, severity, "
                "status, url, description, evidence, recommendation, source, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (int(self.s1["id"]), int(self.a1["id"]), "r1", "SSL bad",
                 "critical", "open", "https://t1prod.test", "", "", "", "test",
                 "2026-01-01T00:00:00"),
            )
            conn.execute(
                "INSERT INTO findings (scan_id, asset_id, rule_id, title, severity, "
                "status, url, description, evidence, recommendation, source, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (int(self.s1["id"]), int(self.a1["id"]), "r2", "Header missing",
                 "low", "open", "https://t1prod.test/x", "", "", "", "test",
                 "2026-01-01T00:00:00"),
            )
            conn.execute(
                "INSERT INTO findings (scan_id, asset_id, rule_id, title, severity, "
                "status, url, description, evidence, recommendation, source, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (int(self.s2["id"]), int(self.a2["id"]), "r3", "Other",
                 "medium", "open", "https://t2prod.test", "", "", "", "test",
                 "2026-01-01T00:00:00"),
            )
            # An active share on s1 (t1's report).
            conn.execute(
                "INSERT INTO report_shares (scan_id, scope_type, scope_id, "
                "token, created_at, revoked) VALUES (?,?,?,?,?,0)",
                (int(self.s1["id"]), "scan", int(self.s1["id"]),
                 "tok-test-1", "2026-01-01T00:00:00"),
            )
            conn.commit()

    def tearDown(self) -> None:
        self._tmp.cleanup()


class AssetsListDbTests(_DbFixture):
    def test_super_admin_sees_all_with_client_name(self) -> None:
        res = self.db.list_assets_paginated(
            viewer_role="super_admin", page=1, page_size=10)
        self.assertEqual(res["total"], 3)
        names = {a["name"]: a for a in res["assets"]}
        # client_name comes through the join.
        self.assertEqual(names["t1-prod"]["client_name"], "Acme")
        self.assertIsNone(names["t1-stage"]["client_name"])
        # open_high_count surfaces unresolved high+ severity counts.
        self.assertEqual(names["t1-prod"]["open_high_count"], 1)

    def test_tenant_isolation(self) -> None:
        res = self.db.list_assets_paginated(
            viewer_user_id=int(self.t1["id"]), viewer_role="admin",
            page=1, page_size=10)
        self.assertEqual({a["name"] for a in res["assets"]},
                         {"t1-prod", "t1-stage"})
        res2 = self.db.list_assets_paginated(
            viewer_user_id=int(self.t2["id"]), viewer_role="admin",
            page=1, page_size=10)
        self.assertEqual({a["name"] for a in res2["assets"]}, {"t2-prod"})

    def test_filters(self) -> None:
        # environment
        res = self.db.list_assets_paginated(
            viewer_role="super_admin", environment="staging",
            page=1, page_size=10)
        self.assertEqual([a["name"] for a in res["assets"]], ["t1-stage"])
        # verification_status
        res = self.db.list_assets_paginated(
            viewer_role="super_admin", verification_status="verified",
            page=1, page_size=10)
        self.assertEqual([a["name"] for a in res["assets"]], ["t1-prod"])
        # client_id
        res = self.db.list_assets_paginated(
            viewer_role="super_admin", client_id=int(self.client1["id"]),
            page=1, page_size=10)
        self.assertEqual([a["name"] for a in res["assets"]], ["t1-prod"])
        # search
        res = self.db.list_assets_paginated(
            viewer_role="super_admin", q="t2",
            page=1, page_size=10)
        self.assertEqual([a["name"] for a in res["assets"]], ["t2-prod"])

    def test_pagination(self) -> None:
        res = self.db.list_assets_paginated(
            viewer_role="super_admin", page=1, page_size=2)
        self.assertEqual(res["total"], 3)
        self.assertEqual(len(res["assets"]), 2)
        self.assertTrue(res["has_more"])
        res2 = self.db.list_assets_paginated(
            viewer_role="super_admin", page=2, page_size=2)
        self.assertEqual(len(res2["assets"]), 1)
        self.assertFalse(res2["has_more"])


class FindingsListDbTests(_DbFixture):
    def test_super_admin_severity_order(self) -> None:
        res = self.db.list_findings_paginated(
            viewer_role="super_admin", page=1, page_size=10)
        self.assertEqual(res["total"], 3)
        # Critical first, then medium, then low — within severity, newest id.
        self.assertEqual(
            [f["severity"] for f in res["findings"]],
            ["critical", "medium", "low"],
        )
        # Joined client name for the asset that has one.
        crit = next(f for f in res["findings"] if f["severity"] == "critical")
        self.assertEqual(crit["client_name"], "Acme")

    def test_tenant_isolation(self) -> None:
        res = self.db.list_findings_paginated(
            viewer_user_id=int(self.t2["id"]), viewer_role="admin",
            page=1, page_size=10)
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["findings"][0]["asset_name"], "t2-prod")

    def test_filters(self) -> None:
        res = self.db.list_findings_paginated(
            viewer_role="super_admin", severity="critical",
            page=1, page_size=10)
        self.assertEqual(res["total"], 1)
        res = self.db.list_findings_paginated(
            viewer_role="super_admin", client_id=int(self.client1["id"]),
            page=1, page_size=10)
        # Only findings on assets assigned to client1 (a1) — that's two.
        self.assertEqual(res["total"], 2)
        res = self.db.list_findings_paginated(
            viewer_role="super_admin", q="header",
            page=1, page_size=10)
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["findings"][0]["title"], "Header missing")


class ReportsListDbTests(_DbFixture):
    def test_super_admin_lists_completed_scans(self) -> None:
        res = self.db.list_reports_paginated(
            viewer_role="super_admin", page=1, page_size=10)
        # 3 completed scans = 3 reports.
        self.assertEqual(res["total"], 3)
        scan_ids = {r["scan_id"] for r in res["reports"]}
        self.assertEqual(scan_ids,
                         {int(self.s1["id"]), int(self.s1b["id"]), int(self.s2["id"])})

    def test_share_state_filter(self) -> None:
        shared = self.db.list_reports_paginated(
            viewer_role="super_admin", share_state="shared",
            page=1, page_size=10)
        self.assertEqual([r["scan_id"] for r in shared["reports"]],
                         [int(self.s1["id"])])
        unshared = self.db.list_reports_paginated(
            viewer_role="super_admin", share_state="unshared",
            page=1, page_size=10)
        self.assertEqual(
            {r["scan_id"] for r in unshared["reports"]},
            {int(self.s1b["id"]), int(self.s2["id"])},
        )
        # Revoking the share moves s1 into 'unshared'.
        with self.db._connect() as conn:
            conn.execute("UPDATE report_shares SET revoked=1 WHERE token=?",
                         ("tok-test-1",))
            conn.commit()
        shared2 = self.db.list_reports_paginated(
            viewer_role="super_admin", share_state="shared",
            page=1, page_size=10)
        self.assertEqual(shared2["total"], 0)

    def test_tenant_isolation(self) -> None:
        res = self.db.list_reports_paginated(
            viewer_user_id=int(self.t2["id"]), viewer_role="admin",
            page=1, page_size=10)
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["reports"][0]["scan_id"], int(self.s2["id"]))

    def test_branding_state_default(self) -> None:
        res = self.db.list_reports_paginated(
            viewer_role="super_admin", page=1, page_size=10)
        # No report_branding / client_branding rows seeded -> all 'default'.
        self.assertTrue(all(r["branding_state"] == "default" for r in res["reports"]))


class AdminListsHttpTests(unittest.TestCase):
    """End-to-end gating: routes require auth and respect role gates."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        base_dir = Path(__file__).resolve().parent.parent
        cfg = load_config(base_dir)
        cfg.host = "127.0.0.1"; cfg.port = 0  # OS-assigned ephemeral port
        db_path = Path(cls._tmp.name) / "sw.db"
        cfg.database_path = db_path
        cls.db = Database(db_path)
        cls.db.create_user("Admin", "admin@x.test", "secret123", role="admin")
        sm = ScanManager(cfg, cls.db, start_inline_workers=False)
        cls.server = create_server(cfg, cls.db, sm, base_dir)
        cls.host, cls.port = cls.server.server_address
        cls.base = f"http://{cls.host}:{cls.port}"
        cls._thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls._thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls._thread.join(timeout=5)
        cls._tmp.cleanup()

    def test_unauthenticated_rejected(self) -> None:
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(CookieJar()))
        for path in (
            "/api/assets/list", "/api/findings/list", "/api/reports/list",
        ):
            code, _ = _get(opener, self.base, path)
            self.assertIn(code, (401, 403),
                          f"{path} should require auth, got {code}")

    def test_admin_can_call_each_endpoint(self) -> None:
        opener = _login(self.base, "admin@x.test")
        for path in (
            "/api/assets/list?page=1&page_size=5",
            "/api/findings/list?page=1&page_size=5",
            "/api/reports/list?page=1&page_size=5",
        ):
            code, body = _get(opener, self.base, path)
            self.assertEqual(code, 200, f"{path} -> {code}")
            self.assertTrue(body.get("ok"))
            self.assertIn("page", body)
            self.assertIn("total", body)


if __name__ == "__main__":
    unittest.main()
