"""Tests for Phase-3 admin list endpoints (Platform, Clients, Team,
Alerts, Integrations).

Covers:
* New paginated DB helpers (clients / users / alerts) — pagination
  math + filters + tenant isolation for alerts.
* /api/platform/health aggregates totals + scanners + jobs in one
  payload and is super_admin-gated.
* HTTP route gating: anonymous calls get 401/403; per-tenant admin
  is bounced from super_admin-only routes.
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


class _Phase3DbFixture(unittest.TestCase):
    """super_admin operator + two tenant admins, two clients, three
    assets across them, and a handful of alerts spanning severities."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self._tmp.name) / "sw.db")
        self.op = self.db.create_user(
            "Op", "op@x.test", "secret123", role="super_admin")
        self.t1 = self.db.create_user(
            "T1", "t1@x.test", "secret123", role="admin")
        self.t2 = self.db.create_user(
            "T2", "t2@x.test", "secret123", role="admin")
        self.c1 = self.db.create_client(
            name="Acme", owner_user_id=int(self.t1["id"]))
        self.c2 = self.db.create_client(
            name="Globex", owner_user_id=int(self.t2["id"]))
        self.a1 = self.db.create_asset(
            name="t1-prod", base_url="https://t1prod.test", host="t1prod.test",
            authorization_note="auth", owner_user_id=int(self.t1["id"]),
        )
        self.a2 = self.db.create_asset(
            name="t2-prod", base_url="https://t2prod.test", host="t2prod.test",
            authorization_note="auth", owner_user_id=int(self.t2["id"]),
        )
        self.db.assign_asset_to_client(
            asset_id=int(self.a1["id"]), client_id=int(self.c1["id"]))
        self.db.assign_asset_to_client(
            asset_id=int(self.a2["id"]), client_id=int(self.c2["id"]))
        self.s1 = self.db.create_scan(
            asset_id=int(self.a1["id"]), scanner="builtin-passive",
            target="https://t1prod.test", mode="passive")
        self.s2 = self.db.create_scan(
            asset_id=int(self.a2["id"]), scanner="builtin-passive",
            target="https://t2prod.test", mode="passive")
        # Three alerts: one critical / one info on t1, one high on t2.
        self.al1 = self.db.create_alert(
            scan_id=int(self.s1["id"]), asset_id=int(self.a1["id"]),
            alert_type="new_findings", severity="critical",
            title="t1 critical", message="bad")
        self.al1b = self.db.create_alert(
            scan_id=int(self.s1["id"]), asset_id=int(self.a1["id"]),
            alert_type="resolved_findings", severity="info",
            title="t1 resolved", message="ok")
        self.al2 = self.db.create_alert(
            scan_id=int(self.s2["id"]), asset_id=int(self.a2["id"]),
            alert_type="new_findings", severity="high",
            title="t2 high", message="bad")

    def tearDown(self) -> None:
        self._tmp.cleanup()


class ClientsListDbTests(_Phase3DbFixture):
    def test_returns_counts_and_branding_flag(self) -> None:
        res = self.db.list_clients_paginated(page=1, page_size=10)
        self.assertEqual(res["total"], 2)
        names = {c["name"]: c for c in res["clients"]}
        self.assertEqual(names["Acme"]["asset_count"], 1)
        self.assertEqual(names["Acme"]["scan_count"], 1)
        self.assertFalse(names["Acme"]["has_branding"])

    def test_search_and_pagination(self) -> None:
        res = self.db.list_clients_paginated(q="acme", page=1, page_size=10)
        self.assertEqual([c["name"] for c in res["clients"]], ["Acme"])
        res2 = self.db.list_clients_paginated(page=1, page_size=1)
        self.assertEqual(len(res2["clients"]), 1)
        self.assertTrue(res2["has_more"])


class UsersListDbTests(_Phase3DbFixture):
    def test_role_filter_and_pagination(self) -> None:
        res = self.db.list_users_paginated(role="admin", page=1, page_size=10)
        self.assertEqual({u["email"] for u in res["users"]},
                         {"t1@x.test", "t2@x.test"})
        res = self.db.list_users_paginated(role="super_admin", page=1, page_size=10)
        self.assertEqual([u["email"] for u in res["users"]], ["op@x.test"])

    def test_search(self) -> None:
        res = self.db.list_users_paginated(q="t1@", page=1, page_size=10)
        self.assertEqual([u["email"] for u in res["users"]], ["t1@x.test"])


class AlertsListDbTests(_Phase3DbFixture):
    def test_super_admin_sees_cross_tenant(self) -> None:
        res = self.db.list_alerts_paginated(
            viewer_role="super_admin", page=1, page_size=10)
        self.assertEqual(res["total"], 3)
        # Asset + client name come through the joins.
        titles = {a["title"]: a for a in res["alerts"]}
        self.assertEqual(titles["t1 critical"]["client_name"], "Acme")
        self.assertEqual(titles["t2 high"]["client_name"], "Globex")

    def test_tenant_isolation(self) -> None:
        res = self.db.list_alerts_paginated(
            viewer_user_id=int(self.t1["id"]), viewer_role="admin",
            page=1, page_size=10)
        self.assertEqual({a["title"] for a in res["alerts"]},
                         {"t1 critical", "t1 resolved"})
        res2 = self.db.list_alerts_paginated(
            viewer_user_id=int(self.t2["id"]), viewer_role="admin",
            page=1, page_size=10)
        self.assertEqual({a["title"] for a in res2["alerts"]}, {"t2 high"})

    def test_severity_and_type_filters(self) -> None:
        res = self.db.list_alerts_paginated(
            viewer_role="super_admin", severity="critical",
            page=1, page_size=10)
        self.assertEqual([a["title"] for a in res["alerts"]], ["t1 critical"])
        res = self.db.list_alerts_paginated(
            viewer_role="super_admin", alert_type="resolved_findings",
            page=1, page_size=10)
        self.assertEqual([a["title"] for a in res["alerts"]], ["t1 resolved"])

    def test_dismissed_is_hidden_by_default(self) -> None:
        with self.db._connect() as conn:
            conn.execute("UPDATE alerts SET dismissed=1 WHERE id=?",
                         (int(self.al2),))
            conn.commit()
        res = self.db.list_alerts_paginated(
            viewer_role="super_admin", page=1, page_size=10)
        self.assertEqual(res["total"], 2)
        res = self.db.list_alerts_paginated(
            viewer_role="super_admin", include_dismissed=True,
            page=1, page_size=10)
        self.assertEqual(res["total"], 3)


class PlatformTotalsDbTests(_Phase3DbFixture):
    def test_totals_reflect_seed_data(self) -> None:
        t = self.db.platform_totals()
        # super_admin (op) is excluded from users_total/users_active.
        self.assertEqual(t["users_total"], 2)
        self.assertEqual(t["users_active"], 2)
        self.assertEqual(t["clients_total"], 2)
        self.assertEqual(t["assets_total"], 2)
        self.assertEqual(t["scans_total"], 2)
        self.assertEqual(t["alerts_unread"], 3)


class Phase3HttpTests(unittest.TestCase):
    """End-to-end gating + payload shape for the new routes."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        base_dir = Path(__file__).resolve().parent.parent
        cfg = load_config(base_dir)
        cfg.host = "127.0.0.1"; cfg.port = 0
        db_path = Path(cls._tmp.name) / "sw.db"
        cfg.database_path = db_path
        cls.db = Database(db_path)
        cls.db.create_user("Op", "op@x.test", "secret123", role="super_admin")
        cls.db.create_user("T1", "t1@x.test", "secret123", role="admin")
        sm = ScanManager(cfg, cls.db, start_inline_workers=False)
        cls.server = create_server(cfg, cls.db, sm, base_dir)
        cls.host, cls.port = cls.server.server_address
        cls.base = f"http://{cls.host}:{cls.port}"
        cls._thread = threading.Thread(
            target=cls.server.serve_forever, daemon=True)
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
            "/api/platform/health",
            "/api/clients/list",
            "/api/users/list",
            "/api/alerts/list",
        ):
            code, _ = _get(opener, self.base, path)
            self.assertIn(code, (401, 403),
                          f"{path} should require auth, got {code}")

    def test_super_admin_health_payload(self) -> None:
        opener = _login(self.base, "op@x.test")
        code, body = _get(opener, self.base, "/api/platform/health")
        self.assertEqual(code, 200)
        self.assertTrue(body.get("ok"))
        self.assertIn("totals", body)
        self.assertIn("scanners", body)
        self.assertIn("jobs", body)
        self.assertIsInstance(body["scanners"], list)

    def test_health_blocks_non_super_admin(self) -> None:
        opener = _login(self.base, "t1@x.test")
        code, _ = _get(opener, self.base, "/api/platform/health")
        # super_admin gate returns 403.
        self.assertIn(code, (401, 403))

    def test_super_admin_can_list_clients_users_alerts(self) -> None:
        opener = _login(self.base, "op@x.test")
        for path in (
            "/api/clients/list?page=1&page_size=5",
            "/api/users/list?page=1&page_size=5",
            "/api/alerts/list?page=1&page_size=5",
        ):
            code, body = _get(opener, self.base, path)
            self.assertEqual(code, 200, f"{path} -> {code}")
            self.assertTrue(body.get("ok"))
            self.assertIn("page", body)
            self.assertIn("total", body)


if __name__ == "__main__":
    unittest.main()
