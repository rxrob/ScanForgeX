"""HTTP-layer regression for the per-tenant isolation hotfix.

Boots the real SiteWatch HTTP server against a temp DB, signs in as
three personas (per-tenant admin Alice, per-tenant admin Bob, and a
platform-operator super_admin) and asserts:

* Per-tenant admins only see their OWN assets via /api/assets and
  /api/dashboard/summary — even though their role is "admin".
* Per-tenant admins are 403'd from /api/shares (open-ended listing).
* Platform-operator (super_admin) sees both tenants' assets and is
  allowed to enumerate /api/shares.
* Per-tenant admins are 403'd from /api/admin/seed-demo (now
  super_admin-only).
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


class HttpTenantIsolationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        db_path = Path(cls._tmp.name) / "sitewatch.db"
        # Seed personas + per-tenant data BEFORE the server starts so the
        # bootstrap "first user becomes super_admin" rule applies to the
        # platform operator account, not Alice.
        db = Database(db_path)
        cls.platform = db.create_user("Ops", "ops@example.com", "secret123", role="analyst")
        assert cls.platform["role"] == "super_admin"
        cls.alice = db.create_user("Alice", "alice@acme.com", "secret123", role="admin")
        cls.bob = db.create_user("Bob", "bob@globex.com", "secret123", role="admin")
        assert cls.alice["role"] == "admin"
        assert cls.bob["role"] == "admin"
        cls.alice_asset = db.create_asset(
            name="Alice Site", base_url="https://alice.example",
            host="alice.example", authorization_note="ok",
            owner_user_id=int(cls.alice["id"]),
        )
        cls.bob_asset = db.create_asset(
            name="Bob Site", base_url="https://bob.example",
            host="bob.example", authorization_note="ok",
            owner_user_id=int(cls.bob["id"]),
        )

        # Reuse the project's real config loader so optional fields and
        # scanner inventory are populated; just override host/port/db.
        base_dir = Path(__file__).resolve().parent.parent
        cfg = load_config(base_dir)
        cfg.host = "127.0.0.1"
        cfg.port = 0
        cfg.database_path = db_path
        scan_manager = ScanManager(cfg, db, start_inline_workers=False)
        cls.server = create_server(cfg, db, scan_manager, base_dir)
        cls.host, cls.port = cls.server.server_address
        cls._thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls._thread.start()
        cls.base = f"http://{cls.host}:{cls.port}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls._thread.join(timeout=5)
        cls._tmp.cleanup()

    # ---- helpers ------------------------------------------------------

    def _session(self, email: str, password: str = "secret123"):
        cj = CookieJar()
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(cj))
        body = json.dumps({"email": email, "password": password}).encode()
        req = urllib.request.Request(
            f"{self.base}/api/auth/login", data=body,
            headers={"Content-Type": "application/json"})
        opener.open(req).read()
        return opener

    def _get(self, opener, path: str):
        try:
            r = opener.open(f"{self.base}{path}")
            return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, None

    def _post(self, opener, path: str, payload: dict):
        body = json.dumps(payload).encode()
        req = urllib.request.Request(
            f"{self.base}{path}", data=body,
            headers={"Content-Type": "application/json"})
        try:
            r = opener.open(req)
            return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, None

    # ---- assertions ---------------------------------------------------

    def test_tenant_admin_assets_are_owner_scoped(self) -> None:
        a = self._session("alice@acme.com")
        b = self._session("bob@globex.com")
        sa, alice_view = self._get(a, "/api/assets")
        sb, bob_view = self._get(b, "/api/assets")
        self.assertEqual(sa, 200)
        self.assertEqual(sb, 200)
        a_ids = sorted(x["id"] for x in alice_view["assets"])
        b_ids = sorted(x["id"] for x in bob_view["assets"])
        self.assertEqual(a_ids, [int(self.alice_asset["id"])])
        self.assertEqual(b_ids, [int(self.bob_asset["id"])])

    def test_super_admin_sees_all_assets(self) -> None:
        op = self._session("ops@example.com")
        s, view = self._get(op, "/api/assets")
        self.assertEqual(s, 200)
        ids = sorted(x["id"] for x in view["assets"])
        self.assertEqual(ids, sorted([int(self.alice_asset["id"]),
                                       int(self.bob_asset["id"])]))

    def test_dashboard_summary_owner_scoped_for_tenant_admin(self) -> None:
        a = self._session("alice@acme.com")
        s, summary = self._get(a, "/api/dashboard")
        self.assertEqual(s, 200)
        # Alice owns exactly one asset.
        self.assertEqual(summary["asset_count"], 1)

    def test_open_shares_listing_blocks_tenant_admin(self) -> None:
        a = self._session("alice@acme.com")
        status, _ = self._get(a, "/api/shares")
        self.assertEqual(status, 403,
                         "per-tenant admin must not enumerate global shares")

    def test_open_shares_listing_allows_super_admin(self) -> None:
        op = self._session("ops@example.com")
        status, body = self._get(op, "/api/shares")
        self.assertEqual(status, 200)
        self.assertIn("shares", body)

    def test_demo_seed_blocks_tenant_admin(self) -> None:
        a = self._session("alice@acme.com")
        status, _ = self._post(a, "/api/demo/seed", {})
        self.assertEqual(status, 403,
                         "demo seed must reject per-tenant admins")

    # ---- privilege-escalation guards on /api/users -------------------

    def test_tenant_admin_cannot_self_promote_to_super_admin(self) -> None:
        """A per-tenant admin must not be able to promote themselves
        (or anyone else) to super_admin via /api/users/<id>/update."""
        a = self._session("alice@acme.com")
        status, _ = self._post(
            a, f"/api/users/{int(self.alice['id'])}/update",
            {"role": "super_admin"})
        self.assertEqual(status, 403)

    def test_tenant_admin_cannot_modify_super_admin(self) -> None:
        a = self._session("alice@acme.com")
        status, _ = self._post(
            a, f"/api/users/{int(self.platform['id'])}/update",
            {"name": "hijacked"})
        self.assertEqual(status, 403)

    def test_super_admin_can_change_role(self) -> None:
        op = self._session("ops@example.com")
        # Promote then demote a throwaway user to confirm super_admin path.
        # alice already exists; toggle her role to viewer and back.
        s1, _ = self._post(
            op, f"/api/users/{int(self.alice['id'])}/update",
            {"role": "viewer"})
        s2, _ = self._post(
            op, f"/api/users/{int(self.alice['id'])}/update",
            {"role": "admin"})
        self.assertEqual(s1, 200)
        self.assertEqual(s2, 200)

    # ---- self-service password change --------------------------------

    def test_password_change_requires_correct_current(self) -> None:
        b = self._session("bob@globex.com")
        status, _ = self._post(b, "/api/auth/password",
                               {"current_password": "wrong",
                                "new_password": "newsecret123"})
        self.assertEqual(status, 401)

    def test_password_change_round_trip(self) -> None:
        b = self._session("bob@globex.com")
        status, _ = self._post(b, "/api/auth/password",
                               {"current_password": "secret123",
                                "new_password": "newsecret123"})
        self.assertEqual(status, 200)
        # Old password no longer works; new one does.
        with self.assertRaises(urllib.error.HTTPError):
            self._session("bob@globex.com", password="secret123")
        b2 = self._session("bob@globex.com", password="newsecret123")
        s, view = self._get(b2, "/api/assets")
        self.assertEqual(s, 200)
        # Restore for any downstream tests in this class.
        self._post(b2, "/api/auth/password",
                   {"current_password": "newsecret123",
                    "new_password": "secret123"})


if __name__ == "__main__":
    unittest.main()
