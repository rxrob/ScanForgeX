"""Tests for the super_admin Platform tools.

Covers:
* `set_user_active(False)` makes `authenticate_user` reject the password.
* `purge_tenant` cascade-deletes the user's assets / scans / findings
  and removes the user row.
* HTTP gating: only super_admin sees `/api/platform/*`; regular admins
  get 403.
* Onboard returns a temp password and the new user can sign in with it.
* Suspend over HTTP locks the tenant out of `/api/auth/login`.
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


class PurgeAndSuspendDbTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self._tmp.name) / "sw.db")
        self.user = self.db.create_user(
            "Acme", "owner@acme.com", "secret123", role="admin")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_suspend_blocks_authentication(self) -> None:
        uid = int(self.user["id"])
        self.assertIsNotNone(
            self.db.authenticate_user("owner@acme.com", "secret123"))
        self.assertTrue(self.db.set_user_active(uid, False))
        self.assertIsNone(
            self.db.authenticate_user("owner@acme.com", "secret123"),
            "suspended user must not authenticate")
        self.assertTrue(self.db.set_user_active(uid, True))
        self.assertIsNotNone(
            self.db.authenticate_user("owner@acme.com", "secret123"))

    def test_purge_removes_user_and_data(self) -> None:
        uid = int(self.user["id"])
        # Give the tenant something to cascade.
        asset = self.db.create_asset(
            name="Acme site",
            base_url="https://acme.test",
            host="acme.test",
            authorization_note="owned by acme",
            owner_user_id=uid,
        )
        self.assertIsNotNone(asset)
        asset_id = int(asset["id"])
        counts = self.db.purge_tenant(uid)
        self.assertIsInstance(counts, dict)
        self.assertIsNone(self.db.get_user_by_id(uid))
        # Owned asset must be gone too.
        with self.db._connect() as cn:
            row = cn.execute(
                "SELECT 1 FROM assets WHERE id = ?", (asset_id,)
            ).fetchone()
        self.assertIsNone(row)


class PlatformHttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        db_path = Path(cls._tmp.name) / "sw.db"
        db = Database(db_path)
        cls.super_user = db.create_user(
            "Ops", "ops@platform.test", "secret123", role="super_admin")
        cls.regular = db.create_user(
            "Reg", "reg@acme.com", "secret123", role="admin")
        cls.victim = db.create_user(
            "Victim", "victim@acme.com", "secret123", role="admin")
        base_dir = Path(__file__).resolve().parent.parent
        cfg = load_config(base_dir)
        cfg.host = "127.0.0.1"
        cfg.port = 0
        cfg.database_path = db_path
        scan_manager = ScanManager(cfg, db, start_inline_workers=False)
        cls.server = create_server(cfg, db, scan_manager, base_dir)
        cls.host, cls.port = cls.server.server_address
        cls._thread = threading.Thread(
            target=cls.server.serve_forever, daemon=True)
        cls._thread.start()
        cls.base = f"http://{cls.host}:{cls.port}"
        cls.db = db

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls._thread.join(timeout=5)
        cls._tmp.cleanup()

    def _login(self, email: str, password: str = "secret123"):
        cj = CookieJar()
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(cj))
        body = json.dumps({"email": email, "password": password}).encode()
        req = urllib.request.Request(
            f"{self.base}/api/auth/login", data=body,
            headers={"Content-Type": "application/json"})
        opener.open(req).read()
        return opener

    def _try_login(self, email: str, password: str = "secret123") -> int:
        body = json.dumps({"email": email, "password": password}).encode()
        req = urllib.request.Request(
            f"{self.base}/api/auth/login", data=body,
            headers={"Content-Type": "application/json"})
        try:
            r = urllib.request.urlopen(req)
            return r.status
        except urllib.error.HTTPError as e:
            return e.code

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

    def _get(self, opener, path: str):
        try:
            r = opener.open(f"{self.base}{path}")
            return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, None

    # ── tests ──────────────────────────────────────────────────────────
    def test_regular_admin_cannot_list_tenants(self) -> None:
        op = self._login("reg@acme.com")
        s, _ = self._get(op, "/api/platform/tenants")
        self.assertIn(s, (401, 403))

    def test_super_admin_lists_tenants(self) -> None:
        op = self._login("ops@platform.test")
        s, body = self._get(op, "/api/platform/tenants")
        self.assertEqual(s, 200)
        emails = {t["email"] for t in body["tenants"]}
        # super_admin is excluded from the tenant list.
        self.assertNotIn("ops@platform.test", emails)
        self.assertIn("reg@acme.com", emails)

    def test_onboard_returns_temp_password_and_user_can_login(self) -> None:
        op = self._login("ops@platform.test")
        s, body = self._post(op, "/api/platform/onboard", {
            "name": "New Co", "email": "new@co.test", "role": "admin",
        })
        self.assertEqual(s, 200)
        pwd = body.get("temp_password")
        self.assertTrue(pwd and len(pwd) >= 12)
        self.assertEqual(body["user"]["email"], "new@co.test")
        # Tenant can sign in with the issued temp password.
        self.assertEqual(self._try_login("new@co.test", pwd), 200)

    def test_suspend_locks_out_then_reactivate_restores(self) -> None:
        op = self._login("ops@platform.test")
        vid = int(self.victim["id"])
        s, _ = self._post(op, f"/api/platform/tenants/{vid}/suspend", {})
        self.assertEqual(s, 200)
        self.assertIn(self._try_login("victim@acme.com"), (401, 403))
        s, _ = self._post(op, f"/api/platform/tenants/{vid}/reactivate", {})
        self.assertEqual(s, 200)
        self.assertEqual(self._try_login("victim@acme.com"), 200)

    def test_purge_requires_email_confirmation(self) -> None:
        op = self._login("ops@platform.test")
        # Create a throwaway tenant to purge, so we don't disturb others.
        _, onboard = self._post(op, "/api/platform/onboard", {
            "name": "Tmp", "email": "tmp@purge.test", "role": "admin",
        })
        tid = int(onboard["user"]["id"])
        # Wrong confirmation is rejected.
        s, _ = self._post(op, f"/api/platform/tenants/{tid}/purge",
                          {"confirm_email": "wrong@purge.test"})
        self.assertEqual(s, 400)
        self.assertIsNotNone(self.db.get_user_by_id(tid))
        # Correct confirmation succeeds.
        s, body = self._post(op, f"/api/platform/tenants/{tid}/purge",
                             {"confirm_email": "tmp@purge.test"})
        self.assertEqual(s, 200)
        self.assertTrue(body.get("ok"))
        self.assertIsNone(self.db.get_user_by_id(tid))

    def test_super_admin_cannot_target_self(self) -> None:
        op = self._login("ops@platform.test")
        sid = int(self.super_user["id"])
        s, _ = self._post(op, f"/api/platform/tenants/{sid}/suspend", {})
        self.assertIn(s, (400, 403))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
