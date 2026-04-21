"""Phase 5 — role-model audit + visible-label coverage.

Two things matter here:

* ``role_label`` is the single source of truth for what the SPA shows
  the user. Per-tenant ``admin`` must surface as "Company Admin", and
  the platform operator surfaces as "Platform Owner". The stored role
  string never changes (audit rows / tests downstream rely on it).
* The cross-tenant enumeration endpoints ``/api/users/list`` and
  ``/api/clients/list`` must reject every caller that is not the
  platform operator. They have no tenant clause server-side so a
  per-tenant admin must not be allowed to call them at all.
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
from sitewatch.server import ROLE_LABELS, create_server, role_label


class RoleLabelUnitTests(unittest.TestCase):
    def test_known_roles_map_to_human_labels(self) -> None:
        self.assertEqual(role_label("super_admin"), "Platform Owner")
        self.assertEqual(role_label("admin"), "Company Admin")
        self.assertEqual(role_label("analyst"), "Analyst")
        self.assertEqual(role_label("viewer"), "Viewer")

    def test_label_table_is_complete_for_canonical_roles(self) -> None:
        for role in ("super_admin", "admin", "analyst", "developer", "viewer"):
            self.assertIn(role, ROLE_LABELS, f"missing label for {role}")

    def test_unknown_role_falls_back_safely(self) -> None:
        # Should never crash and never return an empty string.
        self.assertTrue(role_label(None))
        self.assertTrue(role_label(""))
        self.assertEqual(role_label("custom"), "Custom")


class RoleApiAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        db_path = Path(cls._tmp.name) / "sw.db"
        db = Database(db_path)
        # First-created user is auto-promoted to super_admin.
        cls.platform = db.create_user(
            "Ops", "ops@example.com", "secret123", role="analyst")
        cls.company_admin = db.create_user(
            "Anna", "anna@acme.com", "secret123", role="admin")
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

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls._thread.join(timeout=5)
        cls._tmp.cleanup()

    # ── helpers ────────────────────────────────────────────────────────
    def _session(self, email: str):
        cj = CookieJar()
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(cj))
        body = json.dumps({"email": email, "password": "secret123"}).encode()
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

    # ── tests ──────────────────────────────────────────────────────────
    def test_auth_me_carries_role_label(self) -> None:
        op = self._session("ops@example.com")
        s, body = self._get(op, "/api/auth/me")
        self.assertEqual(s, 200)
        self.assertTrue(body["authenticated"])
        self.assertEqual(body["user"]["role_label"], "Platform Owner")
        self.assertTrue(body["user"]["is_platform_owner"])

        admin = self._session("anna@acme.com")
        s, body = self._get(admin, "/api/auth/me")
        self.assertEqual(s, 200)
        self.assertEqual(body["user"]["role_label"], "Company Admin")
        self.assertFalse(body["user"]["is_platform_owner"])

    def test_company_admin_cannot_enumerate_users_list(self) -> None:
        admin = self._session("anna@acme.com")
        s, _ = self._get(admin, "/api/users/list")
        self.assertEqual(s, 403,
                         "Company Admin must not enumerate cross-tenant users")

    def test_company_admin_cannot_enumerate_clients_list(self) -> None:
        admin = self._session("anna@acme.com")
        s, _ = self._get(admin, "/api/clients/list")
        self.assertEqual(s, 403,
                         "Company Admin must not enumerate cross-tenant clients")

    def test_company_admin_cannot_enumerate_legacy_users_endpoint(self) -> None:
        # Phase 5 regression: the legacy /api/users (no /list suffix)
        # was reachable by anyone holding `user.manage`, which tenant
        # admins also hold. It must now be platform-owner only.
        admin = self._session("anna@acme.com")
        s, _ = self._get(admin, "/api/users")
        self.assertEqual(s, 403,
                         "Company Admin must not enumerate cross-tenant users via /api/users")

    def test_company_admin_cannot_enumerate_legacy_clients_endpoint(self) -> None:
        admin = self._session("anna@acme.com")
        s, _ = self._get(admin, "/api/clients")
        self.assertEqual(s, 403,
                         "Company Admin must not enumerate cross-tenant clients via /api/clients")

    def test_platform_owner_can_call_both_lists(self) -> None:
        op = self._session("ops@example.com")
        s, body = self._get(op, "/api/users/list")
        self.assertEqual(s, 200)
        self.assertIn("users", body)
        s, body = self._get(op, "/api/clients/list")
        self.assertEqual(s, 200)
        self.assertIn("clients", body)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
