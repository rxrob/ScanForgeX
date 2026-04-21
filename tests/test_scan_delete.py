"""Tests for super_admin scan-delete endpoint and the Database.delete_scan
cascade helper. Scans are audit records; only super_admin may wipe one."""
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


class DeleteScanCascadeDbTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self._tmp.name) / "sw.db")
        owner = self.db.create_user(
            "Acme", "owner@acme.test", "secret123", role="admin")
        self.asset = self.db.create_asset(
            name="Acme site",
            base_url="https://acme.test",
            host="acme.test",
            authorization_note="owned",
            owner_user_id=int(owner["id"]),
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_delete_scan_removes_scan_and_findings(self) -> None:
        scan = self.db.create_scan(
            asset_id=int(self.asset["id"]),
            scanner="quick",
            user_id="owner@acme.test",
        )
        sid = int(scan["id"])
        self.db.add_findings(sid, int(self.asset["id"]), [{
            "rule_id": "test.rule", "title": "t", "severity": "low",
            "status": "open", "url": "https://acme.test/",
            "description": "d", "evidence": "", "recommendation": "",
            "source": "test", "scanner": "quick", "category": "test",
            "confidence": "high", "fingerprint": "fp1", "metadata": {},
        }])
        self.assertIsNotNone(self.db.get_scan(sid))
        counts = self.db.delete_scan(sid)
        self.assertEqual(counts["scans"], 1)
        self.assertGreaterEqual(counts["findings"], 1)
        self.assertIsNone(self.db.get_scan(sid))

    def test_delete_scan_unknown_id_is_noop(self) -> None:
        counts = self.db.delete_scan(99999)
        self.assertEqual(counts["scans"], 0)


class DeleteScanHttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        db_path = Path(cls._tmp.name) / "sw.db"
        db = Database(db_path)
        cls.super_user = db.create_user(
            "Ops", "ops@platform.test", "secret123", role="super_admin")
        cls.regular = db.create_user(
            "Reg", "reg@acme.test", "secret123", role="admin")
        cls.asset = db.create_asset(
            name="Acme",
            base_url="https://acme.test",
            host="acme.test",
            authorization_note="owned",
            owner_user_id=int(cls.regular["id"]),
        )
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

    def _make_scan(self) -> int:
        scan = self.db.create_scan(
            asset_id=int(self.asset["id"]),
            scanner="quick",
            user_id="reg@acme.test",
        )
        return int(scan["id"])

    def test_regular_admin_forbidden(self) -> None:
        sid = self._make_scan()
        op = self._login("reg@acme.test")
        s, _ = self._post(op, f"/api/scans/{sid}/delete", {"confirm": True})
        self.assertIn(s, (401, 403))
        self.assertIsNotNone(self.db.get_scan(sid))

    def test_super_admin_requires_confirm_flag(self) -> None:
        sid = self._make_scan()
        op = self._login("ops@platform.test")
        s, _ = self._post(op, f"/api/scans/{sid}/delete", {})
        self.assertEqual(s, 400)
        self.assertIsNotNone(self.db.get_scan(sid))

    def test_super_admin_deletes_scan(self) -> None:
        sid = self._make_scan()
        self.db.mark_scan_completed(sid)
        op = self._login("ops@platform.test")
        s, body = self._post(op, f"/api/scans/{sid}/delete", {"confirm": True})
        self.assertEqual(s, 200)
        self.assertTrue(body.get("ok"))
        self.assertIsNone(self.db.get_scan(sid))

    def test_running_scan_cannot_be_deleted(self) -> None:
        sid = self._make_scan()
        self.db.mark_scan_started(sid)
        op = self._login("ops@platform.test")
        s, _ = self._post(op, f"/api/scans/{sid}/delete", {"confirm": True})
        self.assertEqual(s, 409)
        self.assertIsNotNone(self.db.get_scan(sid))

    def test_super_admin_404_on_unknown_scan(self) -> None:
        op = self._login("ops@platform.test")
        s, _ = self._post(op, "/api/scans/999999/delete", {"confirm": True})
        self.assertEqual(s, 404)

    def test_demo_seed_endpoint_disabled(self) -> None:
        op = self._login("ops@platform.test")
        s, _ = self._post(op, "/api/demo/seed", {})
        self.assertIn(s, (400, 403, 410))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
