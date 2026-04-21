"""Tests for the per-tenant scan-access bypass secret + WAF guide.

Covers:
* DB lazily generates a secret per user, returns the same value on
  re-fetch, and rotates to a new value on regenerate.
* `/api/scan-access` requires authentication and is per-tenant
  (Alice and Bob get distinct secrets; one user cannot see the other).
* `/api/scan-access/regenerate` produces a new value and updates what
  the GET endpoint returns.
* Snippet payload includes one entry per supported edge product and
  embeds the caller's actual secret (not a placeholder).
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


class ScanAccessDbTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self._tmp.name) / "sw.db")
        self.user = self.db.create_user(
            "Alice", "alice@example.com", "secret123", role="admin")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_lazy_generate_then_stable(self) -> None:
        uid = int(self.user["id"])
        s1 = self.db.get_or_create_scan_bypass_secret(uid)
        s2 = self.db.get_or_create_scan_bypass_secret(uid)
        self.assertTrue(s1 and len(s1) >= 20)
        self.assertEqual(s1, s2)

    def test_regenerate_changes_value(self) -> None:
        uid = int(self.user["id"])
        s1 = self.db.get_or_create_scan_bypass_secret(uid)
        s2 = self.db.regenerate_scan_bypass_secret(uid)
        self.assertNotEqual(s1, s2)
        # subsequent get returns the rotated value, not the old one
        self.assertEqual(self.db.get_or_create_scan_bypass_secret(uid), s2)

    def test_per_tenant_isolation(self) -> None:
        bob = self.db.create_user(
            "Bob", "bob@example.com", "secret123", role="admin")
        s_alice = self.db.get_or_create_scan_bypass_secret(int(self.user["id"]))
        s_bob = self.db.get_or_create_scan_bypass_secret(int(bob["id"]))
        self.assertNotEqual(s_alice, s_bob)


class ScanAccessApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        db_path = Path(cls._tmp.name) / "sw.db"
        db = Database(db_path)
        cls.platform = db.create_user(
            "Ops", "ops@example.com", "secret123", role="analyst")
        cls.alice = db.create_user(
            "Alice", "alice@acme.com", "secret123", role="admin")
        cls.bob = db.create_user(
            "Bob", "bob@globex.com", "secret123", role="admin")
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

    # ── tests ──────────────────────────────────────────────────────────
    def test_unauthenticated_is_blocked(self) -> None:
        try:
            urllib.request.urlopen(f"{self.base}/api/scan-access")
            self.fail("expected HTTPError")
        except urllib.error.HTTPError as e:
            self.assertIn(e.code, (401, 403))

    def test_get_returns_secret_and_snippets(self) -> None:
        a = self._session("alice@acme.com")
        s, body = self._get(a, "/api/scan-access")
        self.assertEqual(s, 200)
        self.assertEqual(body["header_name"], "X-SiteWatch-Auth")
        secret = body["secret"]
        self.assertTrue(secret and len(secret) >= 20)
        snippets = body["snippets"]
        for key in ("cloudflare", "aws_waf", "azure_fd", "nginx", "haproxy"):
            self.assertIn(key, snippets)
            self.assertIn(secret, snippets[key]["expression"],
                          f"{key} snippet missing the actual secret")

    def test_per_tenant_secrets_differ(self) -> None:
        a = self._session("alice@acme.com")
        b = self._session("bob@globex.com")
        _, ba = self._get(a, "/api/scan-access")
        _, bb = self._get(b, "/api/scan-access")
        self.assertNotEqual(ba["secret"], bb["secret"])

    def test_regenerate_rotates_value(self) -> None:
        a = self._session("alice@acme.com")
        _, before = self._get(a, "/api/scan-access")
        s, after = self._post(a, "/api/scan-access/regenerate", {})
        self.assertEqual(s, 200)
        self.assertNotEqual(before["secret"], after["secret"])
        # GET now returns the rotated value
        _, refetch = self._get(a, "/api/scan-access")
        self.assertEqual(refetch["secret"], after["secret"])

    def test_super_admin_can_read_own(self) -> None:
        op = self._session("ops@example.com")
        s, body = self._get(op, "/api/scan-access")
        self.assertEqual(s, 200)
        self.assertTrue(body["secret"])


class WafBlockHeuristicTests(unittest.TestCase):
    """Pre-flight WAF/CDN block detection heuristic.

    The /api/scans endpoint runs `evaluate_waf_block` against a HEAD
    response to the asset's base URL. If it looks blocked we surface a
    professional `scanner_access_required` advisory instead of letting
    the scan run and produce a misleading "scan failed" result.
    """

    def setUp(self) -> None:
        from sitewatch.server import evaluate_waf_block
        self._eval = evaluate_waf_block

    def test_cloudflare_403_with_cf_ray_is_blocked(self) -> None:
        ev = self._eval(403, {"Server": "cloudflare", "CF-RAY": "8a1b2c3d4e-LAX"})
        self.assertIsNotNone(ev)
        self.assertEqual(ev["status_code"], 403)
        self.assertIn("cloudflare", ev["server"])
        self.assertTrue(ev.get("cf_ray"))

    def test_akamai_503_is_blocked(self) -> None:
        ev = self._eval(503, {"Server": "AkamaiGHost"})
        self.assertIsNotNone(ev)
        self.assertEqual(ev["status_code"], 503)

    def test_cloudfront_via_header_is_blocked(self) -> None:
        ev = self._eval(403, {"Server": "nginx", "Via": "1.1 abc.cloudfront.net"})
        self.assertIsNotNone(ev)

    def test_clean_200_is_not_blocked(self) -> None:
        self.assertIsNone(self._eval(200, {"Server": "cloudflare"}))

    def test_403_without_waf_signature_is_not_blocked(self) -> None:
        # A plain 403 from origin nginx is "auth required", not a WAF block.
        self.assertIsNone(self._eval(403, {"Server": "nginx/1.18"}))

    def test_404_is_never_blocked(self) -> None:
        self.assertIsNone(self._eval(404, {"Server": "cloudflare"}))

    def test_missing_headers_dont_crash(self) -> None:
        self.assertIsNone(self._eval(403, None))
        self.assertIsNone(self._eval(403, {}))

    def test_status_codes_that_qualify_as_blocks(self) -> None:
        for code in (401, 403, 406, 409, 429, 451, 503):
            self.assertIsNotNone(
                self._eval(code, {"Server": "cloudflare"}),
                f"expected status {code} to qualify as a WAF block",
            )


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
