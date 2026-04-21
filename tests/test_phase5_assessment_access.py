"""Phase 5 — Authorized Scanner Access workflow.

Covers:

* DB layer: ``record_assessment_access_test`` clamps unknown statuses
  to ``unknown_response``, ``get_latest_assessment_access_test`` returns
  the most-recent row, and ``list_assessment_access_tests`` honours its
  asset scope.
* Pure classifier ``_classify_assessment_probe`` maps the structured
  status states the UI promises (passed / likely_blocked_by_waf /
  likely_rate_limited / challenge_detected / access_not_configured /
  timed_out / unknown_response).
* HTTP surface:
  - ``GET /api/assessment-access`` requires ``asset_id``, is owner-
    scoped, returns the per-user secret + the full vendor snippet pack
    (Cloudflare / AWS WAF / Azure FD / Nginx / HAProxy / Fastly /
    Akamai / Imperva / Generic).
  - ``POST /api/assessment-access/test`` refuses unverified assets
    with 412 — we will not probe an asset whose ownership the
    operator hasn't proven.
  - Cross-tenant access returns a uniform 404 (no enumeration).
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
from sitewatch.server import SiteWatchHandler, create_server


class AssessmentAccessDbTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self._tmp.name) / "sw.db")
        self.user = self.db.create_user(
            "Alice", "alice@example.com", "secret123", role="admin")
        self.asset = self.db.create_asset(
            name="ACME prod", base_url="https://acme.example.com",
            host="acme.example.com", authorization_note="own",
            owner_user_id=int(self.user["id"]),
            verification_status="verified",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_record_and_fetch_latest(self) -> None:
        rec = self.db.record_assessment_access_test(
            asset_id=int(self.asset["id"]),
            status="passed", message="200 with header",
            provider_hint="cloudflare", http_status=200,
            requested_by=int(self.user["id"]),
        )
        self.assertEqual(rec["status"], "passed")
        latest = self.db.get_latest_assessment_access_test(int(self.asset["id"]))
        self.assertIsNotNone(latest)
        self.assertEqual(latest["status"], "passed")
        self.assertEqual(latest["provider_hint"], "cloudflare")

    def test_unknown_status_is_clamped(self) -> None:
        rec = self.db.record_assessment_access_test(
            asset_id=int(self.asset["id"]),
            status="totally_made_up", message="x",
        )
        self.assertEqual(rec["status"], "unknown_response")

    def test_list_returns_most_recent_first(self) -> None:
        for st in ("passed", "likely_rate_limited", "likely_blocked_by_waf"):
            self.db.record_assessment_access_test(
                asset_id=int(self.asset["id"]), status=st, message=st,
            )
        rows = self.db.list_assessment_access_tests(int(self.asset["id"]), limit=10)
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0]["status"], "likely_blocked_by_waf")
        self.assertEqual(rows[-1]["status"], "passed")


class ProbeClassifierTests(unittest.TestCase):
    """Pure-function classifier — no live HTTP needed."""

    def _classify(self, status, headers=None, body=""):
        return SiteWatchHandler._classify_assessment_probe(status, headers or {}, body)

    def test_2xx_passes(self) -> None:
        label, _, prov = self._classify(200, {"Server": "cloudflare", "CF-RAY": "x"})
        self.assertEqual(label, "passed")
        self.assertEqual(prov, "cloudflare")

    def test_429_is_rate_limited(self) -> None:
        label, _, _ = self._classify(429, {"Server": "nginx"})
        self.assertEqual(label, "likely_rate_limited")

    def test_403_with_challenge_body_is_challenge(self) -> None:
        label, _, _ = self._classify(
            403, {"Server": "cloudflare", "CF-RAY": "x"},
            body="Just a moment... checking your browser",
        )
        self.assertEqual(label, "challenge_detected")

    def test_403_with_waf_signature_is_blocked(self) -> None:
        label, _, prov = self._classify(403, {"Server": "AkamaiGHost"})
        self.assertEqual(label, "likely_blocked_by_waf")
        self.assertEqual(prov, "akamai")

    def test_404_means_setup_not_configured(self) -> None:
        label, _, _ = self._classify(404, {"Server": "nginx"})
        self.assertEqual(label, "access_not_configured")

    def test_none_status_is_timed_out(self) -> None:
        label, _, _ = self._classify(None, None, "")
        self.assertEqual(label, "timed_out")


class AssessmentAccessApiTests(unittest.TestCase):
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
        cls.alice_verified = db.create_asset(
            name="ACME prod", base_url="https://acme.example.com",
            host="acme.example.com", authorization_note="own",
            owner_user_id=int(cls.alice["id"]),
            verification_status="verified",
        )
        cls.alice_unverified = db.create_asset(
            name="ACME staging", base_url="https://staging.acme.example.com",
            host="staging.acme.example.com", authorization_note="own",
            owner_user_id=int(cls.alice["id"]),
            verification_status="unverified",
        )
        cls.bob_verified = db.create_asset(
            name="Globex prod", base_url="https://globex.example.com",
            host="globex.example.com", authorization_note="own",
            owner_user_id=int(cls.bob["id"]),
            verification_status="verified",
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

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls._thread.join(timeout=5)
        cls._tmp.cleanup()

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
            try:
                payload = json.loads(e.read() or b"{}")
            except Exception:
                payload = None
            return e.code, payload

    def _post(self, opener, path: str, payload: dict):
        body = json.dumps(payload).encode()
        req = urllib.request.Request(
            f"{self.base}{path}", data=body,
            headers={"Content-Type": "application/json"})
        try:
            r = opener.open(req)
            return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                payload = json.loads(e.read() or b"{}")
            except Exception:
                payload = None
            return e.code, payload

    def test_get_requires_asset_id(self) -> None:
        a = self._session("alice@acme.com")
        s, _ = self._get(a, "/api/assessment-access")
        self.assertEqual(s, 400)

    def test_get_returns_secret_and_full_vendor_pack(self) -> None:
        a = self._session("alice@acme.com")
        s, body = self._get(
            a, f"/api/assessment-access?asset_id={int(self.alice_verified['id'])}")
        self.assertEqual(s, 200)
        secret = body["secret"]
        self.assertTrue(secret and len(secret) >= 20)
        for key in ("cloudflare", "aws_waf", "azure_fd", "nginx",
                    "haproxy", "fastly", "akamai", "imperva", "generic"):
            self.assertIn(key, body["snippets"], f"vendor missing: {key}")
            self.assertIn(secret, body["snippets"][key]["expression"]
                          if key not in ("akamai", "imperva", "generic", "azure_fd", "aws_waf")
                          else body["snippets"][key]["expression"])
        self.assertEqual(body["header_name"], "X-SiteWatch-Auth")
        self.assertIn("protection", body)
        self.assertIn("latest_test", body)

    def test_cross_tenant_access_returns_404(self) -> None:
        a = self._session("alice@acme.com")
        s, _ = self._get(
            a, f"/api/assessment-access?asset_id={int(self.bob_verified['id'])}")
        self.assertEqual(s, 404)

    def test_test_endpoint_refuses_unverified_assets(self) -> None:
        a = self._session("alice@acme.com")
        s, body = self._post(
            a, "/api/assessment-access/test",
            {"asset_id": int(self.alice_unverified["id"])})
        self.assertEqual(s, 412)
        err = ((body or {}).get("error") or {})
        self.assertEqual(err.get("code"), "verification_required")

    def test_test_endpoint_cross_tenant_404(self) -> None:
        a = self._session("alice@acme.com")
        s, _ = self._post(
            a, "/api/assessment-access/test",
            {"asset_id": int(self.bob_verified["id"])})
        self.assertEqual(s, 404)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
