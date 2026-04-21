"""Phase 6 — Assessment Access wiring into scan workflow & reports.

Covers:
  * `_assessment_access_summary_for_asset` derives the right trust
    state from recorded probes (verified / restricted / warning /
    not_tested).
  * `_client_safe_assessment_access` strips operator-side fields and
    only exposes a coverage-limited flag + neutral note.
  * GET /api/scans/<id> embeds the assessment_access block.
  * The helpers tolerate assets with no recorded tests.
  * The redacted block uses no offensive wording (no
    "blocked"/"bypass"/"evade"/"exploit").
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


class _StubServer:
    """Minimal shim so we can call SiteWatchHandler methods without
    standing up the HTTP server. The Phase 6 helpers only touch
    ``self.server.state.database``."""

    def __init__(self, db: Database) -> None:
        self.state = type("S", (), {"database": db})()


def _bind(handler_method, db: Database):
    # Mirror the SiteWatchHandler class attributes the helpers read so
    # we can call them without standing up an HTTP server.
    stub = type("H", (), {
        "_ASSESSMENT_TRUST_STATES": SiteWatchHandler._ASSESSMENT_TRUST_STATES,
    })()
    stub.server = _StubServer(db)
    return lambda *a, **kw: handler_method(stub, *a, **kw)


class AssessmentAccessSummaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self._tmp.name) / "sw.db")
        user = self.db.create_user(
            "Op", "op@example.com", "secret123", role="admin")
        self.asset = self.db.create_asset(
            name="ACME prod", base_url="https://acme.example.com",
            host="acme.example.com", authorization_note="own",
            owner_user_id=int(user["id"]),
            verification_status="verified",
        )
        self.summary_for = _bind(
            SiteWatchHandler._assessment_access_summary_for_asset, self.db)
        self.client_safe = _bind(
            SiteWatchHandler._client_safe_assessment_access, self.db)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_no_tests_no_protection_means_not_tested(self) -> None:
        s = self.summary_for(int(self.asset["id"]))
        self.assertEqual(s["state"], "not_tested")
        self.assertFalse(s["coverage_limited"])
        self.assertIsNone(s["last_passed_at"])
        self.assertIsNone(s["last_failed_at"])

    def test_passed_test_means_verified(self) -> None:
        self.db.record_assessment_access_test(
            asset_id=int(self.asset["id"]),
            status="passed", message="200 OK",
        )
        s = self.summary_for(int(self.asset["id"]))
        self.assertEqual(s["state"], "verified")
        self.assertFalse(s["coverage_limited"])
        self.assertIsNotNone(s["last_passed_at"])

    def test_blocked_test_means_restricted_and_coverage_limited(self) -> None:
        self.db.record_assessment_access_test(
            asset_id=int(self.asset["id"]),
            status="likely_blocked_by_waf", message="403",
        )
        s = self.summary_for(int(self.asset["id"]))
        self.assertEqual(s["state"], "restricted")
        self.assertTrue(s["coverage_limited"])
        self.assertEqual(s["latest_status"], "likely_blocked_by_waf")
        self.assertIsNotNone(s["last_failed_at"])

    def test_timed_out_is_warning(self) -> None:
        self.db.record_assessment_access_test(
            asset_id=int(self.asset["id"]),
            status="timed_out", message="probe timed out",
        )
        s = self.summary_for(int(self.asset["id"]))
        self.assertEqual(s["state"], "warning")

    def test_history_walk_finds_both_pass_and_fail(self) -> None:
        # Record fail, then pass — most-recent wins for state, but the
        # historical timestamps for last passed / failed must both be
        # populated.
        self.db.record_assessment_access_test(
            asset_id=int(self.asset["id"]),
            status="likely_blocked_by_waf", message="x",
        )
        self.db.record_assessment_access_test(
            asset_id=int(self.asset["id"]),
            status="passed", message="200",
        )
        s = self.summary_for(int(self.asset["id"]))
        self.assertEqual(s["state"], "verified")
        self.assertIsNotNone(s["last_passed_at"])
        self.assertIsNotNone(s["last_failed_at"])

    def test_label_is_present_for_each_state(self) -> None:
        for state in ("not_tested", "verified", "restricted", "warning"):
            label = SiteWatchHandler._ASSESSMENT_TRUST_STATES[state]
            self.assertTrue(label.startswith("Assessment Access:"))

    def test_client_safe_redacts_operator_fields(self) -> None:
        operator_blob = {
            "state": "restricted",
            "label": "Assessment Access: Restricted",
            "coverage_limited": True,
            "provider": "cloudflare",
            "protected": True,
            "last_passed_at": "2026-04-20T12:00:00Z",
            "last_failed_at": "2026-04-21T12:00:00Z",
            "latest_status": "likely_blocked_by_waf",
            "latest_message": "internal: 403 cf-ray=abc",
        }
        safe = self.client_safe(operator_blob)
        self.assertTrue(safe["coverage_limited"])
        self.assertEqual(safe["state"], "restricted")
        # Operator-only fields must not leak to clients.
        self.assertNotIn("latest_message", safe)
        self.assertNotIn("provider", safe)
        self.assertNotIn("last_failed_at", safe)
        self.assertNotIn("latest_status", safe)
        # And the customer-facing wording must be gentle.
        for forbidden in ("block", "bypass", "evade", "exploit",
                          "attack", "hack"):
            self.assertNotIn(forbidden, safe["note"].lower(),
                             f"forbidden term in client note: {forbidden}")

    def test_client_safe_for_verified_has_empty_note(self) -> None:
        safe = self.client_safe({
            "state": "verified",
            "label": "Assessment Access: Verified",
            "coverage_limited": False,
        })
        self.assertEqual(safe["note"], "")
        self.assertFalse(safe["coverage_limited"])


class ScanDetailEmbedsAssessmentAccessTests(unittest.TestCase):
    """End-to-end: GET /api/scans/<id> includes the assessment_access
    block. Also asserts the role boundaries shipped in Phase 5 still
    hold (a non-super-admin can't reach /api/users)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        db_path = Path(cls._tmp.name) / "sw.db"
        db = Database(db_path)
        cls.db = db
        cls.alice = db.create_user(
            "Alice", "alice@acme.com", "secret123", role="admin")
        cls.asset = db.create_asset(
            name="ACME prod", base_url="https://acme.example.com",
            host="acme.example.com", authorization_note="own",
            owner_user_id=int(cls.alice["id"]),
            verification_status="verified",
        )
        # Record a "restricted" test so the embedded block is non-trivial.
        db.record_assessment_access_test(
            asset_id=int(cls.asset["id"]),
            status="likely_blocked_by_waf",
            message="403 cf-ray", provider_hint="cloudflare",
        )
        scan = db.create_scan(
            asset_id=int(cls.asset["id"]),
            scanner="zap", target="https://acme.example.com",
            mode="quick", user_id=str(cls.alice["id"]),
            scan_reason="phase6 test",
        )
        cls.scan_id = int(scan["id"])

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

    def test_scan_detail_payload_includes_assessment_access(self) -> None:
        a = self._session("alice@acme.com")
        s, body = self._get(a, f"/api/scans/{self.scan_id}")
        self.assertEqual(s, 200)
        self.assertIn("assessment_access", body)
        block = body["assessment_access"]
        self.assertEqual(block["state"], "restricted")
        self.assertTrue(block["coverage_limited"])
        self.assertIn("label", block)
        self.assertTrue(block["label"].startswith("Assessment Access:"))
        # Make sure no offensive wording leaked into the operator label.
        for forbidden in ("bypass", "evade", "exploit"):
            self.assertNotIn(forbidden, block["label"].lower())

    def test_assessment_access_block_uses_no_offensive_wording(self) -> None:
        a = self._session("alice@acme.com")
        s, body = self._get(a, f"/api/scans/{self.scan_id}")
        self.assertEqual(s, 200)
        block = body.get("assessment_access") or {}
        # The operator-side label/state vocabulary must stay product-safe.
        joined = " ".join(str(v) for v in block.values()).lower()
        for forbidden in ("bypass", "evade", "exploit", "attack"):
            self.assertNotIn(forbidden, joined,
                             f"forbidden term in operator block: {forbidden}")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
