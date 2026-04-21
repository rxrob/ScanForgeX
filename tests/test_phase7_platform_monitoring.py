"""Phase 7 — Platform Monitoring (super_admin) + audience-mode contract.

Covers:
  * GET /api/platform/monitoring is super_admin-gated; company admins get 403.
  * Cross-tenant isolation is preserved (company admins still scoped to
    their own tenant via the existing /api/scans/<id> endpoint — the new
    monitoring surface never weakens that).
  * Monitoring response shape: summary + assets[] + buckets.
  * coverage_limited assets show up in the dedicated bucket and carry the
    correct assessment_access.state per row.
  * Stale (no recent scan) detection works.
  * Backend `severity_counts_for_scans` and
    `latest_assessment_access_for_assets` batch helpers behave correctly,
    including empty input.
  * Audience switching is purely frontend — the backend payload returned
    by /api/scans/<id> is identical regardless of any audience hint, so
    we assert the payload is stable / does not branch on a query param.
  * No offensive vocabulary leaks into the monitoring response.
"""
from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path

from sitewatch.config import load_config
from sitewatch.db import Database
from sitewatch.scan_manager import ScanManager
from sitewatch.server import create_server


def _insert_findings_raw(db: Database, scan_id: int, asset_id: int,
                         severities: list[str]) -> None:
    """Insert findings via raw SQL — bypasses scanner normalization so
    fixture setup stays small."""
    with db._lock, db._connect() as conn:
        for i, sev in enumerate(severities):
            conn.execute(
                """INSERT INTO findings
                   (scan_id, asset_id, rule_id, title, severity, status,
                    url, description, evidence, recommendation, source,
                    scanner, category, confidence, fingerprint,
                    metadata_json, created_at)
                   VALUES (?,?,?,?,?, 'open',
                           '/x', '', '', '', 'test',
                           'zap', 'misc', 'medium',
                           ?, '{}', datetime('now'))""",
                (scan_id, asset_id, f"r-{sev}-{i}", f"t {sev}", sev,
                 f"fp-{scan_id}-{i}"),
            )
        conn.commit()


class BatchHelperTests(unittest.TestCase):
    """Phase 7 added two batch helpers in db.py to keep the monitoring
    surface O(1) round-trips. Both must handle empty / mixed / missing
    input gracefully."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self._tmp.name) / "sw.db")
        self.user = self.db.create_user("Op", "op@example.com", "secret123")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_severity_counts_for_scans_empty(self) -> None:
        self.assertEqual(self.db.severity_counts_for_scans([]), {})
        self.assertEqual(self.db.severity_counts_for_scans([None]), {})  # type: ignore[list-item]

    def test_severity_counts_for_scans_aggregates_by_scan(self) -> None:
        asset = self.db.create_asset(
            name="A", base_url="https://a.example.com",
            host="a.example.com", authorization_note="own",
            owner_user_id=int(self.user["id"]),
            verification_status="verified",
        )
        scan = self.db.create_scan(
            asset_id=int(asset["id"]),
            scanner="zap", target="https://a.example.com",
            mode="quick", user_id=str(self.user["id"]),
            scan_reason="phase7 test",
        )
        # Insert findings directly so we don't have to drag a real
        # scanner into the test fixture.
        _insert_findings_raw(self.db, int(scan["id"]), int(asset["id"]),
                             ["critical", "critical", "high",
                              "medium", "low", "info"])
        out = self.db.severity_counts_for_scans([int(scan["id"])])
        self.assertIn(int(scan["id"]), out)
        row = out[int(scan["id"])]
        self.assertEqual(row["critical"], 2)
        self.assertEqual(row["high"], 1)
        self.assertEqual(row["medium"], 1)
        self.assertEqual(row["low"], 1)
        self.assertEqual(row["info"], 1)

    def test_latest_assessment_access_for_assets_picks_most_recent(self) -> None:
        a1 = self.db.create_asset(
            name="A1", base_url="https://a1.example.com",
            host="a1.example.com", authorization_note="own",
            owner_user_id=int(self.user["id"]), verification_status="verified")
        a2 = self.db.create_asset(
            name="A2", base_url="https://a2.example.com",
            host="a2.example.com", authorization_note="own",
            owner_user_id=int(self.user["id"]), verification_status="verified")
        # a1 has TWO tests — only the most recent should win.
        self.db.record_assessment_access_test(
            asset_id=int(a1["id"]), status="likely_blocked_by_waf", message="x")
        self.db.record_assessment_access_test(
            asset_id=int(a1["id"]), status="passed", message="200")
        # a2 has none.
        out = self.db.latest_assessment_access_for_assets(
            [int(a1["id"]), int(a2["id"])])
        self.assertIn(int(a1["id"]), out)
        self.assertNotIn(int(a2["id"]), out)
        self.assertEqual(out[int(a1["id"])]["status"], "passed")

    def test_latest_assessment_access_for_assets_handles_empty(self) -> None:
        self.assertEqual(self.db.latest_assessment_access_for_assets([]), {})


class PlatformMonitoringEndpointTests(unittest.TestCase):
    """End-to-end coverage of GET /api/platform/monitoring."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        db_path = Path(cls._tmp.name) / "sw.db"
        db = Database(db_path)
        cls.db = db
        # First created user → super_admin (Phase 5 bootstrap rule).
        cls.root = db.create_user("Root", "root@example.com", "secret123")
        cls.assertEqualClass(cls.root.get("role"), "super_admin",
                             "first user must bootstrap as super_admin")
        # Second user → tenant admin in their own company.
        cls.alice = db.create_user(
            "Alice", "alice@acme.com", "secret123", role="admin")
        cls.assertEqualClass(cls.alice.get("role"), "admin",
                             "second user should remain admin")
        # Two assets across two tenants.
        cls.asset_root = db.create_asset(
            name="Root prod", base_url="https://root.example.com",
            host="root.example.com", authorization_note="own",
            owner_user_id=int(cls.root["id"]),
            verification_status="verified")
        cls.asset_alice = db.create_asset(
            name="ACME prod", base_url="https://acme.example.com",
            host="acme.example.com", authorization_note="own",
            owner_user_id=int(cls.alice["id"]),
            verification_status="verified")
        # Restricted assessment-access for ACME so it surfaces in the
        # coverage_limited bucket.
        db.record_assessment_access_test(
            asset_id=int(cls.asset_alice["id"]),
            status="likely_blocked_by_waf",
            message="403 cf-ray", provider_hint="cloudflare")
        # A scan with high-severity findings on ACME so it surfaces in
        # needs_attention.
        scan = db.create_scan(
            asset_id=int(cls.asset_alice["id"]),
            scanner="zap", target="https://acme.example.com",
            mode="quick", user_id=str(cls.alice["id"]),
            scan_reason="phase7")
        cls.scan_alice = int(scan["id"])
        _insert_findings_raw(db, cls.scan_alice, int(cls.asset_alice["id"]),
                             ["high", "high"])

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

    @staticmethod
    def assertEqualClass(a, b, msg=""):
        if a != b:
            raise AssertionError(f"{msg}: {a!r} != {b!r}")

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

    # ---- Gating ---------------------------------------------------------
    def test_super_admin_can_access(self) -> None:
        op = self._session("root@example.com")
        s, body = self._get(op, "/api/platform/monitoring")
        self.assertEqual(s, 200)
        self.assertTrue(body.get("ok"))
        self.assertIn("summary", body)
        self.assertIn("assets", body)
        self.assertIn("buckets", body)

    def test_company_admin_is_forbidden(self) -> None:
        a = self._session("alice@acme.com")
        s, body = self._get(a, "/api/platform/monitoring")
        self.assertEqual(s, 403)
        # Company admin must NOT see another tenant's assets via this surface.
        # The 403 is the only contract — the body must not contain assets.
        if isinstance(body, dict):
            self.assertNotIn("assets", body)

    # ---- Tenant isolation preserved ------------------------------------
    def test_tenant_isolation_preserved_for_company_admin(self) -> None:
        # Alice can read her own scan via the tenant-scoped endpoint.
        a = self._session("alice@acme.com")
        s, _ = self._get(a, f"/api/scans/{self.scan_alice}")
        self.assertEqual(s, 200)
        # And company admin still cannot reach platform-wide aggregates.
        s2, _ = self._get(a, "/api/platform/health")
        self.assertEqual(s2, 403)

    # ---- Payload shape & buckets ---------------------------------------
    def test_summary_counts_match_assets(self) -> None:
        op = self._session("root@example.com")
        _, body = self._get(op, "/api/platform/monitoring")
        summary = body["summary"]
        self.assertEqual(summary["assets_total"], len(body["assets"]))
        self.assertGreaterEqual(summary["assets_total"], 2)
        # ACME has high findings → contributes to high bucket.
        self.assertGreaterEqual(summary["risk_breakdown"].get("high", 0), 1)
        # ACME has restricted assessment-access → coverage_limited >= 1.
        self.assertGreaterEqual(summary["coverage_limited"], 1)

    def test_coverage_limited_bucket_contains_acme(self) -> None:
        op = self._session("root@example.com")
        _, body = self._get(op, "/api/platform/monitoring")
        self.assertIn(int(self.asset_alice["id"]),
                      body["buckets"]["coverage_limited"])

    def test_per_asset_assessment_access_state(self) -> None:
        op = self._session("root@example.com")
        _, body = self._get(op, "/api/platform/monitoring")
        rows = {int(r["asset_id"]): r for r in body["assets"]}
        acme = rows[int(self.asset_alice["id"])]
        self.assertEqual(acme["assessment_access"]["state"], "restricted")
        self.assertTrue(acme["assessment_access"]["coverage_limited"])
        # The operator-side label uses the existing trust-state vocabulary
        # ("Assessment Access: Restricted"); the *customer-facing*
        # "Coverage Limited" wording is rendered by the share viewer.
        self.assertIn("Assessment Access", acme["assessment_access"]["label"])
        # The other tenant has no test recorded → not_tested.
        root = rows[int(self.asset_root["id"])]
        self.assertIn(root["assessment_access"]["state"],
                      ("not_tested", "warning"))

    def test_needs_attention_includes_high_risk_or_coverage_or_stale(self) -> None:
        op = self._session("root@example.com")
        _, body = self._get(op, "/api/platform/monitoring")
        rows = {int(r["asset_id"]): r for r in body["assets"]}
        acme = rows[int(self.asset_alice["id"])]
        # ACME has 2 high findings AND restricted coverage AND no recent
        # scan timestamp set → must surface as needs_attention.
        self.assertIn("coverage_limited", acme["attention_reasons"])
        self.assertTrue(len(acme["attention_reasons"]) >= 1)
        self.assertIn(int(self.asset_alice["id"]),
                      body["buckets"]["needs_attention"])

    def test_stale_threshold_and_buckets(self) -> None:
        op = self._session("root@example.com")
        _, body = self._get(op, "/api/platform/monitoring")
        # Both assets in this fixture have no completed scan with a
        # requested_at populated by the asset row, so both should be
        # stale by the 14-day default.
        self.assertGreaterEqual(len(body["buckets"]["stale"]), 1)
        self.assertEqual(body["summary"]["stale_threshold_days"], 14)

    # ---- Vocabulary check ----------------------------------------------
    def test_no_offensive_vocabulary(self) -> None:
        op = self._session("root@example.com")
        _, body = self._get(op, "/api/platform/monitoring")
        blob = json.dumps(body).lower()
        for forbidden in ("bypass", "evade", "exploit", "attack mode",
                          "hacker", "offensive"):
            self.assertNotIn(forbidden, blob,
                             f"forbidden term in monitoring payload: {forbidden}")


class AudienceContractStabilityTests(unittest.TestCase):
    """The audience switcher is presentation-only. The backend payload
    returned by /api/scans/<id> must be byte-stable across any hint a
    client might pass — no view= or audience= query param branching."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        db_path = Path(cls._tmp.name) / "sw.db"
        db = Database(db_path)
        cls.user = db.create_user("Root", "root@example.com", "secret123")
        asset = db.create_asset(
            name="A", base_url="https://a.example.com",
            host="a.example.com", authorization_note="own",
            owner_user_id=int(cls.user["id"]),
            verification_status="verified")
        scan = db.create_scan(
            asset_id=int(asset["id"]),
            scanner="zap", target="https://a.example.com",
            mode="quick", user_id=str(cls.user["id"]),
            scan_reason="phase7")
        cls.scan_id = int(scan["id"])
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

    def _session(self):
        cj = CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
        body = json.dumps({"email": "root@example.com", "password": "secret123"}).encode()
        opener.open(urllib.request.Request(
            f"{self.base}/api/auth/login", data=body,
            headers={"Content-Type": "application/json"})).read()
        return opener

    def test_payload_identical_regardless_of_audience_hint(self) -> None:
        op = self._session()
        a = op.open(f"{self.base}/api/scans/{self.scan_id}").read()
        b = op.open(f"{self.base}/api/scans/{self.scan_id}?audience=engineering").read()
        c = op.open(f"{self.base}/api/scans/{self.scan_id}?audience=management").read()
        d = op.open(f"{self.base}/api/scans/{self.scan_id}?audience=executive").read()
        # Drop volatile fields a server might add (like `served_at`).
        def _norm(raw: bytes) -> dict:
            obj = json.loads(raw or b"{}")
            for k in ("served_at", "request_id", "_ts"):
                obj.pop(k, None)
            return obj
        self.assertEqual(_norm(a), _norm(b))
        self.assertEqual(_norm(a), _norm(c))
        self.assertEqual(_norm(a), _norm(d))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
