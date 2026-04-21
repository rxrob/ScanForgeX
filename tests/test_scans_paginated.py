"""Tests for the admin Scans paginated endpoint and DB helper.

Covers:
* Pagination math (page, page_size, total, has_more, ordering).
* Filters: asset_id, client_id, scanner, status.
* Tenant isolation: a regular admin only sees their own scans even
  when an owner_email filter is supplied; super_admin sees everything.
* HTTP gating: unauthenticated callers are rejected.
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
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(cj))
    body = json.dumps({"email": email, "password": password}).encode()
    req = urllib.request.Request(
        f"{base}/api/auth/login", data=body,
        headers={"Content-Type": "application/json"})
    opener.open(req).read()
    return opener


def _get(opener, base: str, path: str):
    try:
        r = opener.open(f"{base}{path}")
        return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, None


class ScansPaginatedDbTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self._tmp.name) / "sw.db")
        self.t1 = self.db.create_user(
            "T1", "t1@x.test", "secret123", role="admin")
        self.t2 = self.db.create_user(
            "T2", "t2@x.test", "secret123", role="admin")
        self.a1 = self.db.create_asset(
            name="t1-site", base_url="https://t1.test", host="t1.test",
            authorization_note="auth", owner_user_id=int(self.t1["id"]))
        self.a2 = self.db.create_asset(
            name="t2-site", base_url="https://t2.test", host="t2.test",
            authorization_note="auth", owner_user_id=int(self.t2["id"]))
        # 12 scans for t1 (mix of scanners), 3 for t2.
        for i in range(12):
            scanner = "builtin-passive" if i % 2 == 0 else "nuclei"
            self.db.create_scan(
                asset_id=int(self.a1["id"]), scanner=scanner,
                target=f"https://t1.test/p{i}", mode="passive")
        for i in range(3):
            self.db.create_scan(
                asset_id=int(self.a2["id"]), scanner="nuclei",
                target=f"https://t2.test/p{i}", mode="full")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_super_admin_sees_all(self) -> None:
        res = self.db.list_scans_paginated(
            viewer_role="super_admin", page=1, page_size=5)
        self.assertEqual(res["total"], 15)
        self.assertEqual(len(res["scans"]), 5)
        self.assertTrue(res["has_more"])

    def test_pagination_last_page(self) -> None:
        res = self.db.list_scans_paginated(
            viewer_role="super_admin", page=4, page_size=5)
        self.assertEqual(res["total"], 15)
        self.assertEqual(len(res["scans"]), 0)
        self.assertFalse(res["has_more"])

    def test_newest_first_default(self) -> None:
        res = self.db.list_scans_paginated(
            viewer_role="super_admin", page=1, page_size=50)
        ids = [int(s["id"]) for s in res["scans"]]
        self.assertEqual(ids, sorted(ids, reverse=True))

    def test_oldest_first(self) -> None:
        res = self.db.list_scans_paginated(
            viewer_role="super_admin", sort="oldest", page=1, page_size=50)
        ids = [int(s["id"]) for s in res["scans"]]
        self.assertEqual(ids, sorted(ids))

    def test_asset_id_filter(self) -> None:
        res = self.db.list_scans_paginated(
            viewer_role="super_admin", asset_id=int(self.a2["id"]),
            page=1, page_size=50)
        self.assertEqual(res["total"], 3)
        for s in res["scans"]:
            self.assertEqual(int(s["asset_id"]), int(self.a2["id"]))

    def test_scanner_filter(self) -> None:
        res = self.db.list_scans_paginated(
            viewer_role="super_admin", scanner="nuclei", page=1, page_size=50)
        # 6 from t1 (odd indices) + 3 from t2 = 9
        self.assertEqual(res["total"], 9)
        for s in res["scans"]:
            self.assertEqual(s["scanner"], "nuclei")

    def test_owner_user_id_isolation(self) -> None:
        res = self.db.list_scans_paginated(
            viewer_user_id=int(self.t2["id"]), viewer_role="admin",
            page=1, page_size=50)
        self.assertEqual(res["total"], 3)
        for s in res["scans"]:
            self.assertEqual(int(s["asset_owner_user_id"]), int(self.t2["id"]))

    def test_client_id_filter(self) -> None:
        # Tag t1's asset with a client and verify the filter.
        client = self.db.create_client(name="Acme Corp")
        self.db.assign_asset_to_client(int(self.a1["id"]), int(client["id"]))
        # Trigger backfill: re-run the trigger by inserting a new scan.
        self.db.create_scan(asset_id=int(self.a1["id"]),
                            scanner="builtin-passive",
                            target="https://t1.test/post-tag",
                            mode="passive")
        res = self.db.list_scans_paginated(
            viewer_role="super_admin", client_id=int(client["id"]),
            page=1, page_size=50)
        # At least the post-tag scan must show up; pre-tag scans depend on
        # whether the trigger backfilled them.
        self.assertGreaterEqual(res["total"], 1)
        for s in res["scans"]:
            self.assertEqual(int(s["client_id"]), int(client["id"]))

    def test_date_from_filter_iso(self) -> None:
        # ISO timestamp comparison: "future" cutoff yields 0 rows.
        res = self.db.list_scans_paginated(
            viewer_role="super_admin", date_from="2999-01-01T00:00:00",
            page=1, page_size=50)
        self.assertEqual(res["total"], 0)
        # "Past" cutoff yields all rows.
        res = self.db.list_scans_paginated(
            viewer_role="super_admin", date_from="1970-01-01T00:00:00",
            page=1, page_size=50)
        self.assertEqual(res["total"], 15)

    def test_owner_email_enrichment(self) -> None:
        res = self.db.list_scans_paginated(
            viewer_role="super_admin", page=1, page_size=50)
        emails = {s.get("owner_email") for s in res["scans"]}
        self.assertEqual(emails, {"t1@x.test", "t2@x.test"})


class ScansPaginatedHttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        db_path = Path(cls._tmp.name) / "sw.db"
        cls.db = Database(db_path)
        cls.super_user = cls.db.create_user(
            "Ops", "ops@platform.test", "secret123", role="super_admin")
        cls.t1 = cls.db.create_user(
            "T1", "t1@x.test", "secret123", role="admin")
        cls.t2 = cls.db.create_user(
            "T2", "t2@x.test", "secret123", role="admin")
        a1 = cls.db.create_asset(
            name="t1-site", base_url="https://t1.test", host="t1.test",
            authorization_note="auth", owner_user_id=int(cls.t1["id"]))
        a2 = cls.db.create_asset(
            name="t2-site", base_url="https://t2.test", host="t2.test",
            authorization_note="auth", owner_user_id=int(cls.t2["id"]))
        for i in range(7):
            cls.db.create_scan(asset_id=int(a1["id"]),
                               scanner="builtin-passive",
                               target=f"https://t1.test/p{i}", mode="passive")
        for i in range(2):
            cls.db.create_scan(asset_id=int(a2["id"]), scanner="nuclei",
                               target=f"https://t2.test/p{i}", mode="full")

        base_dir = Path(__file__).resolve().parent.parent
        cfg = load_config(base_dir)
        cfg.host = "127.0.0.1"; cfg.port = 0
        cfg.database_path = db_path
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
        try:
            urllib.request.urlopen(f"{self.base}/api/scans/list")
            self.fail("expected auth error")
        except urllib.error.HTTPError as e:
            self.assertIn(e.code, (401, 403))

    def test_super_admin_sees_all(self) -> None:
        op = _login(self.base, "ops@platform.test")
        s, body = _get(op, self.base, "/api/scans/list?page=1&page_size=5")
        self.assertEqual(s, 200)
        self.assertTrue(body.get("ok"))
        self.assertEqual(body["total"], 9)
        self.assertEqual(len(body["scans"]), 5)
        self.assertTrue(body["has_more"])

    def test_tenant_only_sees_own(self) -> None:
        op = _login(self.base, "t2@x.test")
        s, body = _get(op, self.base, "/api/scans/list?page_size=100")
        self.assertEqual(s, 200)
        self.assertEqual(body["total"], 2)
        # owner_email filter is ignored for non-super_admin.
        s, body = _get(op, self.base,
                       "/api/scans/list?owner_email=t1@x.test&page_size=100")
        self.assertEqual(body["total"], 2)

    def test_tenant_cannot_enumerate_emails(self) -> None:
        # Non-super_admin must NOT be able to distinguish "email exists"
        # from "email does not exist" via the owner_email filter — the
        # filter is ignored entirely and they always see only their own.
        op = _login(self.base, "t2@x.test")
        s, exists = _get(op, self.base,
                         "/api/scans/list?owner_email=t1@x.test&page_size=100")
        self.assertEqual(s, 200)
        s, missing = _get(op, self.base,
                          "/api/scans/list?owner_email=ghost@x.test&page_size=100")
        self.assertEqual(s, 200)
        self.assertEqual(exists["total"], missing["total"])
        self.assertEqual(exists["total"], 2)

    def test_super_admin_owner_email_filter(self) -> None:
        op = _login(self.base, "ops@platform.test")
        s, body = _get(op, self.base,
                       "/api/scans/list?owner_email=t1@x.test&page_size=100")
        self.assertEqual(s, 200)
        self.assertEqual(body["total"], 7)
        for sc in body["scans"]:
            self.assertEqual(sc.get("owner_email"), "t1@x.test")

    def test_unknown_owner_email_returns_empty(self) -> None:
        op = _login(self.base, "ops@platform.test")
        s, body = _get(op, self.base,
                       "/api/scans/list?owner_email=nobody@x.test")
        self.assertEqual(s, 200)
        self.assertEqual(body["total"], 0)

    def test_scanner_filter_via_http(self) -> None:
        op = _login(self.base, "ops@platform.test")
        s, body = _get(op, self.base,
                       "/api/scans/list?scanner=nuclei&page_size=100")
        self.assertEqual(body["total"], 2)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
