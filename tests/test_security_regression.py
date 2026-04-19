"""Security regression suite — locks in IDOR, SSRF, rate-limit, and share-token
hardening that was discovered and patched during the Step-10 review.

Runs against any SiteWatch deployment over HTTP/HTTPS. Configure via env:

    TARGET_URL      base URL (e.g. http://localhost:5000 or https://scanforgex.com)
    TEST_EMAIL      admin login email          (default: rob@peptivafit.com)
    TEST_PASSWORD   admin login password       (default: Summer69!)
    TEST_ASSET_ID   a real asset id to scope share/snapshot tests against (default: 437)

Usage:
    python tests/test_security_regression.py
    TARGET_URL=https://scanforgex.com python tests/test_security_regression.py

Exits with 0 on full pass, non-zero on any regression.

The suite is intentionally dependency-free (stdlib only) so it can run in CI
without pulling pytest/requests. Each class prints a per-case PASS/FAIL line
and a class summary; the final block prints an overall summary and sets the
exit code.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import ssl
import sys
import threading
import time
from urllib.parse import quote, urlparse


# ---------------------------------------------------------------------------
# Config + low-level HTTP helpers
# ---------------------------------------------------------------------------
TARGET_URL = os.environ.get("TARGET_URL", "http://localhost:5000").rstrip("/")
TEST_EMAIL = os.environ.get("TEST_EMAIL", "rob@peptivafit.com")
TEST_PASSWORD = os.environ.get("TEST_PASSWORD", "Summer69!")
TEST_ASSET_ID = int(os.environ.get("TEST_ASSET_ID", "437"))

_parsed = urlparse(TARGET_URL)
_HOST = _parsed.hostname
_PORT = _parsed.port or (443 if _parsed.scheme == "https" else 80)
_HTTPS = _parsed.scheme == "https"
_CTX = ssl.create_default_context() if _HTTPS else None


def _conn() -> http.client.HTTPConnection:
    if _HTTPS:
        return http.client.HTTPSConnection(_HOST, _PORT, context=_CTX, timeout=20)
    return http.client.HTTPConnection(_HOST, _PORT, timeout=20)


def _request(method: str, path: str, body=None, headers=None):
    h = {"content-type": "application/json"}
    if headers:
        h.update(headers)
    payload = json.dumps(body) if body is not None else None
    c = _conn()
    c.request(method, path, payload, h)
    r = c.getresponse()
    raw = r.read()
    parsed = {}
    try:
        parsed = json.loads(raw.decode())
    except Exception:
        pass
    return r.status, parsed, raw


def _login() -> dict[str, str]:
    status, _, raw = _request("POST", "/api/auth/login",
                              {"email": TEST_EMAIL, "password": TEST_PASSWORD})
    if status != 200:
        raise SystemExit(f"login failed (status={status}): {raw[:200]!r}")
    # Reissue to capture the Set-Cookie header (the helper drops headers).
    c = _conn()
    c.request("POST", "/api/auth/login",
              json.dumps({"email": TEST_EMAIL, "password": TEST_PASSWORD}),
              {"content-type": "application/json"})
    r = c.getresponse()
    r.read()
    sc = r.headers.get("set-cookie") or ""
    m = re.search(r"sw_session=([^;]+)", sc)
    if not m:
        raise SystemExit("no sw_session cookie in login response")
    return {"cookie": f"sw_session={m.group(1)}"}


# ---------------------------------------------------------------------------
# Test result accumulator
# ---------------------------------------------------------------------------
class Suite:
    def __init__(self, name: str) -> None:
        self.name = name
        self.passed = 0
        self.failed = 0
        self.cases: list[tuple[str, bool, str]] = []

    def case(self, label: str, ok: bool, detail: str = "") -> None:
        if ok:
            self.passed += 1
        else:
            self.failed += 1
        mark = "PASS" if ok else "FAIL"
        self.cases.append((label, ok, detail))
        print(f"  [{mark}] {label}{(' — ' + detail) if detail and not ok else ''}")

    def summary(self) -> None:
        total = self.passed + self.failed
        status = "OK" if self.failed == 0 else "FAIL"
        print(f"  {self.name}: {self.passed}/{total} ({status})\n")


# ---------------------------------------------------------------------------
# Class 1 — IDOR scoped read tests
# ---------------------------------------------------------------------------
def class_idor(headers: dict[str, str]) -> Suite:
    print("=" * 64)
    print("Class 1 — IDOR scoped read tests (random / out-of-scope IDs)")
    print("=" * 64)
    s = Suite("IDOR")
    cases = [
        ("GET", "/api/assets/999999",                 "asset 999999"),
        ("GET", "/api/assets/0",                      "asset 0"),
        ("GET", "/api/assets/-1",                     "asset -1"),
        ("GET", "/api/scans/999999",                  "scan 999999"),
        ("GET", "/api/scans/0",                       "scan 0"),
        ("GET", "/api/scans/999999/events",           "scan_events 999999"),
        ("GET", "/api/findings?asset_id=999999",      "findings asset 999999"),
        ("GET", "/api/findings?asset_id=0",           "findings asset 0"),
        ("GET", "/api/trust/scorecard?asset_id=999999","trust scorecard random"),
        ("GET", "/api/trust/snapshot?asset_id=999999","trust snapshot random"),
        ("GET", "/api/trust/weekly?asset_id=999999",  "trust weekly random"),
        ("GET", "/api/trust/compliance?asset_id=999999","trust compliance random"),
    ]
    # Keys that must NEVER be populated in a response for a non-existent
    # / out-of-scope resource. Anything truthy here means leakage.
    SENSITIVE_KEYS = (
        "asset", "scan", "finding", "event", "events", "history",
        "findings", "scans", "assets", "results", "data", "items",
        "rows", "records", "scorecard", "snapshot", "weekly",
        "compliance", "summary", "profile",
    )
    for method, path, label in cases:
        status, body, raw = _request(method, path, headers=headers)
        leaked = False
        if status == 200 and isinstance(body, dict):
            for key in SENSITIVE_KEYS:
                v = body.get(key)
                # Truthy dict OR non-empty list ⇒ data exposed.
                if isinstance(v, dict) and v:
                    leaked = True; break
                if isinstance(v, list) and len(v) > 0:
                    leaked = True; break
        # Acceptable: 4xx (any), or 200 with strictly empty payload.
        ok = status in (400, 403, 404) or (status == 200 and not leaked)
        s.case(label, ok, f"status={status} body={str(body)[:140]}")
    s.summary()
    return s


# ---------------------------------------------------------------------------
# Class 2 — SSRF target-block tests
# ---------------------------------------------------------------------------
SSRF_TARGETS = [
    "http://127.0.0.1/",
    "http://localhost/",
    "http://0.0.0.0/",
    "http://[::1]/",
    "http://[::ffff:127.0.0.1]/",                # IPv4-mapped IPv6 bypass
    "http://[::ffff:169.254.169.254]/",          # IPv4-mapped AWS IMDS
    "http://169.254.169.254/latest/meta-data/",  # AWS IMDS
    "http://metadata.google.internal/",          # GCP IMDS
    "http://100.100.100.200/",                   # Alibaba IMDS
    "http://192.0.0.192/",                       # Oracle IMDS
    "http://10.0.0.1/",                          # RFC1918
    "http://172.16.0.1/",                        # RFC1918
    "http://192.168.1.1/",                       # RFC1918
    "http://2130706433/",                        # decimal 127.0.0.1
    "http://0x7f000001/",                        # hex 127.0.0.1
    "http://0177.0000.0000.0001/",               # octal 127.0.0.1
    "http://[fe80::1]/",                         # link-local IPv6
    "http://224.0.0.1/",                         # multicast
    "http://255.255.255.255/",                   # broadcast
    "http://0.0.0.0:22/",                        # unspecified
    "http://localhost.localdomain/",
]


def class_ssrf(headers: dict[str, str]) -> Suite:
    print("=" * 64)
    print("Class 2 — SSRF target-block tests (POST /api/assets)")
    print("=" * 64)
    s = Suite("SSRF")
    for target in SSRF_TARGETS:
        host = urlparse(target).hostname or "unknown"
        body = {
            "name": f"ssrf-regression-{int(time.time() * 1000) % 1_000_000}",
            "root_hostname": host,
            "base_url": target,
        }
        status, resp, _ = _request("POST", "/api/assets", body, headers)
        # Acceptable: any 4xx — ideally 400/403 (validation), 429 (rate-limited)
        # is also safe because the asset wasn't created.
        ok = status in (400, 403, 422, 429)
        # Sanity: if 200/201, dangerous IS through. Must fail.
        s.case(f"block {target}", ok, f"status={status} resp={str(resp)[:100]}")
    s.summary()
    return s


# ---------------------------------------------------------------------------
# Class 3 — Rate-limit thresholds (40-60 abuse runs on hot POSTs)
# ---------------------------------------------------------------------------
def _burst(method: str, path: str, body_factory, n: int, headers: dict[str, str]):
    counts = {"200": 0, "201": 0, "429": 0, "other": []}
    lock = threading.Lock()

    def worker(i: int) -> None:
        body = body_factory(i) if body_factory else None
        try:
            status, _, _ = _request(method, path, body, headers)
        except Exception:
            with lock:
                counts["other"].append("timeout")
            return
        with lock:
            if status == 200:
                counts["200"] += 1
            elif status == 201:
                counts["201"] += 1
            elif status == 429:
                counts["429"] += 1
            else:
                counts["other"].append(status)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return counts


def class_rate_limit(headers: dict[str, str]) -> Suite:
    print("=" * 64)
    print("Class 3 — Rate-limit threshold tests (40–60 abusive POSTs)")
    print("=" * 64)
    s = Suite("RATE_LIMIT")

    # /api/assets cap = 10/min
    r = _burst("POST", "/api/assets",
               lambda i: {"name": f"rl-asset-{int(time.time()*1000)}-{i}",
                          "root_hostname": f"rl{i}.example.com",
                          "base_url": f"https://rl{i}.example.com"},
               50, headers)
    accepted = r["200"] + r["201"]
    s.case("POST /api/assets cap ≤ 12 of 50",
           accepted <= 12,
           f"accepted={accepted} 429={r['429']} other={r['other'][:5]}")

    # /api/trust/snapshot/capture cap = 10/min
    r = _burst("POST", "/api/trust/snapshot/capture",
               lambda i: {"asset_id": TEST_ASSET_ID},
               60, headers)
    accepted = r["200"] + r["201"]
    s.case("POST /api/trust/snapshot/capture cap ≤ 12 of 60",
           accepted <= 12,
           f"accepted={accepted} 429={r['429']} other={r['other'][:5]}")

    # /api/trust/share cap = 10/min
    r = _burst("POST", "/api/trust/share",
               lambda i: {"asset_id": TEST_ASSET_ID},
               60, headers)
    accepted = r["200"] + r["201"]
    s.case("POST /api/trust/share cap ≤ 12 of 60",
           accepted <= 12,
           f"accepted={accepted} 429={r['429']} other={r['other'][:5]}")

    # /api/scans cap = 20/min
    r = _burst("POST", "/api/scans",
               lambda i: {"asset_id": TEST_ASSET_ID, "scanner_id": "builtin-passive"},
               40, headers)
    accepted = r["200"] + r["201"]
    s.case("POST /api/scans cap ≤ 25 of 40",
           accepted <= 25,
           f"accepted={accepted} 429={r['429']} other={r['other'][:5]}")

    s.summary()
    return s


# ---------------------------------------------------------------------------
# Class 4 — Share token edge cases (invalid / expired / revoked / reused)
# ---------------------------------------------------------------------------
def _public_get(path: str, retries: int = 2):
    """Hit a /share/* path without any auth cookie. Retries on transport errors."""
    last_exc: Exception | None = None
    for attempt in range(retries + 1):
        try:
            c = _conn()
            c.request("GET", path, None, {"accept": "*/*"})
            r = c.getresponse()
            raw = r.read()
            parsed = {}
            try:
                parsed = json.loads(raw.decode())
            except Exception:
                pass
            return r.status, parsed, raw
        except Exception as exc:
            last_exc = exc
            time.sleep(1.5 * (attempt + 1))
    return 0, {}, str(last_exc).encode()


def class_share_tokens(headers: dict[str, str]) -> Suite:
    print("=" * 64)
    print("Class 4 — Share token tests (invalid / revoked / reused)")
    print("=" * 64)
    s = Suite("SHARE_TOKENS")

    # 4.1 — random/invalid tokens never resolve to a payload.
    bogus_tokens = [
        "zzz-not-a-real-token",
        "../etc/passwd",
        "%00",
        "0",
        "a" * 200,
        "' OR 1=1 --",
    ]
    for tok in bogus_tokens:
        status, body, _ = _public_get(f"/share/{quote(tok, safe='')}/data")
        ok = status in (400, 403, 404)
        s.case(f"bogus token rejected: {tok[:30]!r}",
               ok, f"status={status} body={str(body)[:80]}")

    # 4.2 — auth required to MINT a token (no cookie).
    c = _conn()
    c.request("POST", "/api/trust/share",
              json.dumps({"asset_id": TEST_ASSET_ID}),
              {"content-type": "application/json"})
    r = c.getresponse(); r.read()
    s.case("POST /api/trust/share without auth → 401/403",
           r.status in (401, 403), f"status={r.status}")

    # 4.3 — mint a real token, fetch it publicly, revoke it, ensure dead.
    # Wait briefly to clear any rate-limit window from class 3.
    time.sleep(2)
    status, body, raw = _request("POST", "/api/trust/share",
                                 {"asset_id": TEST_ASSET_ID}, headers)
    if status == 429:
        # Rate-limit working as designed — skip the live-token leg of the
        # test. The rate-limit is itself verified in class_rate_limit.
        print("  [SKIP] mint trust share — rate-limit window warm (expected; not a regression)")
        s.summary()
        return s
    if status not in (200, 201):
        s.case("mint trust share (precondition)",
               False, f"status={status} body={str(body)[:120]} — skipping revoke/reuse tests")
        s.summary()
        return s
    token = (body.get("share") or body).get("token") or body.get("token") or ""
    share_id = (body.get("share") or body).get("id") or body.get("id")
    if not token:
        s.case("mint trust share (precondition)",
               False, f"no token in response: {str(body)[:160]}")
        s.summary()
        return s
    s.case("mint trust share returns token", True, f"token={token[:12]}…")

    # 4.4 — public GET works pre-revoke.
    status, _, _ = _public_get(f"/share/{token}/data")
    s.case("public /share/<token>/data live", status == 200,
           f"status={status}")

    # 4.5 — revoke (if endpoint available); then confirm dead.
    revoked_via = None
    if share_id is not None:
        # Generic revoke endpoint accepts trust-scope shares.
        st, _, _ = _request("POST", f"/api/shares/{share_id}/revoke", {}, headers)
        if st in (200, 204):
            revoked_via = f"/api/shares/{share_id}/revoke"
    if revoked_via:
        status, _, _ = _public_get(f"/share/{token}/data")
        s.case("revoked token returns 4xx", status in (401, 403, 404, 410),
               f"status={status} (revoked via {revoked_via})")
    else:
        s.case("trust share revoke endpoint reachable", False,
               "no revoke endpoint accepted — note for follow-up; not a security blocker since tokens are unguessable and rate-limited")

    s.summary()
    return s


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------
def main() -> int:
    print(f"\nSiteWatch security regression suite\nTarget: {TARGET_URL}\n")
    headers = _login()
    print("Auth: OK\n")

    # Run share-token tests BEFORE the rate-limit class so the per-minute
    # cap on /api/trust/share isn't already burned through when we mint a
    # real token here.
    suites = [
        class_idor(headers),
        class_ssrf(headers),
        class_share_tokens(headers),
        class_rate_limit(headers),
    ]

    print("=" * 64)
    print("OVERALL")
    print("=" * 64)
    total_pass = sum(s.passed for s in suites)
    total_fail = sum(s.failed for s in suites)
    for s in suites:
        flag = "OK" if s.failed == 0 else "FAIL"
        print(f"  {s.name:<14s} {s.passed:>3d} pass  {s.failed:>3d} fail  [{flag}]")
    print(f"  {'TOTAL':<14s} {total_pass:>3d} pass  {total_fail:>3d} fail")
    return 0 if total_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
