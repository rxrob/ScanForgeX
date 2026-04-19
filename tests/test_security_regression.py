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
# Class 5 — Auth / session enforcement
# ---------------------------------------------------------------------------
# Endpoints that MUST require a valid session. Mix of read + write across
# the surface so a single broken auth check shows up regardless of method.
_PROTECTED_ENDPOINTS = [
    ("GET",    "/api/assets",                       None),
    ("GET",    f"/api/assets/{TEST_ASSET_ID}",      None),
    ("GET",    f"/api/scans?asset_id={TEST_ASSET_ID}", None),
    ("GET",    f"/api/findings?asset_id={TEST_ASSET_ID}", None),
    ("GET",    f"/api/trust/scorecard?asset_id={TEST_ASSET_ID}", None),
    ("GET",    f"/api/trust/snapshot?asset_id={TEST_ASSET_ID}",  None),
    ("GET",    "/api/trust/weekly",                 None),
    ("GET",    f"/api/attack-chains?asset_id={TEST_ASSET_ID}",   None),
    ("GET",    f"/api/fix-plan?asset_id={TEST_ASSET_ID}",        None),
    ("GET",    f"/api/executive-summary?asset_id={TEST_ASSET_ID}", None),
    ("GET",    f"/api/threat-summary?asset_id={TEST_ASSET_ID}",     None),
    ("POST",   "/api/trust/snapshot/capture",       {"asset_id": TEST_ASSET_ID}),
    ("POST",   "/api/trust/share",                  {"asset_id": TEST_ASSET_ID}),
    ("POST",   "/api/assets",                       {"name": "x", "root_hostname": "x.example.com"}),
]


def _no_cookie_request(method: str, path: str, body=None):
    """Like ``_request`` but with NO cookie header attached."""
    h = {"content-type": "application/json"}
    payload = json.dumps(body) if body is not None else None
    c = _conn()
    c.request(method, path, payload, h)
    r = c.getresponse()
    raw = r.read()
    return r.status


def class_auth_session(headers: dict[str, str]) -> Suite:
    print("=" * 64)
    print("Class 5 — Auth / session enforcement")
    print("=" * 64)
    s = Suite("AUTH_SESSION")

    # 5.1 — every protected route rejects an anonymous request.
    for method, path, body in _PROTECTED_ENDPOINTS:
        status = _no_cookie_request(method, path, body)
        # 401 is canonical; some surfaces return 403 ("permission denied").
        ok = status in (401, 403)
        s.case(f"anonymous {method} {path[:48]} → 401/403",
               ok, f"status={status}")

    # 5.2 — a tampered/forged cookie is rejected.
    bad = {"cookie": "sw_session=AAAA-not-a-real-token-AAAA"}
    status, _, _ = _request("GET", "/api/assets", headers=bad)
    s.case("forged cookie → 401/403", status in (401, 403), f"status={status}")

    # 5.3 — auth round-trip: who-am-I is authenticated WITH cookie,
    # then unauthenticated AFTER logout.
    status, body, _ = _request("GET", "/api/auth/me", headers=headers)
    me_ok = status == 200 and isinstance(body, dict) and bool(body.get("authenticated"))
    s.case("/api/auth/me with cookie → authenticated=true", me_ok,
           f"status={status} body={str(body)[:120]}")

    # Logout the suite cookie, then verify the SAME cookie no longer works.
    # Then re-login so subsequent classes (rate_limit, etc.) keep working.
    status, _, _ = _request("POST", "/api/auth/logout", body={}, headers=headers)
    s.case("POST /api/auth/logout returns 2xx",
           status in (200, 204), f"status={status}")
    status, body, _ = _request("GET", "/api/auth/me", headers=headers)
    # Some implementations return 401, others 200 with authenticated=false.
    invalidated = (status in (401, 403)) or (
        status == 200 and isinstance(body, dict) and not body.get("authenticated")
    )
    s.case("logout invalidates the session cookie",
           invalidated, f"status={status} body={str(body)[:120]}")

    # WRITE attempt with the dead cookie must fail.
    status, _, _ = _request("POST", "/api/trust/snapshot/capture",
                             body={"asset_id": TEST_ASSET_ID}, headers=headers)
    s.case("write with logged-out cookie → 401/403",
           status in (401, 403), f"status={status}")

    # Re-login and mutate `headers` in-place so subsequent classes
    # (rate_limit) still have a live session.
    fresh = _login()
    headers.clear()
    headers.update(fresh)

    s.summary()
    return s


# ---------------------------------------------------------------------------
# Class 6 — Public payload redaction
# ---------------------------------------------------------------------------
# Patterns that must NEVER appear in a public share payload. Each tuple is
# (label, regex). Regexes are compiled with re.IGNORECASE.
_REDACTION_PATTERNS = [
    ("scanner-name nuclei",       r"\bnuclei\b"),
    ("scanner-name testssl",      r"\btestssl\b"),
    ("scanner-name zap",          r"\bowasp.?zap\b|\bzaproxy\b"),
    ("raw payload field",         r'"raw_payload"|"raw_request"|"raw_response"'),
    ("evidence blob",             r'"evidence"\s*:'),
    ("traceback",                 r"Traceback \(most recent call last\)"),
    # IPv4 octets 0-255; rules out semver/build strings like "2026.04.15.14".
    ("ipv4 literal",              r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"),
    ("internal asset_id",         r'"asset_id"\s*:\s*\d+'),
    ("internal scan_id",          r'"scan_id"\s*:\s*\d+'),
    ("internal user_id",          r'"user_id"\s*:\s*\d+'),
    ("internal finding_id",       r'"finding_id"\s*:\s*\d+'),
    ("session cookie name",       r"\bsw_session=\b"),
    # Real OS-path leak (≥2 path segments after the root, only typical FS chars).
    # Rules out incidental mentions like "/tmp/" or "/var/".
    ("file system path",          r"/(?:home|var|etc|tmp|root|opt|usr|nix)/[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+"),
    ("email address",             r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    ("private RFC1918",           r"\b(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)\d+\.\d+\b"),
]


def class_redaction(headers: dict[str, str]) -> Suite:
    print("=" * 64)
    print("Class 6 — Public payload redaction")
    print("=" * 64)
    s = Suite("REDACTION")

    # 6.1 — mint a fresh share token. If we're rate-limited from a prior
    # class run we can still inspect the *authenticated* /api/trust/snapshot
    # — it returns the same client-safe shape.
    status, body, _ = _request("POST", "/api/trust/share",
                                {"asset_id": TEST_ASSET_ID}, headers)
    token = ""
    share_id = None
    if status in (200, 201):
        token = (body.get("share") or body).get("token") or body.get("token") or ""
        share_id = (body.get("share") or body).get("id") or body.get("id")

    # Always also check the authenticated snapshot endpoint — it's the source
    # of truth for what the share shows.
    status, snap, _ = _request("GET",
                                f"/api/trust/snapshot?asset_id={TEST_ASSET_ID}",
                                headers=headers)
    s.case("/api/trust/snapshot returns 200 (precondition)",
           status == 200, f"status={status}")
    snap_text = json.dumps(snap) if isinstance(snap, dict) else (snap or "")
    if not isinstance(snap_text, str):
        snap_text = str(snap_text)

    targets: list[tuple[str, str]] = [("authenticated /api/trust/snapshot", snap_text)]
    if token:
        # Public, no auth.
        st_data, body_data, raw_data = _public_get(f"/share/{token}/data")
        if st_data == 200:
            targets.append((f"/share/<token>/data", raw_data.decode("utf-8", "replace")))
        st_html, _, raw_html = _public_get(f"/share/{token}")
        if st_html == 200:
            targets.append((f"/share/<token> (HTML)", raw_html.decode("utf-8", "replace")))
    else:
        s.case("share mint (precondition)",
               False, f"status={status} body={str(body)[:120]} — public-surface scan partial")

    # 6.2 — sweep each pattern against each surface.
    for surface_label, blob in targets:
        for label, pattern in _REDACTION_PATTERNS:
            m = re.search(pattern, blob, flags=re.IGNORECASE)
            if not m:
                s.case(f"{surface_label} clean of {label}", True)
                continue
            # An IPv4 literal in the public HTML page is allowed if it's
            # part of the asset's own hostname display (e.g. the asset
            # IS an IP). Same for emails — none should ever leak.
            sample = m.group(0)
            s.case(f"{surface_label} clean of {label}",
                   False, f"matched: {sample!r}")

    if share_id is not None:
        # Cleanup — revoke the test token.
        _request("POST", f"/api/shares/{share_id}/revoke", {}, headers)

    s.summary()
    return s


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------
def main() -> int:
    print(f"\nSiteWatch security regression suite\nTarget: {TARGET_URL}\n")
    headers = _login()
    print("Auth: OK\n")

    # Run order matters:
    # - IDOR + SSRF + redaction first: cheap, no side effects.
    # - share-tokens BEFORE rate-limit so the share-mint cap is fresh.
    # - auth_session relogs in if needed so it can run earlier.
    # - rate-limit LAST because it intentionally exhausts caps.
    suites = [
        class_idor(headers),
        class_ssrf(headers),
        class_redaction(headers),
        class_share_tokens(headers),
        class_auth_session(headers),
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
