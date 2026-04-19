"""Unit tests for the attack-chain synthesis layer.

Every test calls ``synthesize`` directly with synthetic input — no DB, no
HTTP — so the layer is verified independent of integration plumbing.
Run with: python tests/test_attack_chains.py
"""
from __future__ import annotations

import sys

from sitewatch.attack_chains import synthesize


def _f(fid, sev, category, status="open", title="Some finding", rule_id="r"):
    return {"id": fid, "severity": sev, "category": category,
            "remediation_status": status, "title": title, "rule_id": rule_id}


def _ep(url, *flags):
    return {"url": url, "risk_flags": list(flags)}


def _surface(*endpoints):
    return {"endpoints": list(endpoints)}


# ---------------------------------------------------------------------------
PASSED = 0
FAILED = 0


def case(label: str, ok: bool, detail: str = "") -> None:
    global PASSED, FAILED
    if ok: PASSED += 1
    else:  FAILED += 1
    mark = "PASS" if ok else "FAIL"
    suffix = f" — {detail}" if detail and not ok else ""
    print(f"  [{mark}] {label}{suffix}")


# ---------------------------------------------------------------------------
def test_no_findings_no_surface_returns_empty():
    chains = synthesize(asset=None, findings=[], attack_surface=_surface())
    case("empty input → no chains", chains == [], f"got {chains}")


def test_auth_surface_without_protection_fires():
    asset = {"protection_enabled": False, "threat_blocking_active": False}
    surface = _surface(_ep("https://x/login"), _ep("https://x/admin"))
    chains = synthesize(asset, [], surface)
    keys = [c["key"] for c in chains]
    case("auth_surface_unprotected emits", "auth_surface_unprotected" in keys)
    chain = next(c for c in chains if c["key"] == "auth_surface_unprotected")
    case("auth_surface — severity critical (≥2 endpoints, no protection)",
         chain["severity"] == "critical", f"got {chain['severity']}")
    case("auth_surface — fix_order populated", len(chain["fix_order"]) >= 2)
    case("auth_surface — endpoint evidence captured",
         "https://x/login" in chain["evidence"]["endpoint_urls"])


def test_active_blocking_suppresses_auth_chain():
    asset = {"protection_enabled": True, "threat_blocking_active": True}
    surface = _surface(_ep("https://x/login"))
    chains = synthesize(asset, [], surface)
    case("active blocking suppresses auth chain",
         not any(c["key"] == "auth_surface_unprotected" for c in chains))


def test_regression_chain_only_with_other_signal():
    findings = [_f(1, "high", "auth", status="regressed")]
    # No other identity finding, no auth endpoint → no chain
    case("regression alone (no other signal) → no chain",
         not synthesize(None, findings, _surface()))
    # With an auth endpoint → chain emits, severity critical (regressed=identity)
    chains = synthesize(None, findings, _surface(_ep("https://x/login")))
    chain = next(c for c in chains if c["key"] == "regression_chain")
    case("regression + auth endpoint → chain emits", chain is not None)
    case("regressed identity finding → severity critical",
         chain["severity"] == "critical", f"got {chain['severity']}")


def test_compounded_identity_requires_two_mediums():
    findings_one = [_f(1, "medium", "auth")]
    case("1 medium identity finding → no compounded chain",
         not any(c["key"] == "compounded_identity_exposure"
                 for c in synthesize(None, findings_one, _surface())))
    findings_three = [_f(1, "medium", "auth"),
                      _f(2, "medium", "session"),
                      _f(3, "medium", "cookies")]
    chains = synthesize(None, findings_three, _surface())
    chain = next((c for c in chains if c["key"] == "compounded_identity_exposure"), None)
    case("3 medium identity findings → compounded chain emits", chain is not None)
    case("3 mediums → severity high",
         chain and chain["severity"] == "high",
         f"got {chain and chain['severity']}")


def test_sensitive_endpoint_chain():
    surface = _surface(_ep("https://x/.env"), _ep("https://x/backup"))
    chains = synthesize(None, [], surface)
    chain = next((c for c in chains if c["key"] == "sensitive_endpoint_exposed"), None)
    case("sensitive endpoint chain emits", chain is not None)
    case("sensitive endpoint chain severity = critical",
         chain and chain["severity"] == "critical")
    case("evidence includes the .env URL",
         chain and "https://x/.env" in chain["evidence"]["endpoint_urls"])


def test_credential_interception_requires_both():
    # HTTP only → no chain
    surface_http = _surface(_ep("http://x/login", "unencrypted"))
    case("HTTP endpoint alone → no credential interception chain",
         not any(c["key"] == "credential_interception"
                 for c in synthesize(None, [], surface_http)))
    # Identity finding only → no chain (no plaintext)
    case("identity finding alone → no credential interception chain",
         not any(c["key"] == "credential_interception"
                 for c in synthesize(None, [_f(1, "medium", "session")], _surface())))
    # Both → emits
    chains = synthesize(None, [_f(1, "medium", "session")], surface_http)
    case("HTTP + identity finding → credential interception fires",
         any(c["key"] == "credential_interception" for c in chains))


def test_chains_sorted_by_severity_then_confidence():
    asset = {"protection_enabled": False, "threat_blocking_active": False}
    surface = _surface(_ep("https://x/.env"),
                       _ep("https://x/login"),
                       _ep("https://x/admin"))
    findings = [_f(1, "medium", "auth"),
                _f(2, "medium", "session"),
                _f(3, "high", "auth", status="regressed")]
    chains = synthesize(asset, findings, surface)
    sevs = [c["severity"] for c in chains]
    case("chains sorted by severity (critical/high before medium)",
         sevs == sorted(sevs, key=lambda s: -{"critical": 4, "high": 3,
                                              "medium": 2, "low": 1}[s]),
         f"got {sevs}")


def test_chain_payload_redacted_no_pii():
    """Chain payloads must not leak raw evidence blobs, IPs, or scanner names."""
    findings = [_f(1, "high", "auth", status="regressed",
                   title="SQLi at https://internal-host/admin?u=admin'-- sqlmap evidence")]
    chains = synthesize(None, findings, _surface(_ep("https://x/login")))
    # The fix_order ref should carry only id/title/sev/rule_id — never raw evidence/url
    for c in chains:
        for step in c["fix_order"]:
            ref = step.get("ref", {})
            case(f"{c['key']} step{step['step']} ref has no 'evidence' key",
                 "evidence" not in ref)
            case(f"{c['key']} step{step['step']} ref has no 'url' key",
                 "url" not in ref)


# ---------------------------------------------------------------------------
def main():
    print("=" * 64)
    print("attack-chain synthesis tests")
    print("=" * 64)
    for fn in (test_no_findings_no_surface_returns_empty,
               test_auth_surface_without_protection_fires,
               test_active_blocking_suppresses_auth_chain,
               test_regression_chain_only_with_other_signal,
               test_compounded_identity_requires_two_mediums,
               test_sensitive_endpoint_chain,
               test_credential_interception_requires_both,
               test_chains_sorted_by_severity_then_confidence,
               test_chain_payload_redacted_no_pii):
        print(f"\n{fn.__name__}")
        fn()
    print("\n" + "=" * 64)
    print(f"OVERALL: {PASSED} pass / {FAILED} fail")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
