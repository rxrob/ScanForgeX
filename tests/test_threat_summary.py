"""Unit tests for sitewatch.threat_summary (Tier 5 compression layer).

Run from repo root:
    PYTHONPATH=. python3 tests/test_threat_summary.py
"""
from __future__ import annotations

from sitewatch.threat_summary import (
    generate_threat_verdict,
    primary_metric,
    impact_line,
    primary_action,
    build_threat_summary,
)

PASS = 0
FAIL = 0


def check(label, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  [PASS] {label}")
    else:
        FAIL += 1
        print(f"  [FAIL] {label}  {detail}")


def es(top=None, label_counts=None, open_findings=0, chains_active=0,
       plan_steps=None):
    return {
        "asset_id": 1, "asset_name": "X",
        "top_risks": top or [],
        "summary_counts": {
            "open_findings": open_findings,
            "label_counts": label_counts or {},
            "chains_active": chains_active,
            "regressed_count": 0,
            "narrated_findings": len(top or []),
        },
        "_plan": {"fix_plan_steps": plan_steps or []},
    }


def risk(label, sev="high", chains=None,
         what="In plain terms: the front door to user accounts is weaker than it should be."):
    return {
        "finding_id": 1, "title": "X", "severity": sev,
        "priority_label": label, "priority_score": 100,
        "risk_classification": "Active Risk", "exploit_difficulty": "MEDIUM",
        "chain_keys": chains or [],
        "narrative": {"what_it_means": what,
                      "if_ignored": "y", "likely_attack_path": "z"},
    }


# ---------------------------------------------------------------------------
print("\ntest_verdict_no_findings_returns_healthy")
v = generate_threat_verdict(es())
check("empty asset → 'No active attack paths detected'",
      v == "No active attack paths detected", f"got {v!r}")

print("\ntest_verdict_regression_chain_takes_priority")
# Even though ATO chains rank acutely, regression is checked FIRST because
# the operational message ("it came back") matters most.
v = generate_threat_verdict(es(top=[risk("Immediate", chains=["regression_chain",
                                                              "compounded_identity_exposure"])],
                                chains_active=2, open_findings=10))
check("regression_chain wins → 'Previously fixed vulnerabilities have re-opened'",
      v == "Previously fixed vulnerabilities have re-opened", f"got {v!r}")

print("\ntest_verdict_account_takeover_chains")
for k in ("auth_surface_unprotected", "compounded_identity_exposure",
          "credential_interception"):
    v = generate_threat_verdict(es(top=[risk("High", chains=[k])],
                                    chains_active=1, open_findings=1))
    check(f"chain {k} → ATO verdict",
          v == "System exposed to account takeover risk", f"got {v!r}")

print("\ntest_verdict_data_exposure_chain")
v = generate_threat_verdict(es(top=[risk("High", chains=["sensitive_endpoint_exposed"])],
                                chains_active=1, open_findings=1))
check("sensitive_endpoint_exposed → data-exposure verdict",
      v == "Active data exposure paths detected", f"got {v!r}")

print("\ntest_verdict_no_chain_falls_back_to_severity")
v = generate_threat_verdict(es(top=[risk("Immediate", sev="critical")],
                                chains_active=0, open_findings=1,
                                label_counts={"Immediate": 1}))
check("no chain + critical sev → critical verdict",
      "Critical" in v, f"got {v!r}")

v = generate_threat_verdict(es(top=[risk("Immediate", sev="high")],
                                chains_active=0, open_findings=1))
check("no chain + Immediate label → immediate verdict",
      "Immediate" in v, f"got {v!r}")


# ---------------------------------------------------------------------------
print("\ntest_primary_metric_prefers_immediate")
m = primary_metric(es(label_counts={"Immediate": 3, "High": 5}, open_findings=20))
check("Immediate present → uses Immediate count",
      m == {"value": 3, "label": "IMMEDIATE ISSUES"}, f"got {m}")

print("\ntest_primary_metric_singular_pluralization")
m = primary_metric(es(label_counts={"Immediate": 1}, open_findings=1))
check("singular Immediate label",
      m["label"] == "IMMEDIATE ISSUE", f"got {m}")

print("\ntest_primary_metric_falls_back_to_high_then_total")
m = primary_metric(es(label_counts={"Immediate": 0, "High": 7}, open_findings=20))
check("no Immediate → uses High",
      m == {"value": 7, "label": "HIGH-PRIORITY ISSUES"}, f"got {m}")

m = primary_metric(es(label_counts={"Immediate": 0, "High": 0, "Low": 4}, open_findings=4))
check("no Immediate/High → uses total open",
      m == {"value": 4, "label": "OPEN FINDINGS"}, f"got {m}")

m = primary_metric(es(open_findings=0))
check("zero findings → 0 OPEN FINDINGS",
      m == {"value": 0, "label": "OPEN FINDINGS"}, f"got {m}")


# ---------------------------------------------------------------------------
print("\ntest_impact_line_strips_lead_and_takes_first_clause")
line = impact_line(es(top=[risk("High",
    what="In plain terms: the front door to user accounts is weaker than it should be "
         "and information that should stay private is reachable from the public internet.")]))
check("lead 'In plain terms:' stripped",
      not line.startswith("In plain terms"), f"got {line!r}")
check("only first clause kept (before ' and ')",
      "information that should stay private" not in line, f"got {line!r}")
check("ends with period and starts uppercase",
      line.endswith(".") and line[0].isupper(), f"got {line!r}")
check("under ~25 words",
      len(line.split()) <= 25, f"got {len(line.split())} words: {line!r}")

print("\ntest_impact_line_empty_when_no_top_risks")
line = impact_line(es())
check("empty asset → healthy line",
      "healthy" in line.lower(), f"got {line!r}")


# ---------------------------------------------------------------------------
print("\ntest_primary_action_maps_every_group_key")
expected = {
    "regressed":        "Restore previously-fixed protections",
    "identity_exposed": "Fix identity vulnerabilities",
    "sensitive_leak":   "Patch exposed endpoints",
    "chain_critical":   "Break critical attack chains",
    "other_critical":   "Resolve critical findings",
    "medium":           "Address medium-severity hardening",
    "low":              "Complete low-severity hardening",
}
for gk, want in expected.items():
    got = primary_action({"fix_plan_steps": [{"group_key": gk}]})
    check(f"group_key {gk!r} → {want!r}",
          got == want, f"got {got!r}")

print("\ntest_primary_action_no_steps_returns_keep_monitoring")
got = primary_action({})
check("no steps → 'Keep monitoring'", got == "Keep monitoring", f"got {got!r}")


# ---------------------------------------------------------------------------
# Full build_threat_summary with stubbed executive summary.
print("\ntest_build_threat_summary_full_flow")

class _StubDB:
    pass

# Patch build_executive_summary to avoid touching DB.
from sitewatch import executive_summary as _real_es
from sitewatch import threat_summary as _ts
_orig = _real_es.build_executive_summary

stub_payload = es(
    top=[risk("Immediate", sev="medium",
              chains=["regression_chain", "compounded_identity_exposure"])],
    label_counts={"Immediate": 2, "High": 45, "Medium": 1, "Low": 137},
    open_findings=185, chains_active=2,
    plan_steps=[{"group_key": "regressed", "title": "Stop the bleeding",
                 "rationale": "...", "finding_count": 2}],
)
_real_es.build_executive_summary = lambda db, asset_id=None, now_ts=None: stub_payload
try:
    out = _ts.build_threat_summary(_StubDB(), 1)
finally:
    _real_es.build_executive_summary = _orig

check("verdict reflects regression chain",
      out["verdict"] == "Previously fixed vulnerabilities have re-opened",
      f"got {out['verdict']!r}")
check("primary_metric reflects 2 Immediate",
      out["primary_metric"] == {"value": 2, "label": "IMMEDIATE ISSUES"},
      f"got {out['primary_metric']}")
check("impact_line is condensed (≤ 25 words)",
      len(out["impact_line"].split()) <= 25, f"got {out['impact_line']!r}")
check("primary_action mapped from regressed group",
      out["primary_action"] == "Restore previously-fixed protections",
      f"got {out['primary_action']!r}")
check("output has exactly 4 user-facing fields (+ asset_id, asset_name)",
      set(out.keys()) == {"asset_id", "asset_name", "verdict",
                          "primary_metric", "impact_line", "primary_action"},
      f"got {sorted(out.keys())}")


print("\ntest_build_threat_summary_healthy_asset")
healthy = es(open_findings=0, chains_active=0)
_real_es.build_executive_summary = lambda db, asset_id=None, now_ts=None: healthy
try:
    out = _ts.build_threat_summary(_StubDB(), 1)
finally:
    _real_es.build_executive_summary = _orig
check("healthy → 'No active attack paths detected'",
      out["verdict"] == "No active attack paths detected", f"got {out['verdict']!r}")
check("healthy primary_action → 'Keep monitoring'",
      out["primary_action"] == "Keep monitoring", f"got {out['primary_action']!r}")
check("healthy impact_line → friendly message",
      "healthy" in out["impact_line"].lower(), f"got {out['impact_line']!r}")


# ---------------------------------------------------------------------------
print("\n" + "=" * 64)
print(f"OVERALL: {PASS} pass / {FAIL} fail")
print("=" * 64)
import sys
sys.exit(0 if FAIL == 0 else 1)
