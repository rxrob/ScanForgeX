"""Unit tests for sitewatch.threat_summary (Tier 5 compression layer).

Run from repo root:
    PYTHONPATH=. python3 tests/test_threat_summary.py
"""
from __future__ import annotations

from sitewatch.threat_summary import (
    generate_threat_verdict,
    primary_metric,
    impact_line,
    business_impact,
    primary_action,
    build_threat_summary,
)


_TECH_JARGON = ("api", "endpoint", "http", "tls", "ssl", "xss", "csrf",
                "cookie", "header", "session", "scanner", "payload",
                "credential", "exploit", "vulnerability", "vulnerabilities")


def _has_jargon(s):
    low = s.lower()
    return any(w in low.split() or f" {w} " in f" {low} " for w in _TECH_JARGON)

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
v = generate_threat_verdict(es(top=[risk("Immediate", chains=["regression_chain",
                                                              "compounded_identity_exposure"])],
                                chains_active=2, open_findings=10))
check("regression_chain wins → punchy reopened-protections verdict",
      v == "Critical protections have failed and reopened attack paths",
      f"got {v!r}")

print("\ntest_verdict_account_takeover_chains")
for k in ("auth_surface_unprotected", "compounded_identity_exposure",
          "credential_interception"):
    v = generate_threat_verdict(es(top=[risk("High", chains=[k])],
                                    chains_active=1, open_findings=1))
    check(f"chain {k} → 'currently exposed to account takeover'",
          v == "System currently exposed to account takeover", f"got {v!r}")

print("\ntest_verdict_data_exposure_chain")
v = generate_threat_verdict(es(top=[risk("High", chains=["sensitive_endpoint_exposed"])],
                                chains_active=1, open_findings=1))
check("sensitive_endpoint_exposed → unauth attacker verdict",
      v == "Sensitive data is reachable to unauthenticated attackers", f"got {v!r}")

print("\ntest_verdict_no_chain_falls_back_to_severity")
v = generate_threat_verdict(es(top=[risk("Immediate", sev="critical")],
                                chains_active=0, open_findings=1,
                                label_counts={"Immediate": 1}))
check("no chain + critical sev → 'exposed and exploitable'",
      v == "Critical weaknesses are exposed and exploitable", f"got {v!r}")

v = generate_threat_verdict(es(top=[risk("Immediate", sev="high")],
                                chains_active=0, open_findings=1))
check("no chain + Immediate label → 'Immediate-action security gaps detected'",
      v == "Immediate-action security gaps detected", f"got {v!r}")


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
print("\ntest_impact_line_punchy_8_to_12_words_attacker_outcome")
# ATO scenario via what_it_means marker.
line = impact_line(es(top=[risk("High", chains=["compounded_identity_exposure"],
    what="In plain terms: the front door to user or admin accounts is weaker than it should be.")]))
check("ATO scenario → attacker-gain sentence",
      line.startswith("Attackers can hijack"), f"got {line!r}")
check("8–12 words", 8 <= len(line.split()) <= 12,
      f"got {len(line.split())} words: {line!r}")
check("no soft phrases (should/may/could)",
      not any(w in line.lower() for w in (" should ", " may ", " could ")),
      f"got {line!r}")

# Regression+ATO scenario should produce 'regain access' wording.
line = impact_line(es(top=[risk("Immediate",
    chains=["regression_chain", "compounded_identity_exposure"],
    what="In plain terms: the front door to user or admin accounts is weaker than it should be.")]))
check("regression+ATO → 'regain access' phrasing",
      "regain access" in line.lower(), f"got {line!r}")

# Data scenario.
line = impact_line(es(top=[risk("High", chains=["sensitive_endpoint_exposed"],
    what="In plain terms: information that should stay private is reachable from the public internet.")]))
check("data-exposure scenario → 'download private data' phrasing",
      "download private data" in line.lower(), f"got {line!r}")

# Both scenarios.
line = impact_line(es(top=[risk("Immediate", chains=["compounded_identity_exposure",
                                                     "sensitive_endpoint_exposed"],
    what="In plain terms: the front door to user or admin accounts is weaker than it should be "
         "and information that should stay private is reachable from the public internet.")]))
check("ATO+data → combined sentence (no contradiction)",
      "hijack accounts and pull private data" in line.lower(), f"got {line!r}")

# Severity fallback.
line = impact_line(es(top=[risk("Immediate", sev="critical", chains=[],
                                 what="In plain terms: there is a serious unmitigated weakness.")]))
check("critical severity fallback → one-step path phrasing",
      "one-step path" in line.lower(), f"got {line!r}")

print("\ntest_impact_line_empty_when_no_top_risks")
line = impact_line(es())
check("empty asset → 'No active attack paths'",
      "no active attack paths" in line.lower(), f"got {line!r}")


# ---------------------------------------------------------------------------
print("\ntest_business_impact_word_count_and_jargon")
scenarios = [
    ("ATO",      es(top=[risk("High", chains=["compounded_identity_exposure"],
                              what="In plain terms: the front door to user or admin accounts is weaker than it should be.")])),
    ("data",     es(top=[risk("High", chains=["sensitive_endpoint_exposed"],
                              what="In plain terms: information that should stay private is reachable from the public internet.")])),
    ("regress",  es(top=[risk("Immediate", chains=["regression_chain"],
                              what="In plain terms: there is a serious unmitigated weakness.")])),
    ("ATO+data", es(top=[risk("Immediate", chains=["compounded_identity_exposure",
                                                   "sensitive_endpoint_exposed"],
                              what="In plain terms: the front door to user or admin accounts is weaker than it should be "
                                   "and information that should stay private is reachable from the public internet.")])),
    ("ATO+regr", es(top=[risk("Immediate", chains=["regression_chain","compounded_identity_exposure"],
                              what="In plain terms: the front door to user or admin accounts is weaker than it should be.")])),
    ("crit",     es(top=[risk("Immediate", sev="critical",
                              what="In plain terms: there is a serious unmitigated weakness.")])),
    ("chains",   es(top=[risk("High", chains=["unknown_chain"],
                              what="In plain terms: posture has a gap.")],
                    chains_active=1)),
    ("open",     es(top=[risk("Low", chains=[],
                              what="In plain terms: posture has a gap.")],
                    open_findings=5)),
    ("healthy",  es()),
]
for label, p in scenarios:
    line = business_impact(p)
    n = len(line.split())
    check(f"{label}: 10–16 words", 10 <= n <= 16,
          f"got {n}: {line!r}")
    check(f"{label}: no technical jargon",
          not _has_jargon(line), f"got {line!r}")
    check(f"{label}: implies real-world risk",
          any(w in line.lower() for w in
              ("customer", "legal", "compliance", "trust", "financial",
               "reputational", "breach", "business", "revenue", "operational")),
          f"got {line!r}")

print("\ntest_business_impact_specific_scenario_keywords")
def bi_for(p): return business_impact(p)

# ATO must mention customer accounts.
ato = bi_for(scenarios[0][1])
check("ATO impact mentions customer accounts",
      "customer accounts" in ato.lower(), f"got {ato!r}")

# Data must mention legal/compliance.
data = bi_for(scenarios[1][1])
check("data impact mentions compliance/legal",
      "compliance" in data.lower() or "legal" in data.lower(), f"got {data!r}")

# Regression must mention recurrence.
regr = bi_for(scenarios[2][1])
check("regression impact mentions 'again' or 'recurring'",
      "again" in regr.lower() or "recurring" in regr.lower(), f"got {regr!r}")

# Healthy = no risk language.
healthy = bi_for(scenarios[8][1])
check("healthy impact mentions 'no active risks'",
      "no active risks" in healthy.lower(), f"got {healthy!r}")


print("\ntest_business_impact_does_not_contradict_verdict_or_action")
# Spot-check on the live-shaped regression+ATO scenario (asset 437 case).
p = scenarios[4][1]
v = generate_threat_verdict(p)
bi = business_impact(p)
check("regression+ATO: verdict mentions reopened protections",
      "reopened" in v.lower() or "failed" in v.lower(), f"verdict={v!r}")
check("regression+ATO: business_impact also mentions protections/recurrence",
      "previously" in bi.lower() or "again" in bi.lower(), f"bi={bi!r}")
check("regression+ATO: business_impact mentions accounts (matches ATO impact_line)",
      "accounts" in bi.lower(), f"bi={bi!r}")


# ---------------------------------------------------------------------------
print("\ntest_primary_action_maps_every_group_key")
expected = {
    "regressed":        "Re-secure identity and session protections immediately",
    "identity_exposed": "Secure identity and authentication layer",
    "sensitive_leak":   "Lock down exposed endpoints and secrets",
    "chain_critical":   "Sever active attack chains now",
    "other_critical":   "Resolve critical vulnerabilities without delay",
    "medium":           "Harden medium-severity gaps this sprint",
    "low":              "Close out remaining hygiene items",
}
for gk, want in expected.items():
    got = primary_action({"fix_plan_steps": [{"group_key": gk}]})
    check(f"group_key {gk!r} → {want!r}",
          got == want, f"got {got!r}")

print("\ntest_primary_action_no_steps_returns_keep_monitoring")
got = primary_action({})
check("no steps → 'Keep monitoring — no action required'",
      got == "Keep monitoring — no action required", f"got {got!r}")
print("\ntest_primary_action_actions_are_imperative")
for gk, txt in expected.items():
    first = txt.split()[0].lower().rstrip(",.")
    check(f"  {gk} starts with imperative verb ({first!r})",
          first in {"re-secure", "secure", "lock", "sever", "resolve",
                    "harden", "close"}, f"got {txt!r}")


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
              chains=["regression_chain", "compounded_identity_exposure"],
              what="In plain terms: the front door to user or admin accounts is weaker than it should be.")],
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

check("verdict uses upgraded reopened-protections wording",
      out["verdict"] == "Critical protections have failed and reopened attack paths",
      f"got {out['verdict']!r}")
check("primary_metric reflects 2 Immediate",
      out["primary_metric"] == {"value": 2, "label": "IMMEDIATE ISSUES"},
      f"got {out['primary_metric']}")
check("impact_line tightened to 8–12 words",
      8 <= len(out["impact_line"].split()) <= 12,
      f"got {len(out['impact_line'].split())}: {out['impact_line']!r}")
check("primary_action upgraded for regressed group",
      out["primary_action"] == "Re-secure identity and session protections immediately",
      f"got {out['primary_action']!r}")
check("output has 5 user-facing fields (+ asset_id, asset_name)",
      set(out.keys()) == {"asset_id", "asset_name", "verdict",
                          "primary_metric", "impact_line",
                          "business_impact", "primary_action"},
      f"got {sorted(out.keys())}")
check("business_impact present and 10–16 words",
      10 <= len(out["business_impact"].split()) <= 16,
      f"got {len(out['business_impact'].split())}: {out['business_impact']!r}")


print("\ntest_build_threat_summary_healthy_asset")
healthy = es(open_findings=0, chains_active=0)
_real_es.build_executive_summary = lambda db, asset_id=None, now_ts=None: healthy
try:
    out = _ts.build_threat_summary(_StubDB(), 1)
finally:
    _real_es.build_executive_summary = _orig
check("healthy → 'No active attack paths detected'",
      out["verdict"] == "No active attack paths detected", f"got {out['verdict']!r}")
check("healthy primary_action → 'Keep monitoring — no action required'",
      out["primary_action"] == "Keep monitoring — no action required",
      f"got {out['primary_action']!r}")
check("healthy impact_line → 'No active attack paths'",
      "no active attack paths" in out["impact_line"].lower(),
      f"got {out['impact_line']!r}")


# ---------------------------------------------------------------------------
print("\n" + "=" * 64)
print(f"OVERALL: {PASS} pass / {FAIL} fail")
print("=" * 64)
import sys
sys.exit(0 if FAIL == 0 else 1)
