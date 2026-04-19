"""Unit tests for sitewatch.fix_plan — pure-function priority + plan engine.

Run from repo root:

    PYTHONPATH=. python3 tests/test_fix_plan.py
"""
from __future__ import annotations

import time
from typing import Any

from sitewatch.fix_plan import (
    compute_priority,
    index_chains_by_finding,
    chain_impact_sentence,
    business_impact,
    build_fix_plan,
)


# ---------------------------------------------------------------------------
# Tiny test harness
# ---------------------------------------------------------------------------
PASS = 0
FAIL = 0


def check(label: str, ok: bool, detail: str = "") -> None:
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  [PASS] {label}")
    else:
        FAIL += 1
        print(f"  [FAIL] {label}  {detail}")


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def f(**kw) -> dict[str, Any]:
    """Build a minimal finding dict."""
    base = {
        "id": kw.pop("id", 1),
        "rule_id": kw.pop("rule_id", "r1"),
        "title": kw.pop("title", "Test finding"),
        "severity": kw.pop("severity", "medium"),
        "category": kw.pop("category", "misc"),
        "remediation_status": kw.pop("remediation_status", "open"),
        "url": kw.pop("url", ""),
        "confidence": kw.pop("confidence", "medium"),
    }
    base.update(kw)
    return base


def chain(key: str, severity: str = "high",
          finding_ids: list[int] | None = None) -> dict[str, Any]:
    return {
        "key": key,
        "title": f"Chain {key}",
        "severity": severity,
        "confidence": "high",
        "evidence": {"finding_ids": finding_ids or [], "endpoint_urls": []},
    }


# ---------------------------------------------------------------------------
# Phase 1 — priority scoring
# ---------------------------------------------------------------------------
print("\ntest_severity_dominates_base_score")
p_crit = compute_priority(f(severity="critical"))
p_low = compute_priority(f(severity="low"))
check("critical base ≥ 80", p_crit["score"] >= 80,
      f"got {p_crit['score']}")
check("low base ≤ 20", p_low["score"] <= 20,
      f"got {p_low['score']}")
check("Immediate label requires score ≥ 85",
      compute_priority(f(severity="critical", category="auth"))["label"] == "Immediate")

print("\ntest_chain_participation_boosts_score")
no_chain = compute_priority(f(severity="medium"))
with_chain = compute_priority(f(severity="medium"),
                              chain_membership=[chain("k1", "critical", [1])])
check("score increases with chain membership",
      with_chain["score"] > no_chain["score"],
      f"{with_chain['score']} vs {no_chain['score']}")
check("chain factor recorded",
      any(fac["name"] == "chain_participation" for fac in with_chain["factors"]))

print("\ntest_multiple_chains_compound_boost")
one = compute_priority(f(), chain_membership=[chain("a")])
many = compute_priority(f(), chain_membership=[chain("a"), chain("b"), chain("c")])
check("more chains → higher score", many["score"] > one["score"],
      f"{many['score']} vs {one['score']}")

print("\ntest_regressed_finding_outranks_fresh_same_severity")
fresh = compute_priority(f(severity="medium"))
regr = compute_priority(f(severity="medium", remediation_status="regressed"))
check("regressed > fresh same-severity",
      regr["score"] > fresh["score"],
      f"{regr['score']} vs {fresh['score']}")
check("regressed factor recorded",
      any(fac["name"] == "regression" for fac in regr["factors"]))

print("\ntest_exposure_category_adds_boost")
generic = compute_priority(f(category="misc"))
auth = compute_priority(f(category="auth"))
check("auth category > misc category",
      auth["score"] > generic["score"],
      f"{auth['score']} vs {generic['score']}")

print("\ntest_active_blocking_dampens_exposure")
no_block = compute_priority(f(category="auth", url="https://x/login"),
                            surface_urls={"https://x/login"})
blocked = compute_priority(f(category="auth", url="https://x/login"),
                           surface_urls={"https://x/login"},
                           asset={"threat_blocking_active": True})
check("active blocking lowers (or holds) exposure boost",
      blocked["score"] <= no_block["score"],
      f"{blocked['score']} vs {no_block['score']}")

print("\ntest_recency_boost_for_new_findings")
now = 1_700_000_000.0
new_age = compute_priority(f(created_at=now - 86400),  # 1d old
                           now_ts=now)
old_age = compute_priority(f(created_at=now - 90 * 86400),  # 90d old
                           now_ts=now)
check("recent finding scores ≥ old same-severity",
      new_age["score"] >= old_age["score"],
      f"{new_age['score']} vs {old_age['score']}")

print("\ntest_label_bands_are_monotonic")
scores = [(0, "Low"), (35, "Medium"), (60, "High"), (85, "Immediate"),
          (1000, "Immediate"), (34, "Low"), (59, "Medium"), (84, "High")]
from sitewatch.fix_plan import _label_for
for s, want in scores:
    check(f"label({s}) == {want}", _label_for(s) == want,
          f"got {_label_for(s)}")

print("\ntest_score_never_negative")
demoted = compute_priority(
    f(severity="info", confidence="low", created_at=1.0),
    now_ts=time.time(),
)
check("score floor at 0", demoted["score"] >= 0,
      f"got {demoted['score']}")


# ---------------------------------------------------------------------------
# Phase 2 — chain indexing & impact sentences
# ---------------------------------------------------------------------------
print("\ntest_index_chains_by_finding")
chains = [chain("a", finding_ids=[1, 2]), chain("b", finding_ids=[2, 3])]
idx = index_chains_by_finding(chains)
check("finding 1 in 1 chain", len(idx[1]) == 1)
check("finding 2 in 2 chains", len(idx[2]) == 2)
check("finding 3 in 1 chain", len(idx[3]) == 1)

print("\ntest_chain_impact_sentence")
check("empty chains → empty sentence",
      chain_impact_sentence([]) == "")
single = chain_impact_sentence([chain("a")])
check("single chain mentions 1", "1 attack path" in single,
      f"got {single}")
multi = chain_impact_sentence([chain("a"), chain("b"), chain("c"), chain("d")])
check("4 chains mentions 4 and truncates",
      "4 attack paths" in multi and "+1 more" in multi,
      f"got {multi}")


# ---------------------------------------------------------------------------
# Phase 4 — business impact
# ---------------------------------------------------------------------------
print("\ntest_business_impact_auth_finding_marks_account_takeover")
imp = business_impact(f(category="auth", severity="high"), [])
check("auth/high → account_takeover=high",
      imp["account_takeover"] == "high",
      f"got {imp}")
check("why_it_matters mentions account takeover",
      "account" in imp["why_it_matters"].lower())

print("\ntest_business_impact_leak_marks_data_exposure")
imp = business_impact(f(category="leak", severity="critical"), [])
check("leak/critical → data_exposure=high",
      imp["data_exposure"] == "high")

print("\ntest_business_impact_chain_can_bump_dimension")
imp = business_impact(
    f(category="misc", severity="low"),
    [chain("auth_surface_unprotected", severity="critical", finding_ids=[1])],
)
check("auth_surface chain bumps account_takeover even if category is generic",
      imp["account_takeover"] in ("high", "medium"),
      f"got {imp}")


# ---------------------------------------------------------------------------
# Phase 3 — full fix plan via fake DB
# ---------------------------------------------------------------------------
class _FakeDB:
    """Counts calls so we can assert no duplicate loads."""
    def __init__(self, findings, asset, surface):
        self._findings = findings
        self._asset = asset
        self._surface = surface
        self.calls = {"list_findings": 0, "get_asset": 0, "get_attack_surface": 0}

    def list_findings(self, asset_id=None):
        self.calls["list_findings"] += 1
        return list(self._findings)

    def get_asset(self, asset_id):
        self.calls["get_asset"] += 1
        return dict(self._asset)

    def get_attack_surface(self, asset_id=None):
        self.calls["get_attack_surface"] += 1
        return dict(self._surface)


def _patched_synth(monkey_chains):
    """Monkeypatch attack_chains.synthesize for one call."""
    from sitewatch import attack_chains as _ac
    original = _ac.synthesize
    _ac.synthesize = lambda asset, findings, surface: list(monkey_chains)
    return original


print("\ntest_build_fix_plan_orders_groups_correctly")
findings = [
    f(id=1, severity="low", category="misc"),
    f(id=2, severity="high", category="auth", url="https://x/login"),
    f(id=3, severity="medium", category="misc",
      remediation_status="regressed"),
    f(id=4, severity="critical", category="leak",
      url="https://x/.env"),
    f(id=5, severity="medium", category="misc",
      remediation_status="fixed"),  # excluded — terminal
]
asset = {"id": 1, "name": "TestSite", "threat_blocking_active": False}
surface = {"endpoints": [{"url": "https://x/login"}, {"url": "https://x/.env"}]}
stub_chains = [
    chain("regression_chain", "critical", finding_ids=[3]),
    chain("sensitive_endpoint_exposed", "critical", finding_ids=[4]),
]
db1 = _FakeDB(findings, asset, surface)
orig = _patched_synth(stub_chains)
try:
    plan = build_fix_plan(db1, 1, now_ts=1_700_000_000.0)
finally:
    from sitewatch import attack_chains as _ac
    _ac.synthesize = orig

# Architect-flagged: confirm no duplicate DB loads.
check("single list_findings call (no duplicate load)",
      db1.calls["list_findings"] == 1, f"got {db1.calls}")
check("single get_attack_surface call",
      db1.calls["get_attack_surface"] == 1, f"got {db1.calls}")
check("single get_asset call",
      db1.calls["get_asset"] == 1, f"got {db1.calls}")

check("fixed finding excluded",
      all(p["finding_id"] != 5 for p in plan["prioritized_findings"]),
      f"got ids={[p['finding_id'] for p in plan['prioritized_findings']]}")
check("4 open findings prioritized",
      plan["summary"]["open_findings"] == 4,
      f"got {plan['summary']}")

step_groups = [s["group_key"] for s in plan["fix_plan_steps"]]
check("first step is regressed",
      step_groups[0] == "regressed",
      f"got order {step_groups}")
check("identity_exposed appears before sensitive_leak",
      step_groups.index("identity_exposed") < step_groups.index("sensitive_leak"),
      f"got order {step_groups}")
check("sensitive_leak appears before low",
      step_groups.index("sensitive_leak") < step_groups.index("low"),
      f"got order {step_groups}")
check("each step has depends_on_step (chained)",
      plan["fix_plan_steps"][0]["depends_on_step"] is None and
      plan["fix_plan_steps"][1]["depends_on_step"] == 1)

# Verify finding 3 (regressed) outranks finding 1 (fresh low) on the flat list.
flat = plan["prioritized_findings"]
i3 = next(i for i, p in enumerate(flat) if p["finding_id"] == 3)
i1 = next(i for i, p in enumerate(flat) if p["finding_id"] == 1)
check("regressed finding ranks above fresh-low on flat list",
      i3 < i1, f"i3={i3} i1={i1}")

# Verify chain-participation explanation surfaces.
sensitive = next(p for p in flat if p["finding_id"] == 4)
check("sensitive-leak finding has chain explanation",
      "attack path" in sensitive["chain_impact"]["explanation"],
      f"got {sensitive['chain_impact']}")
check("sensitive-leak finding has business impact mapping",
      sensitive["business_impact"]["data_exposure"] in ("high", "medium"))

print("\ntest_build_fix_plan_handles_no_findings")
orig = _patched_synth([])
try:
    empty_plan = build_fix_plan(_FakeDB([], asset, {"endpoints": []}), 1,
                                now_ts=1_700_000_000.0)
finally:
    from sitewatch import attack_chains as _ac
    _ac.synthesize = orig
check("empty plan: no prioritized findings",
      empty_plan["summary"]["open_findings"] == 0)
check("empty plan: no steps",
      empty_plan["fix_plan_steps"] == [])

print("\ntest_fix_plan_steps_chain_only_emitted_groups")
# Architect-flagged: when the middle groups are empty, the dependency chain
# must thread the *emitted* steps, not the abstract group order. Here only
# "regressed" + "low" produce findings — the plan should still chain them
# step 1 -> step 2 with depends_on_step=1.
sparse_findings = [
    f(id=10, severity="medium", remediation_status="regressed", category="misc"),
    f(id=11, severity="low", category="misc"),
]
orig = _patched_synth([])
try:
    sparse_plan = build_fix_plan(
        _FakeDB(sparse_findings, asset, {"endpoints": []}), 1,
        now_ts=1_700_000_000.0,
    )
finally:
    from sitewatch import attack_chains as _ac
    _ac.synthesize = orig
sparse_steps = sparse_plan["fix_plan_steps"]
check("sparse plan emits exactly 2 steps",
      len(sparse_steps) == 2,
      f"got {[s['group_key'] for s in sparse_steps]}")
check("sparse plan: step 1 = regressed",
      sparse_steps[0]["group_key"] == "regressed" and sparse_steps[0]["step"] == 1)
check("sparse plan: step 2 = low (skipping empty middle groups)",
      sparse_steps[1]["group_key"] == "low" and sparse_steps[1]["step"] == 2)
check("sparse plan: step 2 depends on the actually-emitted step 1, not on a non-existent step 6",
      sparse_steps[1]["depends_on_step"] == 1,
      f"got {sparse_steps[1]['depends_on_step']}")
check("sparse plan: step 1 has no dependency",
      sparse_steps[0]["depends_on_step"] is None)

# ---------------------------------------------------------------------------
print("\n" + "=" * 64)
print(f"OVERALL: {PASS} pass / {FAIL} fail")
print("=" * 64)
import sys
sys.exit(0 if FAIL == 0 else 1)
