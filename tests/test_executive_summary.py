"""Unit tests for sitewatch.executive_summary (Tier 4 narrative layer).

Run from repo root:
    PYTHONPATH=. python3 tests/test_executive_summary.py
"""
from __future__ import annotations

from typing import Any

from sitewatch.executive_summary import (
    risk_narrative,
    chain_collapse_metrics,
    exploit_difficulty,
    risk_classification,
    build_executive_summary,
)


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


def chain(key: str, severity: str = "high",
          finding_ids: list[int] | None = None,
          endpoint_urls: list[str] | None = None) -> dict[str, Any]:
    return {
        "key": key,
        "title": f"Chain {key}",
        "severity": severity,
        "confidence": "high",
        "likely_next_step": "An attacker would do X",
        "evidence": {"finding_ids": finding_ids or [],
                     "endpoint_urls": endpoint_urls or [],
                     "signals": []},
    }


def fnd(**kw):
    base = {
        "id": kw.pop("id", 1),
        "severity": kw.pop("severity", "medium"),
        "category": kw.pop("category", "misc"),
        "title": kw.pop("title", "X"),
        "url": kw.pop("url", ""),
        "business_impact": kw.pop("business_impact", {
            "account_takeover": "none", "data_exposure": "none",
            "service_disruption": "none",
            "if_ignored": "Left unfixed, this matters.",
            "why_it_matters": "It matters because it does.",
        }),
    }
    base.update(kw)
    return base


# ---------------------------------------------------------------------------
# Phase 1 — narrative
# ---------------------------------------------------------------------------
print("\ntest_risk_narrative_uses_existing_if_ignored")
n = risk_narrative(
    fnd(severity="high", category="auth", business_impact={
        "account_takeover": "high", "data_exposure": "none",
        "service_disruption": "none",
        "if_ignored": "Left unfixed, attackers commonly weaponize this within weeks.",
    }),
    [],
)
check("what_it_means is plain language",
      n["what_it_means"].startswith("In plain terms:"),
      f"got {n['what_it_means']!r}")
check("if_ignored reused from fix_plan",
      "weaponize this within weeks" in n["if_ignored"])
check("attack_path falls back to category narration",
      "authentication surface" in n["likely_attack_path"])

print("\ntest_risk_narrative_chain_template_used")
n = risk_narrative(fnd(severity="high"),
                   [chain("auth_surface_unprotected", "critical")])
check("auth_surface chain template surfaces",
      "login" in n["likely_attack_path"].lower(),
      f"got {n['likely_attack_path']!r}")

print("\ntest_risk_narrative_unknown_chain_falls_back_to_likely_next_step")
n = risk_narrative(fnd(severity="high"),
                   [chain("unknown_chain_key", "high")])
check("unknown chain key falls back to chain.likely_next_step",
      n["likely_attack_path"] == "An attacker would do X",
      f"got {n['likely_attack_path']!r}")


# ---------------------------------------------------------------------------
# Phase 2 — chain collapse metrics
# ---------------------------------------------------------------------------
print("\ntest_chain_collapse_identity_reduction")
all_findings = [
    fnd(id=1, severity="critical", category="auth"),    # weight 25, in chain
    fnd(id=2, severity="high",     category="session"), # weight 10, in chain
    fnd(id=3, severity="medium",   category="auth"),    # weight 4,  not in chain
    fnd(id=4, severity="low",      category="misc"),    # not identity
]
ch = chain("compounded_identity_exposure", "high",
           finding_ids=[1, 2],
           endpoint_urls=["https://x/login", "https://x/admin"])
m = chain_collapse_metrics(ch, all_findings,
                           surface_summary={"total_endpoints": 10})
# Identity weights: chain has 25+10=35, total identity = 25+10+4 = 39 → ~90%.
check("identity-risk reduction ≈ 90%",
      85 <= m["identity_risk_reduction_pct"] <= 92,
      f"got {m['identity_risk_reduction_pct']}")
# Surface: 2 of 10 endpoints = 20%.
check("surface reduction = 20%",
      m["estimated_surface_reduction_pct"] == 20,
      f"got {m['estimated_surface_reduction_pct']}")
check("number_of_paths == 1",
      m["number_of_paths"] == 1)
check("summary mentions surface and attack paths",
      "%" in m["summary"] and "attack path" in m["summary"])

print("\ntest_chain_collapse_handles_zero_denominators")
m = chain_collapse_metrics(chain("x"), [], surface_summary={})
check("zero denominators → 0% (no ZeroDivision)",
      m["estimated_surface_reduction_pct"] == 0
      and m["identity_risk_reduction_pct"] == 0
      and m["data_exposure_reduction_pct"] == 0)


# ---------------------------------------------------------------------------
# Phase 3 — exploit difficulty
# ---------------------------------------------------------------------------
print("\ntest_exploit_difficulty_low_for_unprotected_auth_surface")
d = exploit_difficulty(chain("auth_surface_unprotected", "critical"),
                       blocking_active=False)
check("auth_surface_unprotected w/o blocking = LOW",
      d == "LOW", f"got {d}")

print("\ntest_exploit_difficulty_blocking_dampens_low_chain")
d = exploit_difficulty(chain("auth_surface_unprotected", "critical"),
                       blocking_active=True)
check("auth_surface chain with active blocking ≠ LOW",
      d != "LOW", f"got {d}")

print("\ntest_exploit_difficulty_compounded_is_medium")
d = exploit_difficulty(chain("compounded_identity_exposure"))
check("compounded identity = MEDIUM", d == "MEDIUM", f"got {d}")

print("\ntest_exploit_difficulty_no_chain_high_severity_on_surface_is_low")
d = exploit_difficulty(None,
                       finding=fnd(severity="critical", category="leak"),
                       on_surface=True)
check("crit/leak on surface w/o chain = LOW", d == "LOW", f"got {d}")

print("\ntest_exploit_difficulty_low_severity_no_chain_is_high")
d = exploit_difficulty(None,
                       finding=fnd(severity="low", category="misc"),
                       on_surface=False)
check("low severity, no chain, off surface = HIGH", d == "HIGH", f"got {d}")


# ---------------------------------------------------------------------------
# Phase 4 — risk classification
# ---------------------------------------------------------------------------
print("\ntest_risk_classification_active_requires_chain_AND_(surface_or_high_sev)")
c = risk_classification(fnd(severity="high", url="https://x/y", category="auth"),
                        [chain("auth_surface_unprotected", "critical")],
                        surface_urls={"https://x/y"})
check("chain + on surface + high → Active",
      c == "Active Risk", f"got {c}")

c = risk_classification(fnd(severity="medium", url="https://other"),
                        [chain("compounded_identity_exposure")],
                        surface_urls=set())
check("chain + medium + off surface → Latent (not Active)",
      c == "Latent Risk", f"got {c}")

c = risk_classification(fnd(severity="low", url=""),
                        [],
                        surface_urls=set())
check("no chain + low + off surface → Structural",
      c == "Structural Risk", f"got {c}")


# ---------------------------------------------------------------------------
# Phase 5 — full executive summary
# ---------------------------------------------------------------------------
class _FakeDB:
    def __init__(self, findings, asset, surface, chains, scorecard):
        self._findings = findings
        self._asset = asset
        self._surface = surface
        self._chains = chains
        self._scorecard = scorecard
        self.calls = {"list_findings": 0, "get_attack_surface": 0, "get_asset": 0,
                      "compute_scorecard": 0}

    def list_findings(self, asset_id=None):
        self.calls["list_findings"] += 1
        return list(self._findings)

    def get_asset(self, asset_id):
        self.calls["get_asset"] += 1
        return dict(self._asset)

    def get_attack_surface(self, asset_id=None):
        self.calls["get_attack_surface"] += 1
        return dict(self._surface)


def _patch_synth_and_scorecard(stub_chains, stub_scorecard):
    from sitewatch import attack_chains as _ac
    from sitewatch import trust as _trust
    orig_synth = _ac.synthesize
    orig_score = _trust.compute_scorecard
    _ac.synthesize = lambda asset, findings, surface: list(stub_chains)
    _trust.compute_scorecard = lambda db, asset_id=None: stub_scorecard
    return orig_synth, orig_score


print("\ntest_build_executive_summary_full_flow")
findings = [
    {"id": 1, "rule_id": "r1", "title": "Cookie missing HttpOnly",
     "severity": "medium", "category": "cookies", "remediation_status": "regressed",
     "url": "https://x/login", "confidence": "high"},
    {"id": 2, "rule_id": "r2", "title": "Cookie missing HttpOnly",
     "severity": "medium", "category": "cookies", "remediation_status": "open",
     "url": "https://x/login", "confidence": "high"},
    {"id": 3, "rule_id": "r3", "title": "Old TLS",
     "severity": "low", "category": "misc", "remediation_status": "open",
     "url": "https://x/", "confidence": "medium"},
]
asset = {"id": 1, "name": "TestSite", "threat_blocking_active": False}
surface = {"summary": {"total_endpoints": 5}, "endpoints":
           [{"url": "https://x/login"}, {"url": "https://x/admin"}]}
chains_payload = [chain("regression_chain", "critical",
                        finding_ids=[1], endpoint_urls=["https://x/login"]),
                  chain("compounded_identity_exposure", "high",
                        finding_ids=[1, 2])]
scorecard = {"overall": {"score": 62, "grade": "C", "trend": "improving"},
             "components": {}}

db = _FakeDB(findings, asset, surface, chains_payload, scorecard)
orig_synth, orig_score = _patch_synth_and_scorecard(chains_payload, scorecard)
try:
    es = build_executive_summary(db, 1, now_ts=1_700_000_000.0)
finally:
    from sitewatch import attack_chains as _ac
    from sitewatch import trust as _trust
    _ac.synthesize = orig_synth
    _trust.compute_scorecard = orig_score

# Reuse, no recompute.
check("single list_findings call (no duplicate load)",
      db.calls["list_findings"] == 1, f"got {db.calls}")
check("single get_attack_surface call (no duplicate load)",
      db.calls["get_attack_surface"] == 1, f"got {db.calls}")
check("single get_asset call (no duplicate load)",
      db.calls["get_asset"] == 1, f"got {db.calls}")

# Posture echoes scorecard.
check("posture grade echoes scorecard grade",
      es["overall_posture"]["grade"] == "C")
check("posture trend echoes scorecard trend",
      es["overall_posture"]["trend"] == "improving")
check("posture narrative is plain language",
      "posture" in es["overall_posture"]["narrative"].lower())

# Top 3 risks.
check("top_risks are Immediate or High only",
      all(r["priority_label"] in ("Immediate", "High") for r in es["top_risks"]),
      f"got {[r['priority_label'] for r in es['top_risks']]}")
check("each top risk has a narrative",
      all("what_it_means" in r["narrative"] for r in es["top_risks"]))
check("each top risk has a risk classification",
      all(r["risk_classification"] in
          ("Active Risk", "Latent Risk", "Structural Risk")
          for r in es["top_risks"]))
check("each top risk has an exploit_difficulty",
      all(r["exploit_difficulty"] in ("LOW", "MEDIUM", "HIGH")
          for r in es["top_risks"]))

# Regressed finding should rank #1 in narrative output.
check("regressed finding (id=1) appears in top_risks",
      any(r["finding_id"] == 1 for r in es["top_risks"]))

# Chain-collapse metrics are present per chain.
check("chain_collapse list aligns with chains",
      len(es["chain_collapse"]) == 2,
      f"got {len(es['chain_collapse'])}")
for cm in es["chain_collapse"]:
    check(f"  chain {cm['key']}: surface_reduction is a percent",
          0 <= cm["metrics"]["estimated_surface_reduction_pct"] <= 100)
    check(f"  chain {cm['key']}: has summary line with %",
          "%" in cm["metrics"]["summary"])

# Composed sentences.
check("what_to_fix_first references the first emitted step",
      "Start with:" in es["what_to_fix_first"])
check("if_nothing_changes is a real sentence",
      len(es["if_nothing_changes"]) > 50)
check("summary_counts present",
      es["summary_counts"]["chains_active"] == 2)


print("\ntest_high_severity_off_surface_off_chain_is_latent_not_structural")
# Bug-fix regression: a critical/high finding with no chain and not on the
# surface used to be labeled "Structural Risk". Now it must be Latent.
from sitewatch.executive_summary import _classify_with_flag
check("critical/off-surface/no-chain → Latent (was Structural)",
      _classify_with_flag("critical", False, False) == "Latent Risk")
check("high/off-surface/no-chain → Latent (was Structural)",
      _classify_with_flag("high", False, False) == "Latent Risk")
check("low/off-surface/no-chain → still Structural",
      _classify_with_flag("low", False, False) == "Structural Risk")


print("\ntest_posture_fallback_escalates_on_many_high_findings")
# Bug-fix regression: many High-sev with zero Immediate used to read as
# "mixed" — now it should escalate to "weak".
from sitewatch.executive_summary import _build_posture
p = _build_posture(None, {"label_counts": {"Immediate": 0, "High": 10},
                          "open_findings": 10, "regressed_count": 0})
check("0 Immediate + 10 High → 'weak' narrative (was 'mixed')",
      "weak" in p["narrative"].lower(), f"got {p['narrative']!r}")
p = _build_posture(None, {"label_counts": {"Immediate": 0, "High": 1},
                          "open_findings": 1, "regressed_count": 0})
check("0 Immediate + 1 High → still 'mixed' (single High)",
      "mixed" in p["narrative"].lower(), f"got {p['narrative']!r}")


print("\ntest_executive_summary_no_findings_no_panic")
db2 = _FakeDB([], asset, {"summary": {"total_endpoints": 0}, "endpoints": []},
              [], None)
orig_synth, orig_score = _patch_synth_and_scorecard([], None)
try:
    empty = build_executive_summary(db2, 1, now_ts=1_700_000_000.0)
finally:
    from sitewatch import attack_chains as _ac
    from sitewatch import trust as _trust
    _ac.synthesize = orig_synth
    _trust.compute_scorecard = orig_score
check("empty: no top risks", empty["top_risks"] == [])
check("empty: stable narrative",
      "stable" in empty["if_nothing_changes"].lower(),
      f"got {empty['if_nothing_changes']!r}")
check("empty: posture narrative still produced",
      "posture" in empty["overall_posture"]["narrative"].lower())


# ---------------------------------------------------------------------------
print("\n" + "=" * 64)
print(f"OVERALL: {PASS} pass / {FAIL} fail")
print("=" * 64)
import sys
sys.exit(0 if FAIL == 0 else 1)
