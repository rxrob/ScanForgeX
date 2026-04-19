"""Tier 5 — Above-the-Fold Threat Compression.

Pure compression layer over Tier 4 (``executive_summary``). NO new analysis,
NO new DB calls — calls ``build_executive_summary`` exactly once and
derives four short fields:

* ``verdict``        — single declarative sentence
* ``primary_metric`` — one number + label (e.g. ``8 CRITICAL ISSUES``)
* ``impact_line``    — one-sentence "what it means" (condensed)
* ``primary_action`` — short imperative phrase mapped from fix-plan step 1

Designed to make risk understandable in under 3 seconds.
"""
from __future__ import annotations

from typing import Any

from sitewatch import executive_summary as _es


# ---------------------------------------------------------------------------
# Phase 1 — Threat verdict
# ---------------------------------------------------------------------------
# Order matters: the first matching rule wins. We check the most acute
# breach narratives first (regression / ATO / data exposure) before falling
# back to the generic "active risks" line.
_VERDICT_RULES: list[tuple[set[str], str]] = [
    ({"regression_chain"},
        "Previously fixed vulnerabilities have re-opened"),
    ({"auth_surface_unprotected", "compounded_identity_exposure",
      "credential_interception"},
        "System exposed to account takeover risk"),
    ({"sensitive_endpoint_exposed"},
        "Active data exposure paths detected"),
]


def generate_threat_verdict(es_payload: dict[str, Any]) -> str:
    """Return the single-sentence verdict for the asset.

    Inputs come from the already-built executive summary — we never re-query
    the database here.
    """
    top = (es_payload.get("top_risks") or [])
    counts = es_payload.get("summary_counts") or {}
    chains_active = counts.get("chains_active", 0)
    open_findings = counts.get("open_findings", 0)

    # Healthy state — no findings, no chains.
    if open_findings == 0 and chains_active == 0 and not top:
        return "No active attack paths detected"

    # Collect every chain key the top risks participate in.
    top_chain_keys: set[str] = set()
    for r in top:
        for k in r.get("chain_keys") or []:
            if k:
                top_chain_keys.add(k)

    for triggers, sentence in _VERDICT_RULES:
        if top_chain_keys & triggers:
            return sentence

    # No chain match — fall back to severity-driven verdicts.
    if top:
        worst = top[0]
        sev = (worst.get("severity") or "").lower()
        if sev == "critical":
            return "Critical security weaknesses present"
        if worst.get("priority_label") == "Immediate":
            return "Immediate-priority security issues require attention"

    if chains_active > 0:
        return "Active security risks detected"
    if open_findings > 0:
        return "Outstanding security hardening required"
    return "No active attack paths detected"


# ---------------------------------------------------------------------------
# Phase 2 — Dominant risk metric
# ---------------------------------------------------------------------------
def primary_metric(es_payload: dict[str, Any]) -> dict[str, Any]:
    """Surface ONE number: prefer Immediate, then High, then total open."""
    counts = es_payload.get("summary_counts") or {}
    label_counts = counts.get("label_counts") or {}
    immediate = label_counts.get("Immediate", 0)
    high = label_counts.get("High", 0)
    total = counts.get("open_findings", 0)

    if immediate > 0:
        return {"value": immediate,
                "label": "IMMEDIATE ISSUE" if immediate == 1 else "IMMEDIATE ISSUES"}
    if high > 0:
        return {"value": high,
                "label": "HIGH-PRIORITY ISSUE" if high == 1 else "HIGH-PRIORITY ISSUES"}
    if total > 0:
        return {"value": total,
                "label": "OPEN FINDING" if total == 1 else "OPEN FINDINGS"}
    return {"value": 0, "label": "OPEN FINDINGS"}


# ---------------------------------------------------------------------------
# Phase 3 — One-line impact
# ---------------------------------------------------------------------------
_LEAD_PREFIX = "In plain terms: "


def impact_line(es_payload: dict[str, Any]) -> str:
    """Condense the top risk's ``what_it_means`` to a single short sentence."""
    top = es_payload.get("top_risks") or []
    if not top:
        return "Posture is healthy — no active attack paths to summarize."
    what = (top[0].get("narrative") or {}).get("what_it_means") or ""
    if what.startswith(_LEAD_PREFIX):
        what = what[len(_LEAD_PREFIX):]
    # The narrative often joins two clauses with " and " — take the first.
    if " and " in what:
        what = what.split(" and ", 1)[0]
    what = what.strip().rstrip(".")
    if not what:
        return "Active security risk requires attention."
    return what[:1].upper() + what[1:] + "."


# ---------------------------------------------------------------------------
# Phase 4 — Primary action
# ---------------------------------------------------------------------------
# Mapped from fix_plan step ``group_key`` values (regressed, identity_exposed,
# sensitive_leak, chain_critical, other_critical, medium, low).
_ACTION_BY_GROUP: dict[str, str] = {
    "regressed":        "Restore previously-fixed protections",
    "identity_exposed": "Fix identity vulnerabilities",
    "sensitive_leak":   "Patch exposed endpoints",
    "chain_critical":   "Break critical attack chains",
    "other_critical":   "Resolve critical findings",
    "medium":           "Address medium-severity hardening",
    "low":              "Complete low-severity hardening",
}


def primary_action(plan: dict[str, Any]) -> str:
    """Map fix-plan step #1 into a short imperative phrase."""
    steps = plan.get("fix_plan_steps") or []
    if not steps:
        return "Keep monitoring"
    group = (steps[0].get("group_key") or "").lower()
    return _ACTION_BY_GROUP.get(group, "Address top-priority findings")


# ---------------------------------------------------------------------------
# Phase 5 — Build the threat summary
# ---------------------------------------------------------------------------
def build_threat_summary(db: Any,
                         asset_id: int | None = None,
                         *,
                         now_ts: float | None = None,
                         ) -> dict[str, Any]:
    """Top-level entry. Single call to executive_summary; no new DB reads.

    Internally we re-use ``build_executive_summary``, which itself reuses
    ``build_fix_plan`` (single load of findings/asset/surface). The fix-plan
    payload we need for the primary action is reachable through a private
    pass-through on the executive summary.
    """
    es_payload = _es.build_executive_summary(db, asset_id, now_ts=now_ts)
    plan = es_payload.get("_plan") or {}
    return {
        "asset_id": asset_id,
        "asset_name": es_payload.get("asset_name"),
        "verdict": generate_threat_verdict(es_payload),
        "primary_metric": primary_metric(es_payload),
        "impact_line": impact_line(es_payload),
        "primary_action": primary_action(plan),
    }
