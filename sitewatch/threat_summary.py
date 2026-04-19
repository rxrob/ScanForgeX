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
        "Critical protections have failed and reopened attack paths"),
    ({"auth_surface_unprotected", "compounded_identity_exposure",
      "credential_interception"},
        "System currently exposed to account takeover"),
    ({"sensitive_endpoint_exposed"},
        "Sensitive data is reachable to unauthenticated attackers"),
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
            return "Critical weaknesses are exposed and exploitable"
        if worst.get("priority_label") == "Immediate":
            return "Immediate-action security gaps detected"

    if chains_active > 0:
        return "Active attack paths are open right now"
    if open_findings > 0:
        return "Hardening gaps remain — no active breach path yet"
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
# Phase 3 — One-line impact (8–12 words, direct attacker outcome)
# ---------------------------------------------------------------------------
# The Tier 4 ``what_it_means`` sentence already encodes whether the dominant
# business impact is account-takeover, data-exposure, or both. We detect the
# scenario from that sentence (no new data) and emit a tight, decisive line
# focused on what the attacker *gains*.
_ATO_MARKER = "user or admin accounts"
_DATA_MARKER = "private is reachable"
_REGRESSION_CHAINS = {"regression_chain"}
_ATO_CHAINS = {"auth_surface_unprotected", "compounded_identity_exposure",
               "credential_interception"}
_DATA_CHAINS = {"sensitive_endpoint_exposed"}


def impact_line(es_payload: dict[str, Any]) -> str:
    """Return one decisive sentence (8–12 words) on what the attacker gains."""
    top = es_payload.get("top_risks") or []
    if not top:
        return "No active attack paths — only routine hardening remains."
    worst = top[0]
    what = (worst.get("narrative") or {}).get("what_it_means") or ""
    chain_keys = set(worst.get("chain_keys") or [])
    has_ato = _ATO_MARKER in what or bool(chain_keys & _ATO_CHAINS)
    has_data = _DATA_MARKER in what or bool(chain_keys & _DATA_CHAINS)
    is_regression = bool(chain_keys & _REGRESSION_CHAINS)

    # Combined scenario gets its own sentence so it never reads as a contradiction.
    if has_ato and has_data:
        return "Attackers can hijack accounts and pull private data without credentials."
    if has_ato:
        if is_regression:
            return "Attackers can regain access to user and admin accounts."
        return "Attackers can hijack user and admin accounts directly."
    if has_data:
        return "Attackers can download private data without authenticating first."
    if is_regression:
        return "A previously closed exploit path is open and replayable today."

    # Severity-based fallback — still concrete and decisive.
    sev = (worst.get("severity") or "").lower()
    if sev == "critical":
        return "Attackers have a one-step path to compromise this system."
    return "Attackers can chain this gap into a working exploit shortly."


# ---------------------------------------------------------------------------
# Phase 4 — Primary action
# ---------------------------------------------------------------------------
# Mapped from fix_plan step ``group_key`` values (regressed, identity_exposed,
# sensitive_leak, chain_critical, other_critical, medium, low).
_ACTION_BY_GROUP: dict[str, str] = {
    "regressed":        "Re-secure identity and session protections immediately",
    "identity_exposed": "Secure identity and authentication layer",
    "sensitive_leak":   "Lock down exposed endpoints and secrets",
    "chain_critical":   "Sever active attack chains now",
    "other_critical":   "Resolve critical vulnerabilities without delay",
    "medium":           "Harden medium-severity gaps this sprint",
    "low":              "Close out remaining hygiene items",
}


def business_impact(es_payload: dict[str, Any]) -> str:
    """Translate the impact_line into a non-technical business consequence.

    Same scenario detection as ``impact_line`` (no new data, no new analysis).
    Each sentence is 10–16 words and names a concrete real-world risk:
    customer trust, legal/compliance, financial loss, or operational
    disruption. Wording is chosen so it never contradicts the verdict or the
    primary action.
    """
    top = es_payload.get("top_risks") or []
    counts = es_payload.get("summary_counts") or {}
    chains_active = counts.get("chains_active", 0)
    open_findings = counts.get("open_findings", 0)

    if not top:
        return "No active risks to customer data, revenue, or business reputation right now."

    worst = top[0]
    what = (worst.get("narrative") or {}).get("what_it_means") or ""
    chain_keys = set(worst.get("chain_keys") or [])
    has_ato = _ATO_MARKER in what or bool(chain_keys & _ATO_CHAINS)
    has_data = _DATA_MARKER in what or bool(chain_keys & _DATA_CHAINS)
    is_regression = bool(chain_keys & _REGRESSION_CHAINS)

    if has_ato and has_data:
        return "Customer accounts can be taken over, exposing private data and creating legal risk."
    if has_ato and is_regression:
        return "Customer accounts can be re-compromised through protections that previously failed once already."
    if has_ato:
        return "Customer accounts can be hijacked, causing reputational damage and customer trust loss."
    if has_data and is_regression:
        return "Private data can be re-exposed through protections that already failed once before."
    if has_data:
        return "Private data can be accessed publicly, creating compliance, legal, and customer trust risks."
    if is_regression:
        return "Previously fixed protections have failed again, creating recurring breach and reliability risks."

    sev = (worst.get("severity") or "").lower()
    if sev == "critical":
        return "A direct breach is possible, risking financial loss and customer trust damage."
    if chains_active > 0:
        return "Attackers can chain multiple weaknesses together, raising the likelihood of a breach."
    if open_findings > 0:
        return "Outstanding gaps remain that could turn into financial or reputational damage over time."
    return "No active risks to customer data, revenue, or business reputation right now."


def primary_action(plan: dict[str, Any]) -> str:
    """Map fix-plan step #1 into a short imperative phrase."""
    steps = plan.get("fix_plan_steps") or []
    if not steps:
        return "Keep monitoring — no action required"
    group = (steps[0].get("group_key") or "").lower()
    return _ACTION_BY_GROUP.get(group, "Address top-priority findings now")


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
        "business_impact": business_impact(es_payload),
        "primary_action": primary_action(plan),
    }
