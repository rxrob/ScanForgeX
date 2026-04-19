"""Executive Security Narrative Layer (Tier 4).

Pure interpretation layer. Does NOT recompute scoring or re-fetch findings —
it consumes the already-built ``fix_plan`` payload and the already-computed
``trust`` scorecard, and turns them into a non-technical executive summary.

Five phases (see module functions):

1. ``risk_narrative(finding, chains_by_id)`` — per Immediate/High finding,
   produce ``what_it_means`` / ``if_ignored`` / ``likely_attack_path``.
2. ``chain_collapse_metrics(chain, findings, surface)`` — per chain, compute
   ``number_of_paths``, ``surface_reduction_pct``, ``identity_risk_reduction``,
   ``data_exposure_reduction`` and a one-line summary.
3. ``exploit_difficulty(chain_or_finding, ctx)`` — LOW / MEDIUM / HIGH
   heuristic.
4. ``risk_classification(finding, chains_for_f, surface_urls)`` — Active /
   Latent / Structural label.
5. ``build_executive_summary(db, asset_id)`` — top-level entry. Calls
   ``fix_plan.build_fix_plan`` and ``trust.compute_scorecard`` exactly once
   each, attaches the narrative fields, and returns the executive payload.

The tone target is "what would a CTO read out loud to a board." Plain
sentences, no scanner names, no internal IDs in user-facing strings.
"""
from __future__ import annotations

import time
from typing import Any

from sitewatch import fix_plan as _fp
from sitewatch import trust as _trust


# ---------------------------------------------------------------------------
# Phase 1 — Risk narrative
# ---------------------------------------------------------------------------
def risk_narrative(finding: dict[str, Any],
                   chains_for_finding: list[dict[str, Any]]) -> dict[str, str]:
    """Plain-language narrative for a single Immediate/High finding.

    Reuses the ``business_impact.if_ignored`` sentence already produced by
    ``fix_plan`` so the executive summary and the fix plan never disagree.
    """
    sev = (finding.get("severity") or "info").lower()
    cat = (finding.get("category") or "").lower()
    impact = finding.get("business_impact") or {}

    what = _what_it_means(sev, cat, impact)
    # ``business_impact.if_ignored`` already produced by fix_plan; fall back
    # to a generic line if (somehow) absent.
    if_ignored = impact.get("if_ignored") or _generic_if_ignored(sev)
    path = _likely_attack_path(chains_for_finding, sev, cat)

    return {
        "what_it_means": what,
        "if_ignored": if_ignored,
        "likely_attack_path": path,
    }


def _what_it_means(sev: str, cat: str, impact: dict[str, Any]) -> str:
    ato = impact.get("account_takeover", "none")
    data = impact.get("data_exposure", "none")
    bits: list[str] = []
    if ato in ("high", "medium"):
        bits.append("the front door to user or admin accounts is weaker than it should be")
    if data in ("high", "medium"):
        bits.append("information that should stay private is reachable from the public internet")
    if not bits:
        if sev == "critical":
            bits.append("there is a serious unmitigated weakness in the system")
        else:
            bits.append("the security posture has a gap that lowers overall trust")
    return "In plain terms: " + " and ".join(bits) + "."


def _generic_if_ignored(sev: str) -> str:
    horizon = {"critical": "within days", "high": "within weeks",
               "medium": "within months", "low": "eventually"}.get(sev, "eventually")
    return f"Left unfixed, this is the kind of issue attackers commonly find and weaponize {horizon}."


# Map a chain key + severity to a narrated attack path. Falls back to the
# chain's own ``likely_next_step`` if present.
_CHAIN_PATH_TEMPLATES = {
    "auth_surface_unprotected":
        "An attacker browses to the login or admin page (which is publicly indexed), "
        "then runs an automated password-guessing tool against it. With no rate-limit "
        "or blocking active, even weak guesses eventually succeed.",
    "regression_chain":
        "A previously-fixed weakness has reopened. Attackers keep public proof-of-concept "
        "scripts for known fixes — they will replay the original exploit unchanged and "
        "the same data path becomes accessible again.",
    "compounded_identity_exposure":
        "An attacker chains several small identity weaknesses together: fingerprint the "
        "auth provider, harvest valid usernames from login-error differences, then attempt "
        "credential stuffing against the discovered accounts.",
    "sensitive_endpoint_exposed":
        "An attacker scans for common configuration paths (`/.env`, `/config`, `/backup`). "
        "They download the file directly, extract API keys or database credentials, and "
        "pivot into the systems those credentials open.",
    "credential_interception":
        "An attacker on the same network (coffee-shop Wi-Fi, hotel, ISP) intercepts the "
        "unencrypted login traffic, captures the user's password, and reuses it to sign "
        "in to the real account.",
}


def _likely_attack_path(chains: list[dict[str, Any]], sev: str, cat: str) -> str:
    if chains:
        # Prefer the highest-severity chain's narrated path.
        chains_sorted = sorted(chains,
                               key=lambda c: -_fp._SEV_RANK.get((c.get("severity") or "low").lower(), 0))
        top = chains_sorted[0]
        key = top.get("key") or ""
        if key in _CHAIN_PATH_TEMPLATES:
            return _CHAIN_PATH_TEMPLATES[key]
        # Fallback to the chain's own narrated next step.
        nxt = top.get("likely_next_step")
        if nxt:
            return nxt
    # No chain participation — synthesize a generic path from category.
    if cat in _fp._ATO_CATS:
        return ("An attacker probes the authentication surface for misconfigured headers, "
                "missing flags, or leaked session material — then uses what they find to "
                "impersonate a legitimate user.")
    if cat in _fp._DATA_CATS:
        return ("An attacker enumerates exposed paths and downloads any data the application "
                "accidentally serves to unauthenticated requests.")
    return ("An attacker combines this weakness with one or two other small issues to build "
            "a working exploit chain. By itself this is not a one-step breach, but it is a "
            "stepping stone.")


# ---------------------------------------------------------------------------
# Phase 2 — Chain collapse metrics
# ---------------------------------------------------------------------------
def chain_collapse_metrics(chain: dict[str, Any],
                           all_findings: list[dict[str, Any]],
                           surface_summary: dict[str, Any]) -> dict[str, Any]:
    """Estimate what's removed if every finding behind this chain is fixed.

    All metrics are *bounded estimates* using existing surface counts — no
    new queries, no model calls. The denominators come from
    ``db.get_attack_surface``'s ``summary`` block.
    """
    ev = chain.get("evidence") or {}
    fids = set(ev.get("finding_ids") or [])
    eps = set(ev.get("endpoint_urls") or [])

    by_id = {f.get("id"): f for f in all_findings if f.get("id") is not None}

    # Identity-risk reduction: severity-weighted identity findings this chain
    # would clear, divided by the asset's total identity-risk weight.
    sev_w = {"critical": 25, "high": 10, "medium": 4, "low": 1, "info": 0}
    chain_identity_w = 0
    total_identity_w = 0
    for f in all_findings:
        if (f.get("category") or "").lower() not in _fp._EXPOSURE_CATEGORIES:
            continue
        w = sev_w.get((f.get("severity") or "info").lower(), 0)
        total_identity_w += w
        if f.get("id") in fids:
            chain_identity_w += w
    identity_reduction = _pct(chain_identity_w, total_identity_w)

    # Data-exposure reduction: same idea, restricted to leak/exposure/secret.
    data_cats = _fp._DATA_CATS
    chain_data_w = 0
    total_data_w = 0
    for f in all_findings:
        if (f.get("category") or "").lower() not in data_cats:
            continue
        w = sev_w.get((f.get("severity") or "info").lower(), 0)
        total_data_w += w
        if f.get("id") in fids:
            chain_data_w += w
    data_reduction = _pct(chain_data_w, total_data_w)

    # Surface reduction: endpoint URLs this chain references vs total endpoints.
    total_eps = (surface_summary or {}).get("total_endpoints") or 0
    surface_reduction = _pct(len(eps), total_eps) if total_eps else 0

    summary = (
        f"Fixing this chain reduces the externally-visible attack surface by ~{surface_reduction}% "
        f"and breaks 1 attack path. Identity-risk reduction: ~{identity_reduction}%. "
        f"Data-exposure reduction: ~{data_reduction}%."
    )
    return {
        "number_of_paths": 1,  # Each chain is one synthesized path.
        "estimated_surface_reduction_pct": surface_reduction,
        "identity_risk_reduction_pct": identity_reduction,
        "data_exposure_reduction_pct": data_reduction,
        "summary": summary,
    }


def _pct(numerator: int, denominator: int) -> int:
    if not denominator:
        return 0
    return max(0, min(100, int(round(100.0 * numerator / denominator))))


# ---------------------------------------------------------------------------
# Phase 3 — Time-to-exploit difficulty heuristic
# ---------------------------------------------------------------------------
_LOW_DIFFICULTY_CHAIN_KEYS = {"auth_surface_unprotected", "sensitive_endpoint_exposed"}
_MED_DIFFICULTY_CHAIN_KEYS = {"regression_chain", "credential_interception",
                              "compounded_identity_exposure"}


def exploit_difficulty(chain: dict[str, Any] | None,
                       *,
                       finding: dict[str, Any] | None = None,
                       on_surface: bool = False,
                       blocking_active: bool = False) -> str:
    """Return ``"LOW"`` / ``"MEDIUM"`` / ``"HIGH"`` exploit difficulty.

    The heuristic is intentionally conservative: anything that would let an
    unauthenticated attacker take a meaningful step in a single request is
    LOW; anything requiring chaining, knowledge, or a network position is
    MEDIUM; anything else (defense-in-depth-only weakness, internal-only
    surface) is HIGH.
    """
    if chain is not None:
        key = chain.get("key") or ""
        if key in _LOW_DIFFICULTY_CHAIN_KEYS and not blocking_active:
            return "LOW"
        if key in _MED_DIFFICULTY_CHAIN_KEYS:
            return "MEDIUM"
        return "MEDIUM"
    # Per-finding fallback.
    sev = ((finding or {}).get("severity") or "info").lower()
    cat = ((finding or {}).get("category") or "").lower()
    if on_surface and not blocking_active and sev in ("critical", "high"):
        if cat in _fp._DATA_CATS or cat in _fp._ATO_CATS:
            return "LOW"
        return "MEDIUM"
    if sev in ("critical", "high"):
        return "MEDIUM"
    return "HIGH"


# ---------------------------------------------------------------------------
# Phase 4 — Risk classification (Active / Latent / Structural)
# ---------------------------------------------------------------------------
def risk_classification(finding: dict[str, Any],
                        chains_for_finding: list[dict[str, Any]],
                        surface_urls: set[str],
                        ) -> str:
    sev = (finding.get("severity") or "info").lower()
    url = (finding.get("url") or "").strip()
    on_surface = bool(url) and url in surface_urls
    return _classify_with_flag(sev, on_surface, bool(chains_for_finding))


def _classify_with_flag(severity: str, on_surface: bool, in_chain: bool) -> str:
    sev = (severity or "info").lower()
    if in_chain and (on_surface or sev in ("critical", "high")):
        return "Active Risk"
    if in_chain or (sev in ("critical", "high") and on_surface):
        return "Latent Risk"
    # A critical or high finding that is NOT on the public surface and NOT
    # in a chain is still a serious vulnerability — labeling it "Structural"
    # alongside cosmetic items would mislead a CTO. It becomes Latent.
    if sev in ("critical", "high"):
        return "Latent Risk"
    return "Structural Risk"


# ---------------------------------------------------------------------------
# Phase 5 — Executive summary entry point
# ---------------------------------------------------------------------------
def build_executive_summary(db: Any,
                            asset_id: int | None = None,
                            *,
                            now_ts: float | None = None,
                            ) -> dict[str, Any]:
    """Top-level Tier 4 entry. Reuses Tier 3 + trust without recomputing.

    Single calls to ``fix_plan.build_fix_plan`` (which already does single
    DB reads) and ``trust.compute_scorecard``. No additional list_findings
    or get_attack_surface calls beyond what those produce.
    """
    plan = _fp.build_fix_plan(db, asset_id, now_ts=now_ts)
    try:
        scorecard = _trust.compute_scorecard(db, asset_id) if asset_id is not None else None
    except Exception:
        scorecard = None

    # Reuse the surface + asset bits already loaded inside build_fix_plan
    # (echoed in plan["_context"]). No duplicate DB reads.
    ctx = plan.get("_context") or {}
    surface_summary = ctx.get("surface_summary") or {}
    surface_urls = set(ctx.get("surface_urls") or [])
    blocking_active = bool(ctx.get("threat_blocking_active"))

    # Index chains by finding id (re-use the helper from Tier 3).
    chains = plan.get("chains") or []
    chain_index = _fp.index_chains_by_finding(chains)

    # We need the original finding rows for chain_collapse_metrics weighting.
    # build_fix_plan already loaded them but didn't echo every field; re-derive
    # from the prioritized output (it includes id/severity/category — enough).
    flat = plan.get("prioritized_findings") or []
    full_findings = [
        {"id": p["finding_id"], "severity": p["severity"],
         "category": p["category"], "url": ""}
        for p in flat
    ]

    # Phase 1+3+4 — narrate every Immediate/High finding.
    narrated: list[dict[str, Any]] = []
    for entry in flat:
        if entry["priority"]["label"] not in ("Immediate", "High"):
            continue
        fid = entry["finding_id"]
        chains_for_f = chain_index.get(fid, [])
        narrative = risk_narrative(entry, chains_for_f)
        # Use the worst chain (if any) to estimate exploit difficulty.
        worst_chain = None
        if chains_for_f:
            worst_chain = max(chains_for_f,
                              key=lambda c: _fp._SEV_RANK.get((c.get("severity") or "low").lower(), 0))
        # ``on_surface`` is carried through fix_plan's per-finding output so
        # we can classify Active vs Latent without re-loading the surface
        # or echoing raw URLs in the response.
        on_surface = bool(entry.get("on_surface"))
        difficulty = exploit_difficulty(
            worst_chain,
            finding={"severity": entry["severity"], "category": entry["category"]},
            on_surface=on_surface,
            blocking_active=blocking_active,
        )
        risk_class = _classify_with_flag(entry["severity"], on_surface,
                                         bool(chains_for_f))
        narrated.append({
            "finding_id": fid,
            "title": entry["title"],
            "severity": entry["severity"],
            "priority_label": entry["priority"]["label"],
            "priority_score": entry["priority"]["score"],
            "risk_classification": risk_class,
            "exploit_difficulty": difficulty,
            "narrative": narrative,
            "chain_keys": entry["chain_impact"]["chain_keys"],
        })

    # Phase 2 — collapse metrics per chain.
    chain_metrics = []
    for chain in chains:
        m = chain_collapse_metrics(chain, full_findings, surface_summary)
        chain_metrics.append({
            "key": chain.get("key"),
            "title": chain.get("title"),
            "severity": chain.get("severity"),
            "metrics": m,
            "exploit_difficulty": exploit_difficulty(chain, blocking_active=blocking_active),
        })

    # Top 3 risks: prefer Immediate, then High; ties broken by score.
    top3 = sorted(narrated, key=lambda n: (-n["priority_score"],))[:3]

    # Posture line.
    posture = _build_posture(scorecard, plan["summary"])

    # "What to fix first" — derived from the *first emitted* fix-plan step,
    # not a duplicate ranking.
    first_step = (plan.get("fix_plan_steps") or [None])[0]
    if first_step:
        what_first = (
            f"Start with: {first_step['title']}. "
            f"{first_step['rationale']} "
            f"({first_step['finding_count']} finding(s) in this group.)"
        )
    else:
        what_first = "No open findings — keep monitoring."

    # "If nothing changes" — composed from the top risks' if_ignored sentences.
    if top3:
        # De-duplicate consequence sentences — top risks often share a rule
        # (e.g. the same Cookie missing HttpOnly across two findings) and
        # repeating the identical sentence reads as a bug.
        seen: set[str] = set()
        worst_lines: list[str] = []
        for t in top3:
            line = t["narrative"]["if_ignored"]
            if line in seen:
                continue
            seen.add(line)
            worst_lines.append(line)
            if len(worst_lines) >= 2:
                break
        if_nothing = (
            "If no changes are made, the most likely outcome is: "
            + " ".join(worst_lines)
            + " Each open week increases the chance of automated discovery."
        )
    else:
        if_nothing = "If no changes are made, the current posture is stable — keep scanning regularly."

    return {
        "asset_id": asset_id,
        "asset_name": plan.get("asset_name"),
        "generated_at": int(now_ts if now_ts is not None else time.time()),
        "overall_posture": posture,
        "top_risks": top3,
        "what_to_fix_first": what_first,
        "if_nothing_changes": if_nothing,
        "chain_collapse": chain_metrics,
        "summary_counts": {
            "open_findings": plan["summary"]["open_findings"],
            "label_counts": plan["summary"]["label_counts"],
            "regressed_count": plan["summary"]["regressed_count"],
            "chains_active": len(chains),
            "narrated_findings": len(narrated),
        },
        # Tier 4 is interpretation only — NEVER alters fix_plan output, but
        # we echo a pointer so consumers can navigate without a second call.
        "fix_plan_step_count": len(plan.get("fix_plan_steps") or []),
        # Private pass-through so Tier 5 (threat_summary) can derive a
        # primary action from fix_plan_steps without a second build call.
        # Stripped at the HTTP boundary — never serialized to clients.
        "_plan": plan,
    }


def _build_posture(scorecard: dict[str, Any] | None,
                   plan_summary: dict[str, Any]) -> dict[str, Any]:
    if scorecard and scorecard.get("overall"):
        ov = scorecard["overall"]
        score = ov.get("score")
        grade = ov.get("grade")
        trend = ov.get("trend") or "stable"
        line = _posture_line(grade, trend, plan_summary)
        return {"score": score, "grade": grade, "trend": trend,
                "narrative": line}
    # No scorecard available — derive a coarse posture from label counts.
    # Be honest: many High-severity findings warrant a "weak" verdict even
    # without a single Immediate item, otherwise the fallback under-reports
    # to a CTO.
    lc = plan_summary.get("label_counts") or {}
    immediate = lc.get("Immediate", 0)
    high = lc.get("High", 0)
    if immediate > 0 or high > 3:
        line = ("Posture is currently weak: there are issues an attacker could exploit "
                "in the short term without specialist knowledge.")
    elif high > 0:
        line = ("Posture is mixed: no single immediate breach path, but several issues "
                "would compound into one if left open.")
    else:
        line = "Posture is healthy with only low-severity hardening items remaining."
    return {"score": None, "grade": None, "trend": "unknown", "narrative": line}


def _posture_line(grade: str | None, trend: str, summary: dict[str, Any]) -> str:
    grade = (grade or "").upper()
    lc = summary.get("label_counts") or {}
    immediate = lc.get("Immediate", 0)
    if grade in ("A", "B"):
        base = "Overall posture is strong."
    elif grade == "C":
        base = "Overall posture is fair — there are clear improvements to make."
    elif grade in ("D", "F"):
        base = "Overall posture is weak — material risk is present today."
    else:
        base = "Overall posture is being measured."
    if immediate:
        base += f" There are {immediate} issue(s) flagged as Immediate that should be handled this week."
    if trend == "worsening":
        base += " The trend is worsening compared to the prior measurement."
    elif trend == "improving":
        base += " The trend is improving compared to the prior measurement."
    return base
