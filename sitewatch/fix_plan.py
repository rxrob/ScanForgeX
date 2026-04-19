"""Fix prioritization & decision engine.

Tier 3 of the security stack. Reuses — does not duplicate — the existing
finding rows (``db.list_findings``), the trust scorer's identity-category
set, the attack-chain synthesizer (``sitewatch.attack_chains``), the
asset/protection state (``db.get_asset``), and the ``remediation_status``
field already maintained by the dedup/regression code in ``db.py``.

What it adds on top:

* ``compute_priority(finding, ctx)`` — turns a finding row into a numeric
  score + human label using six transparent factors (severity, exposure,
  exploitability, chain participation, regression, recency).
* Chain-aware boost: a finding referenced by N attack chains gets a
  participation bonus, and we record *which* chains it breaks.
* ``build_fix_plan(db, asset_id?)`` — orders findings into a dependency-
  respecting "Recommended Fix Plan" (regressed first, then identity/auth
  exposures, then sensitive-endpoint leaks, then everything else by score).
* Business impact mapping (account takeover / data exposure / service
  disruption) plus plain-language ``why_it_matters`` and ``if_ignored``
  sentences — no scanner jargon.

Pure module: no DB writes, no network. The caller hands us the
``Database`` instance the rest of the app already uses.
"""
from __future__ import annotations

import time
from typing import Any, Iterable

from sitewatch import attack_chains as _ac
from sitewatch.trust import _IDENTITY_CATEGORIES, _safe_finding_title


# ---------------------------------------------------------------------------
# Constants — calibration of the scoring model
# ---------------------------------------------------------------------------

# Base severity score. Critical dominates; low barely registers without boosts.
_BASE_BY_SEV = {
    "critical": 80,
    "high":     55,
    "medium":   30,
    "low":      10,
    "info":      0,
}

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_CONF_RANK = {"high": 3, "medium": 2, "low": 1}

# Categories whose mere presence implies external reach. Aligned with the
# attack-chain synthesizer so the two layers agree on what "exposed" means.
_EXPOSURE_CATEGORIES = _IDENTITY_CATEGORIES  # auth/session/leak/secret/...

# Cutoffs for the human-readable label.
_LABEL_BANDS = (
    (85, "Immediate"),
    (60, "High"),
    (35, "Medium"),
    (0,  "Low"),
)

# Statuses that should not appear in the prioritized list (already handled
# or explicitly accepted). Kept here so the caller doesn't have to know.
_TERMINAL_STATUSES = {"fixed", "verified", "false_positive", "accepted_risk"}

# Severity boost added when a chain a finding belongs to is very severe.
_CHAIN_SEV_BOOST = {"critical": 10, "high": 5, "medium": 2, "low": 0}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _sev(f: dict[str, Any]) -> str:
    return (f.get("severity") or "info").lower()


def _category(f: dict[str, Any]) -> str:
    return (f.get("category") or "").lower()


def _status(f: dict[str, Any]) -> str:
    return (f.get("remediation_status") or "open").lower()


def _is_open(f: dict[str, Any]) -> bool:
    return _status(f) not in _TERMINAL_STATUSES


def _label_for(score: int) -> str:
    for cutoff, label in _LABEL_BANDS:
        if score >= cutoff:
            return label
    return "Low"


def _age_days(f: dict[str, Any], now_ts: float) -> float | None:
    """Days since this finding was first seen, or ``None`` if unknown."""
    created = f.get("created_at")
    if not created:
        return None
    # ``created_at`` may be a timestamp string (ISO8601) or epoch seconds.
    if isinstance(created, (int, float)):
        return max(0.0, (now_ts - float(created)) / 86400.0)
    if isinstance(created, str):
        try:
            # Accept a trailing "Z" (UTC) for ISO8601.
            from datetime import datetime
            ts = datetime.fromisoformat(created.replace("Z", "+00:00")).timestamp()
            return max(0.0, (now_ts - ts) / 86400.0)
        except (ValueError, TypeError):
            return None
    return None


# ---------------------------------------------------------------------------
# Phase 1 — Per-finding priority scoring
# ---------------------------------------------------------------------------
def compute_priority(finding: dict[str, Any],
                     *,
                     chain_membership: list[dict[str, Any]] | None = None,
                     asset: dict[str, Any] | None = None,
                     surface_urls: set[str] | None = None,
                     now_ts: float | None = None,
                     ) -> dict[str, Any]:
    """Compute a numeric priority + label for a single finding.

    The scoring model is intentionally transparent — every contribution
    is recorded in ``factors`` so the UI / report can explain "why".

    Parameters
    ----------
    finding
        Row from ``db.list_findings``.
    chain_membership
        List of attack-chain dicts that reference this finding's id.
        Pass ``[]`` (or omit) if the finding is not in any chain.
    asset
        Asset row (used only to consult ``threat_blocking_active`` —
        active blocking dampens unauthenticated-exposure scoring).
    surface_urls
        Set of URLs known to be on the public attack surface
        (from ``db.get_attack_surface``). Used to confirm exposure.
    now_ts
        Unix epoch seconds — overridable for deterministic tests.
    """
    chains = chain_membership or []
    surface = surface_urls or set()
    now_ts = now_ts if now_ts is not None else time.time()

    sev = _sev(finding)
    score = _BASE_BY_SEV.get(sev, 0)
    factors: list[dict[str, Any]] = [
        {"name": "severity", "delta": score, "detail": f"base score for severity={sev}"},
    ]

    # --- Exposure --------------------------------------------------------
    cat = _category(finding)
    url = (finding.get("url") or "").strip()
    exposure_delta = 0
    exposure_reason: list[str] = []
    if cat in _EXPOSURE_CATEGORIES:
        exposure_delta += 8
        exposure_reason.append(f"category={cat}")
    if url and url in surface:
        exposure_delta += 6
        exposure_reason.append("url is on the public attack surface")
    elif url and url.startswith(("http://", "https://")):
        # Public URL that wasn't necessarily walked yet.
        exposure_delta += 3
        exposure_reason.append("public URL")
    if asset and asset.get("threat_blocking_active"):
        # Active blocking partially compensates for surface exposure.
        exposure_delta = max(0, exposure_delta - 4)
        exposure_reason.append("threat blocking active (-4)")
    if exposure_delta:
        score += exposure_delta
        factors.append({"name": "exposure", "delta": exposure_delta,
                        "detail": "; ".join(exposure_reason)})

    # --- Exploitability (proxied by confidence) -------------------------
    conf = (finding.get("confidence") or "").lower()
    if conf == "high":
        score += 6
        factors.append({"name": "exploitability", "delta": 6,
                        "detail": "scanner confidence=high"})
    elif conf == "low":
        score -= 4
        factors.append({"name": "exploitability", "delta": -4,
                        "detail": "scanner confidence=low"})

    # --- Attack-chain participation -------------------------------------
    if chains:
        chain_delta = 20  # First chain participation
        chain_delta += 5 * (len(chains) - 1)  # Additional chains
        worst_sev = max((c.get("severity") or "low" for c in chains),
                        key=lambda s: _SEV_RANK.get(s.lower(), 0))
        chain_delta += _CHAIN_SEV_BOOST.get(worst_sev.lower(), 0)
        score += chain_delta
        factors.append({
            "name": "chain_participation",
            "delta": chain_delta,
            "detail": f"breaks {len(chains)} attack chain(s); worst chain severity={worst_sev}",
        })

    # --- Regression ------------------------------------------------------
    if _status(finding) == "regressed":
        score += 25
        factors.append({"name": "regression", "delta": 25,
                        "detail": "previously fixed, now reopened"})

    # --- Recency ---------------------------------------------------------
    age = _age_days(finding, now_ts)
    if age is not None:
        if age <= 7:
            score += 5
            factors.append({"name": "recency", "delta": 5,
                            "detail": f"first seen {age:.1f} days ago"})
        elif age >= 60 and _SEV_RANK.get(sev, 0) <= 2:
            # Long-standing low/medium open findings get a small staleness
            # demotion so fresh critical work isn't drowned by old noise.
            score -= 5
            factors.append({"name": "recency", "delta": -5,
                            "detail": f"open for {age:.0f} days (stale low/medium)"})

    score = max(0, score)
    return {
        "score": score,
        "label": _label_for(score),
        "factors": factors,
    }


# ---------------------------------------------------------------------------
# Phase 2 — Chain-aware indexing + per-finding chain impact
# ---------------------------------------------------------------------------
def index_chains_by_finding(chains: list[dict[str, Any]]) -> dict[int, list[dict[str, Any]]]:
    """Return ``{finding_id: [chain, chain, ...]}`` from a chain payload."""
    out: dict[int, list[dict[str, Any]]] = {}
    for chain in chains:
        ev = chain.get("evidence") or {}
        for fid in ev.get("finding_ids") or []:
            try:
                out.setdefault(int(fid), []).append(chain)
            except (ValueError, TypeError):
                continue
    return out


def chain_impact_sentence(chains: list[dict[str, Any]]) -> str:
    """Plain-language line: 'Fixing this breaks N attack paths: ...'."""
    if not chains:
        return ""
    titles = [c.get("title") or c.get("key") or "untitled" for c in chains]
    if len(titles) == 1:
        return f"Fixing this breaks 1 attack path: {titles[0]}."
    head = "; ".join(titles[:3])
    if len(titles) > 3:
        head += f"; +{len(titles) - 3} more"
    return f"Fixing this breaks {len(titles)} attack paths: {head}."


# ---------------------------------------------------------------------------
# Phase 4 — Business impact mapping
# ---------------------------------------------------------------------------
_ATO_CATS = {"auth", "authentication", "admin", "session",
             "cookies", "credential", "credentials"}
_DATA_CATS = {"leak", "exposure", "secret"}
_DOS_CATS = {"dos", "rate", "availability"}

_ATO_CHAIN_KEYS = {"auth_surface_unprotected", "regression_chain",
                   "credential_interception"}
_DATA_CHAIN_KEYS = {"sensitive_endpoint_exposed", "compounded_identity_exposure"}


def _bump(level: str, target: str) -> str:
    order = ["none", "low", "medium", "high"]
    return target if order.index(target) > order.index(level) else level


def business_impact(finding: dict[str, Any],
                    chains: list[dict[str, Any]]) -> dict[str, Any]:
    """Map a finding (+ its chains) onto three business-risk dimensions."""
    cat = _category(finding)
    sev = _sev(finding)

    ato = "none"
    data = "none"
    svc = "none"

    if cat in _ATO_CATS:
        ato = "high" if sev in ("critical", "high") else "medium"
    if cat in _DATA_CATS:
        data = "high" if sev in ("critical", "high") else "medium"
    if cat in _DOS_CATS:
        svc = "high" if sev in ("critical", "high") else "medium"

    for chain in chains:
        key = chain.get("key") or ""
        csev = (chain.get("severity") or "low").lower()
        target = "high" if csev in ("critical", "high") else "medium"
        if key in _ATO_CHAIN_KEYS:
            ato = _bump(ato, target)
        if key in _DATA_CHAIN_KEYS:
            data = _bump(data, target)

    why = _why_it_matters(finding, ato, data, svc)
    if_ignored = _if_ignored(finding, ato, data, svc)

    return {
        "account_takeover": ato,
        "data_exposure": data,
        "service_disruption": svc,
        "why_it_matters": why,
        "if_ignored": if_ignored,
    }


def _why_it_matters(finding: dict[str, Any], ato: str, data: str, svc: str) -> str:
    parts: list[str] = []
    if ato in ("high", "medium"):
        parts.append("an attacker could take over user or admin accounts")
    if data in ("high", "medium"):
        parts.append("internal data or secrets could be read by anyone on the internet")
    if svc in ("high", "medium"):
        parts.append("the service could be knocked offline or made unreliable")
    if not parts:
        parts.append("the issue weakens the overall security posture even if it isn't directly exploitable today")
    return "If left open, " + " and ".join(parts) + "."


def _if_ignored(finding: dict[str, Any], ato: str, data: str, svc: str) -> str:
    sev = _sev(finding)
    horizon = {
        "critical": "within days",
        "high":     "within weeks",
        "medium":   "within months",
        "low":      "eventually",
    }.get(sev, "eventually")
    worst = "low"
    for level in (ato, data, svc):
        if {"none": 0, "low": 1, "medium": 2, "high": 3}[level] > \
           {"none": 0, "low": 1, "medium": 2, "high": 3}[worst]:
            worst = level
    if worst in ("high", "medium"):
        return (f"Left unfixed, this is the kind of issue attackers commonly find and "
                f"weaponize {horizon}.")
    return (f"Left unfixed, this gradually erodes trust signals and shows up in third-party "
            f"security audits.")


# ---------------------------------------------------------------------------
# Phase 3 — Recommended Fix Plan (ordered, dependency-aware)
# ---------------------------------------------------------------------------
# Dependency-aware groupings. Earlier groups MUST be addressed before later
# ones can be considered "complete" — for example, fixing missing security
# headers on a still-publicly-exposed admin login is rearranging deck chairs.
_FIX_GROUP_ORDER = (
    ("regressed",        "Stop the bleeding (regressions)",
     "These were fixed before and have re-opened. They are the #1 priority — the exploit "
     "path is usually still public and well-known."),
    ("identity_exposed", "Lock down identity & auth surface",
     "Authentication, session, and credential issues let attackers in the front door. "
     "Fix these before anything that depends on a logged-in identity boundary."),
    ("sensitive_leak",   "Close sensitive-endpoint leaks",
     "Exposed configuration, secrets, debug, or backup endpoints can be downloaded by "
     "anyone. Pull these before anything else that exposes data."),
    ("chain_critical",   "Break critical attack chains",
     "Findings that participate in critical/high attack chains. Fixing one of these "
     "typically collapses several plausible breach paths at once."),
    ("other_critical",   "Remaining critical/high findings",
     "Severe issues that aren't yet wired into a synthesized chain — handle next."),
    ("medium",           "Medium-severity hardening",
     "Defense-in-depth improvements: not directly exploitable today, but they shrink "
     "the blast radius of the next issue."),
    ("low",              "Low-severity polish",
     "Minor hygiene fixes; safe to schedule into normal maintenance."),
)


def _assign_group(finding: dict[str, Any],
                  chains: list[dict[str, Any]]) -> str:
    if _status(finding) == "regressed":
        return "regressed"
    cat = _category(finding)
    sev = _sev(finding)
    if cat in _ATO_CATS or cat in {"auth", "session", "credential", "credentials"}:
        return "identity_exposed"
    chain_keys = {c.get("key") for c in chains}
    if "sensitive_endpoint_exposed" in chain_keys or cat in _DATA_CATS:
        return "sensitive_leak"
    worst_chain_sev = "info"
    for c in chains:
        cs = (c.get("severity") or "low").lower()
        if _SEV_RANK.get(cs, 0) > _SEV_RANK.get(worst_chain_sev, 0):
            worst_chain_sev = cs
    if worst_chain_sev in ("critical", "high"):
        return "chain_critical"
    if sev in ("critical", "high"):
        return "other_critical"
    if sev == "medium":
        return "medium"
    return "low"


def _build_fix_plan_steps(prioritized: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group prioritized findings into ordered remediation phases."""
    by_group: dict[str, list[dict[str, Any]]] = {}
    for entry in prioritized:
        by_group.setdefault(entry["_group"], []).append(entry)

    steps: list[dict[str, Any]] = []
    step_no = 0
    for group_key, title, rationale in _FIX_GROUP_ORDER:
        bucket = by_group.get(group_key) or []
        if not bucket:
            continue
        step_no += 1
        # Within each group: regressions first, then by score desc.
        bucket.sort(key=lambda e: (
            0 if _status(e["finding"]) == "regressed" else 1,
            -e["priority"]["score"],
        ))
        steps.append({
            "step": step_no,
            "group_key": group_key,
            "title": title,
            "rationale": rationale,
            "depends_on_step": step_no - 1 if step_no > 1 else None,
            "finding_count": len(bucket),
            "findings": [
                {
                    "finding_id": e["finding_id"],
                    "rule_id": e["rule_id"],
                    "title": e["title"],
                    "severity": e["severity"],
                    "priority_score": e["priority"]["score"],
                    "priority_label": e["priority"]["label"],
                    "remediation_status": _status(e["finding"]),
                    "chain_impact": e["chain_impact"],
                    "business_impact": e["business_impact"],
                }
                for e in bucket
            ],
        })
    return steps


# ---------------------------------------------------------------------------
# Top-level entry: build the full Recommended Fix Plan
# ---------------------------------------------------------------------------
def build_fix_plan(db: Any,
                   asset_id: int | None = None,
                   *,
                   now_ts: float | None = None,
                   ) -> dict[str, Any]:
    """Build a prioritized, dependency-aware fix plan from existing data.

    Reuses ``db.list_findings``, ``db.get_attack_surface``, ``db.get_asset``
    and the attack-chain synthesizer. To avoid the duplicate-DB-load that
    would happen if we called ``attack_chains.compute_attack_chains`` here
    (which would re-fetch the same three things), we gather once and call
    ``attack_chains.synthesize`` directly with the in-memory bundle.
    """
    asset = db.get_asset(asset_id) if asset_id is not None else None

    # All findings in scope (single DB read).
    findings = list(db.list_findings(asset_id=asset_id) or [])

    # Single attack-surface read (matches the chain synthesizer's behavior).
    if hasattr(db, "get_attack_surface"):
        surface = db.get_attack_surface(asset_id) or {"endpoints": []}
    else:
        surface = {"endpoints": []}
    surface_urls = {ep.get("url") for ep in (surface.get("endpoints") or [])
                    if ep.get("url")}

    # Hand the same bundle to the chain synthesizer instead of re-loading.
    actionable = [f for f in findings
                  if (f.get("remediation_status") or "open").lower()
                  in ("open", "in_progress", "regressed")]
    chains = _ac.synthesize(asset, actionable, surface)
    chain_index = index_chains_by_finding(chains)

    prioritized: list[dict[str, Any]] = []
    for f in findings:
        if not _is_open(f):
            continue
        fid = f.get("id")
        chains_for_f = chain_index.get(fid, []) if fid is not None else []
        priority = compute_priority(
            f,
            chain_membership=chains_for_f,
            asset=asset,
            surface_urls=surface_urls,
            now_ts=now_ts,
        )
        impact = business_impact(f, chains_for_f)
        # Whether this finding sits on the public attack surface — surfaced
        # so Tier 4 (executive_summary) can classify Active vs Latent Risk
        # without needing to re-load the surface or echo raw URLs.
        on_surface = bool((f.get("url") or "").strip()) \
            and (f.get("url") in surface_urls)
        entry = {
            "finding_id": fid,
            "rule_id": f.get("rule_id"),
            "title": _safe_finding_title(f.get("title") or "")[:160],
            "severity": _sev(f),
            "category": _category(f),
            "remediation_status": _status(f),
            "on_surface": on_surface,
            "priority": priority,
            "chain_impact": {
                "chain_count": len(chains_for_f),
                "chain_keys": [c.get("key") for c in chains_for_f],
                "explanation": chain_impact_sentence(chains_for_f),
            },
            "business_impact": impact,
            # Internal scratch fields (stripped before responding).
            "_group": _assign_group(f, chains_for_f),
            "finding": f,
        }
        prioritized.append(entry)

    # Sort the flat prioritized list (UI may also choose to render this).
    prioritized.sort(key=lambda e: (-e["priority"]["score"],
                                    -_SEV_RANK.get(e["severity"], 0)))

    fix_plan_steps = _build_fix_plan_steps(prioritized)

    # Summary counts by label.
    label_counts: dict[str, int] = {"Immediate": 0, "High": 0, "Medium": 0, "Low": 0}
    for e in prioritized:
        label_counts[e["priority"]["label"]] = label_counts.get(e["priority"]["label"], 0) + 1

    # Strip internal scratch fields before serializing.
    public_prioritized = [
        {k: v for k, v in e.items() if not k.startswith("_") and k != "finding"}
        for e in prioritized
    ]

    return {
        "asset_id": asset_id,
        "asset_name": (asset or {}).get("name") if asset else "Workspace",
        "generated_at": int(now_ts if now_ts is not None else time.time()),
        "summary": {
            "open_findings": len(prioritized),
            "chains_considered": len(chains),
            "label_counts": label_counts,
            "regressed_count": sum(
                1 for e in prioritized
                if _status(e["finding"]) == "regressed"
            ),
        },
        "prioritized_findings": public_prioritized,
        "fix_plan_steps": fix_plan_steps,
        "chains": chains,  # Echoed so the UI doesn't have to call /api/attack-chains too.
        # Tier 4 (executive_summary) consumes this block instead of re-loading
        # the asset row + attack surface — avoids duplicate DB calls.
        "_context": {
            "surface_summary": (surface or {}).get("summary") or {},
            "surface_urls": sorted(surface_urls),
            "threat_blocking_active": bool((asset or {}).get("threat_blocking_active")),
        },
    }
