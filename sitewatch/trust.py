"""Trust scoring engine — Step 10.

Pure functions that compute the Security Proof & Trust Layer:

- ``compute_scorecard``  : overall A–F grade plus three component scores
                          (vulnerabilities / identity exposure / protection).
- ``compute_compliance`` : four PASS/WARNING/FAIL categories.
- ``compute_snapshot``   : a client-safe payload (no IPs, no internal IDs,
                          no raw scanner output) suitable for a public share.
- ``compute_weekly``     : last-7-days summary (changes, fixes, regressions,
                          blocked threats, new findings).
- ``capture_snapshot``   : write the current scorecard to ``trust_snapshots``
                          so future runs can compute trends.

Honesty constraints baked in:
    * Confidence is derived from how many scans the asset has and how recent
      the last one is — never hard-coded "high".
    * Trend is computed against an actual prior snapshot. If none exists the
      trend is "new", not "improving".
    * The snapshot view strips everything technical: no IPs, no raw payloads,
      no scanner names, no asset IDs. Only the user-facing summary is shared.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any


# Severity weights for the vulnerability score. These are intentionally
# steep — a single critical finding should not be hidden behind a swarm of
# info-level noise.
_SEV_WEIGHTS = {
    "critical": 25,
    "high": 10,
    "medium": 4,
    "low": 1,
    "info": 0,
}

# Categories considered "identity exposure" (auth surface, admin surface,
# leaked credentials / tokens, weak session config, etc.).
_IDENTITY_CATEGORIES = {
    "auth", "authentication", "admin", "session", "cookies",
    "credential", "credentials", "secret", "exposure", "leak",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        # SiteWatch stores UTC ISO 8601 — usually with trailing 'Z', sometimes
        # with explicit '+00:00', and occasionally with milliseconds. Use
        # fromisoformat (3.11+) which handles all of those without losing
        # precision. Fall back to a tolerant strptime as last resort.
        s = str(value).strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(s)
        except ValueError:
            dt = datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S")
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (ValueError, TypeError):
        return None


def _grade(score: int) -> str:
    score = max(0, min(100, int(score)))
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def confidence_label(scan_count: int, days_since_last_scan: float | None) -> str:
    """High = ≥3 scans AND last ≤7d. Medium = ≥1 scan AND last ≤30d. Else limited."""
    if scan_count >= 3 and days_since_last_scan is not None and days_since_last_scan <= 7:
        return "high"
    if scan_count >= 1 and days_since_last_scan is not None and days_since_last_scan <= 30:
        return "medium"
    return "limited"


def _confidence_text(label: str) -> str:
    return {
        "high": "High visibility — recent and repeated scans.",
        "medium": "Medium visibility — scanned, but not recently or not deeply.",
        "limited": "Limited visibility — too few scans to be confident.",
    }.get(label, "Limited visibility.")


def _trend(current: int, previous: int | None) -> str:
    if previous is None:
        return "new"
    delta = current - previous
    if delta >= 5:
        return "improving"
    if delta <= -5:
        return "worsening"
    return "stable"


# ---------------------------------------------------------------------------
# Score components
# ---------------------------------------------------------------------------

def _score_vulnerabilities(findings: list[dict[str, Any]]) -> tuple[int, dict[str, int]]:
    """Returns (score 0..100, severity_counts).

    Score starts at 100 and subtracts severity-weighted points; floors at 0.
    """
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    penalty = 0
    for f in findings:
        sev = (f.get("severity") or "info").lower()
        if sev not in counts:
            sev = "info"
        counts[sev] += 1
        penalty += _SEV_WEIGHTS.get(sev, 0)
    score = max(0, 100 - penalty)
    return score, counts


def _score_identity(findings: list[dict[str, Any]]) -> tuple[int, int]:
    """Returns (score 0..100, identity_finding_count)."""
    relevant = [
        f for f in findings
        if (f.get("category") or "").lower() in _IDENTITY_CATEGORIES
        or "login" in (f.get("title") or "").lower()
        or "password" in (f.get("title") or "").lower()
    ]
    high_or_worse = sum(
        1 for f in relevant
        if (f.get("severity") or "").lower() in ("critical", "high")
    )
    medium = sum(
        1 for f in relevant
        if (f.get("severity") or "").lower() == "medium"
    )
    # A single critical/high identity issue is a 40-point hit.
    penalty = high_or_worse * 40 + medium * 10
    score = max(0, 100 - penalty)
    return score, len(relevant)


def _score_protection(asset: dict[str, Any] | None, blocked_24h: int) -> tuple[int, str]:
    """Returns (score 0..100, status_text).

    Workspace-level: just rewards active blocks on the SiteWatch surface.
    Per-asset:       rewards the user-toggled protection flags.
    """
    if asset is None:
        if blocked_24h >= 5:
            return 90, "Active — blocking traffic on the dashboard."
        if blocked_24h >= 1:
            return 75, "Active — minor blocking activity."
        return 60, "Engine running, no recent blocks."
    enabled = bool(asset.get("protection_enabled"))
    blocking = bool(asset.get("threat_blocking_active"))
    provider = (asset.get("protection_provider") or "").strip()
    if enabled and blocking and provider:
        return 95, f"Protected by {provider}."
    if enabled and blocking:
        return 85, "Protection active."
    if enabled:
        return 65, "Protection installed but not actively blocking."
    return 30, "No active protection on this asset."


# ---------------------------------------------------------------------------
# Confidence inputs
# ---------------------------------------------------------------------------

def _scan_signal(db, asset_id: int | None) -> tuple[int, float | None]:
    """Returns (scan_count, days_since_last_scan)."""
    if asset_id is None:
        try:
            scans = db.list_scans() or []
        except Exception:
            scans = []
        count = len(scans)
        last_dt = None
        for s in scans:
            dt = _parse_iso(s.get("completed_at") or s.get("created_at"))
            if dt and (last_dt is None or dt > last_dt):
                last_dt = dt
    else:
        try:
            scans = db.list_scans(int(asset_id)) or []
        except Exception:
            scans = []
        count = len(scans)
        last_dt = None
        for s in scans:
            dt = _parse_iso(s.get("completed_at") or s.get("created_at"))
            if dt and (last_dt is None or dt > last_dt):
                last_dt = dt
    days = None
    if last_dt is not None:
        days = (_utc_now() - last_dt).total_seconds() / 86400.0
    return count, days


# ---------------------------------------------------------------------------
# Public: scorecard
# ---------------------------------------------------------------------------

def _findings_for(db, asset_id: int | None) -> list[dict[str, Any]]:
    if asset_id is None:
        return db.list_open_findings_all() or []
    return db.list_open_findings_for_asset(int(asset_id)) or []


def _asset_for(db, asset_id: int | None) -> dict[str, Any] | None:
    if asset_id is None:
        return None
    try:
        return db.get_asset(int(asset_id))
    except Exception:
        return None


def compute_scorecard(db, asset_id: int | None = None) -> dict[str, Any]:
    asset = _asset_for(db, asset_id)
    findings = _findings_for(db, asset_id)
    # Blocked threats on the SiteWatch surface in the last 24h. Asset-scoped
    # rows are rare (engine is workspace-wide) so we always report the global
    # number — explicitly labelled in the snapshot copy.
    since_24h = _iso(_utc_now() - timedelta(hours=24))
    blocked_24h = db.count_blocked_events_since(None, since_24h)

    vuln_score, sev_counts = _score_vulnerabilities(findings)
    id_score, id_count = _score_identity(findings)
    prot_score, prot_text = _score_protection(asset, blocked_24h)

    # Defensive clamp: weights sum to 1.0 today but if anyone tweaks them the
    # output must still fit the 0–100 contract that the UI / grade fn assumes.
    overall = max(0, min(100, round((vuln_score * 0.5) + (id_score * 0.3) + (prot_score * 0.2))))

    scan_count, days_since = _scan_signal(db, asset_id)
    confidence = confidence_label(scan_count, days_since)

    # Trend: compare each component against the snapshot taken ~7d ago.
    week_ago = _iso(_utc_now() - timedelta(days=7))
    prior = db.get_trust_snapshot_before(asset_id, week_ago)

    def _t(curr: int, key: str) -> str:
        return _trend(curr, prior.get(key) if prior else None)

    return {
        "asset_id": asset_id,
        "asset_name": (asset.get("name") if asset else "Workspace"),
        "captured_at": _iso(_utc_now()),
        "overall": {
            "score": overall,
            "grade": _grade(overall),
            "trend": _t(overall, "overall_score"),
        },
        "components": [
            {
                "key": "vulnerabilities",
                "label": "Vulnerabilities",
                "score": vuln_score,
                "grade": _grade(vuln_score),
                "trend": _t(vuln_score, "vuln_score"),
                "detail": {
                    "critical": sev_counts["critical"],
                    "high": sev_counts["high"],
                    "medium": sev_counts["medium"],
                    "low": sev_counts["low"],
                    "info": sev_counts["info"],
                },
            },
            {
                "key": "identity_exposure",
                "label": "Identity Exposure",
                "score": id_score,
                "grade": _grade(id_score),
                "trend": _t(id_score, "identity_score"),
                "detail": {"identity_findings": id_count},
            },
            {
                "key": "protection",
                "label": "Protection Status",
                "score": prot_score,
                "grade": _grade(prot_score),
                "trend": _t(prot_score, "protection_score"),
                "detail": {
                    "blocked_24h": blocked_24h,
                    "status_text": prot_text,
                    "asset_enabled": bool(asset.get("protection_enabled")) if asset else None,
                    "asset_provider": (asset.get("protection_provider") or "") if asset else "",
                },
            },
        ],
        "confidence": {
            "label": confidence,
            "text": _confidence_text(confidence),
            "scan_count": scan_count,
            "days_since_last_scan": (
                round(days_since, 1) if days_since is not None else None
            ),
        },
    }


# ---------------------------------------------------------------------------
# Public: compliance categories
# ---------------------------------------------------------------------------

def compute_compliance(db, asset_id: int | None = None) -> list[dict[str, Any]]:
    findings = _findings_for(db, asset_id)
    asset = _asset_for(db, asset_id)

    def by_sev(items: list[dict[str, Any]]) -> dict[str, int]:
        out = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in items:
            sev = (f.get("severity") or "info").lower()
            if sev not in out:
                sev = "info"
            out[sev] += 1
        return out

    auth_items = [
        f for f in findings
        if (f.get("category") or "").lower() in _IDENTITY_CATEGORIES
    ]
    auth_sev = by_sev(auth_items)
    if auth_sev["critical"] or auth_sev["high"]:
        auth_status = "FAIL"
        auth_reason = (
            f"{auth_sev['critical'] + auth_sev['high']} unresolved authentication "
            "or identity issue(s)."
        )
    elif auth_sev["medium"]:
        auth_status = "WARNING"
        auth_reason = f"{auth_sev['medium']} medium-severity identity issue(s)."
    else:
        auth_status = "PASS"
        auth_reason = "No outstanding authentication issues found."

    exposure_items = [
        f for f in findings
        if (f.get("category") or "").lower() in {
            "exposure", "leak", "directory listing", "disclosure",
            "fingerprinting", "info", "information_disclosure",
        }
    ]
    exposure_sev = by_sev(exposure_items)
    if exposure_sev["critical"]:
        exposure_status = "FAIL"
        exposure_reason = "Sensitive data or admin surface exposed."
    elif exposure_sev["high"] or exposure_sev["medium"] >= 3:
        exposure_status = "WARNING"
        exposure_reason = "Notable exposure surface findings."
    else:
        exposure_status = "PASS"
        exposure_reason = "Exposure surface looks contained."

    overall_sev = by_sev(findings)
    if overall_sev["critical"]:
        vuln_status = "FAIL"
        vuln_reason = f"{overall_sev['critical']} critical finding(s) open."
    elif overall_sev["high"]:
        vuln_status = "WARNING"
        vuln_reason = f"{overall_sev['high']} high-severity finding(s) open."
    else:
        vuln_status = "PASS"
        vuln_reason = "No critical or high-severity findings open."

    if asset is not None:
        if asset.get("protection_enabled") and asset.get("threat_blocking_active"):
            prot_status = "PASS"
            prot_reason = (
                f"Protection active via {asset.get('protection_provider') or 'provider'}."
            )
        elif asset.get("protection_enabled"):
            prot_status = "WARNING"
            prot_reason = "Protection installed but not actively blocking."
        else:
            prot_status = "FAIL"
            prot_reason = "No active protection installed on this asset."
    else:
        # Workspace level: judge by whether the dashboard's defense engine
        # has produced any blocks recently.
        since_24h = _iso(_utc_now() - timedelta(hours=24))
        blocked_24h = db.count_blocked_events_since(None, since_24h)
        if blocked_24h >= 1:
            prot_status = "PASS"
            prot_reason = f"Defense engine blocked {blocked_24h} request(s) in the last 24 hours."
        else:
            prot_status = "WARNING"
            prot_reason = "Defense engine running, but no blocks in the last 24 hours."

    return [
        {"key": "authentication", "label": "Authentication Security",
         "status": auth_status, "reason": auth_reason},
        {"key": "exposure_surface", "label": "Exposure Surface",
         "status": exposure_status, "reason": exposure_reason},
        {"key": "vulnerability_posture", "label": "Vulnerability Posture",
         "status": vuln_status, "reason": vuln_reason},
        {"key": "active_protection", "label": "Active Protection",
         "status": prot_status, "reason": prot_reason},
    ]


# ---------------------------------------------------------------------------
# Public: shareable client-safe snapshot
# ---------------------------------------------------------------------------

_TITLE_TAIL_RE = re.compile(
    r"\s+(?:at|on|for|in)\s+(?:https?://|ftp://|www\.|/|\d{1,3}(?:\.\d{1,3}){3})",
    re.IGNORECASE,
)


def _safe_finding_title(title: str) -> str:
    """Strip URLs, IPs, and request payloads from a finding title so it stays
    presentable to a non-technical client. Only truncates when an English
    preposition is followed by clearly technical content (URL, path, or IP) —
    natural phrasings like "SQL Injection on login page" stay intact."""
    if not title:
        return "Security finding"
    safe = _TITLE_TAIL_RE.split(title, maxsplit=1)[0]
    safe = safe.split(" — ")[0].split(" -- ")[0]
    return safe.strip()[:120] or "Security finding"


def compute_snapshot(db, asset_id: int) -> dict[str, Any] | None:
    """Client-safe view of one asset's trust posture."""
    asset = _asset_for(db, int(asset_id))
    if asset is None:
        return None
    scorecard = compute_scorecard(db, int(asset_id))
    compliance = compute_compliance(db, int(asset_id))
    findings = _findings_for(db, int(asset_id))

    # Top risks: critical/high, dedup'd by safe title.
    seen: set[str] = set()
    key_risks: list[dict[str, str]] = []
    for f in findings:
        sev = (f.get("severity") or "").lower()
        if sev not in ("critical", "high"):
            continue
        safe = _safe_finding_title(f.get("title") or "")
        if safe.lower() in seen:
            continue
        seen.add(safe.lower())
        key_risks.append({"title": safe, "severity": sev})
        if len(key_risks) >= 5:
            break

    # Actions taken — recent finding status changes that improved posture.
    since = _iso(_utc_now() - timedelta(days=14))
    transitions = db.count_findings_by_status_change_since(int(asset_id), since)

    actions_taken: list[str] = []
    if transitions["fixed"]:
        actions_taken.append(f"{transitions['fixed']} issue(s) fixed and verified")
    if transitions["in_progress"]:
        actions_taken.append(f"{transitions['in_progress']} issue(s) in remediation")
    blocked_24h = scorecard["components"][2]["detail"]["blocked_24h"]
    if blocked_24h:
        actions_taken.append(f"{blocked_24h} hostile request(s) blocked in the last 24 hours")
    if not actions_taken:
        actions_taken.append("Continuous monitoring is active")

    last_scan_at = asset.get("last_scan_at") or ""

    return {
        "asset_name": asset.get("name") or asset.get("hostname") or "Website",
        "asset_label": asset.get("hostname") or "",
        "captured_at": scorecard["captured_at"],
        "last_scan_at": last_scan_at,
        "score": scorecard["overall"],
        "components": [
            {"label": c["label"], "grade": c["grade"], "score": c["score"]}
            for c in scorecard["components"]
        ],
        "compliance": [
            {"label": c["label"], "status": c["status"]}
            for c in compliance
        ],
        "key_risks": key_risks,
        "actions_taken": actions_taken,
        "protection": {
            "active": bool(
                (asset.get("protection_enabled") or 0)
                and (asset.get("threat_blocking_active") or 0)
            ),
            "provider": asset.get("protection_provider") or "",
        },
        "confidence": scorecard["confidence"],
    }


# ---------------------------------------------------------------------------
# Public: weekly summary
# ---------------------------------------------------------------------------

def compute_weekly(db, asset_id: int | None = None) -> dict[str, Any]:
    since_dt = _utc_now() - timedelta(days=7)
    since = _iso(since_dt)
    transitions = db.count_findings_by_status_change_since(asset_id, since)
    blocked = db.count_blocked_events_since(asset_id, since)

    snapshots = db.list_trust_snapshots_since(asset_id, since)
    score_changes: list[dict[str, Any]] = []
    if snapshots:
        first = snapshots[0]
        last = snapshots[-1]
        score_changes.append({
            "label": "Overall score",
            "from": int(first.get("overall_score") or 0),
            "to": int(last.get("overall_score") or 0),
        })

    asset = _asset_for(db, asset_id)
    return {
        "asset_id": asset_id,
        "asset_name": (asset.get("name") if asset else "Workspace"),
        "window_start": since,
        "window_end": _iso(_utc_now()),
        "fixes": transitions["fixed"],
        "regressions": transitions["regressed"],
        "new_findings": transitions["new"],
        "in_progress": transitions["in_progress"],
        "blocked_threats": blocked,
        "score_changes": score_changes,
        "snapshot_count": len(snapshots),
    }


# ---------------------------------------------------------------------------
# Public: capture (persist a snapshot row used for trend lines)
# ---------------------------------------------------------------------------

def capture_snapshot(db, asset_id: int | None = None) -> dict[str, Any]:
    """Compute the current scorecard and persist it. Returns the inserted row."""
    sc = compute_scorecard(db, asset_id)
    sev = sc["components"][0]["detail"]
    blocked_24h = sc["components"][2]["detail"]["blocked_24h"]
    snap_id = db.insert_trust_snapshot(
        asset_id=asset_id,
        overall_score=sc["overall"]["score"],
        overall_grade=sc["overall"]["grade"],
        vuln_score=sc["components"][0]["score"],
        identity_score=sc["components"][1]["score"],
        protection_score=sc["components"][2]["score"],
        blocked_threats_24h=int(blocked_24h or 0),
        critical_open=int(sev.get("critical") or 0),
        high_open=int(sev.get("high") or 0),
        confidence=sc["confidence"]["label"],
        payload_json=json.dumps(sc, separators=(",", ":")),
    )
    return {"id": snap_id, "scorecard": sc}
