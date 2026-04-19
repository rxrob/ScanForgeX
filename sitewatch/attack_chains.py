"""Attack-chain synthesis layer.

Turns isolated SiteWatch artifacts (open findings, regression flags, attack
surface, protection status, identity-exposure signals) into prioritized
breach narratives. Pure functions, no I/O of its own — the caller passes a
``Database`` instance and an optional ``asset_id``; everything else is
read through existing repository methods.

Each chain dict has the same shape:

    {
        "key": "stable identifier (string)",
        "title": "human-readable name",
        "severity": "critical" | "high" | "medium" | "low",
        "confidence": "high" | "medium" | "low",
        "why_it_matters": "one paragraph",
        "prerequisites": ["pre-existing condition 1", ...],
        "likely_next_step": "what an attacker does after the prerequisites hold",
        "fix_order": [
            {"step": 1, "action": "...", "ref": {...optional finding ref...}},
            ...
        ],
        "evidence": {
            "finding_ids": [...],
            "endpoint_urls": [...],
            "signals": [...],
        },
    }

The detectors are *additive* — each scans the same artifact bundle and may
emit zero or one chain. ``compute_attack_chains`` runs them all, ranks by
severity then confidence, and returns the consolidated payload.
"""
from __future__ import annotations

from typing import Any, Iterable


# Identity / auth surface — keep aligned with sitewatch.trust._IDENTITY_CATEGORIES
_IDENTITY_CATEGORIES = {
    "auth", "authentication", "admin", "session", "cookies",
    "credential", "credentials", "secret", "exposure", "leak",
}

# Severity ranking for sorting (higher = more severe).
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_CONF_RANK = {"high": 3, "medium": 2, "low": 1}

# Path fragments that indicate authentication / admin surface.
_AUTH_PATHS = (
    "/login", "/signin", "/sign-in", "/auth", "/admin",
    "/wp-admin", "/wp-login", "/manage", "/management",
    "/console", "/dashboard", "/account", "/portal",
)

# Path fragments that are obviously sensitive (config / secrets / debug).
_SENSITIVE_PATHS = (
    "/.env", "/.git", "/config", "/backup", "/dump", "/db",
    "/phpmyadmin", "/debug", "/test", "/staging", "/dev",
    "/setup", "/install", "/shell",
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _sev(f: dict[str, Any]) -> str:
    return (f.get("severity") or "info").lower()


def _category(f: dict[str, Any]) -> str:
    return (f.get("category") or "").lower()


def _is_identity(f: dict[str, Any]) -> bool:
    return _category(f) in _IDENTITY_CATEGORIES


def _gather(asset: dict[str, Any] | None,
            findings: list[dict[str, Any]],
            attack_surface: dict[str, Any]) -> dict[str, Any]:
    """Pre-bucket the input data so each detector reads from one shape."""
    by_sev: dict[str, list[dict[str, Any]]] = {
        "critical": [], "high": [], "medium": [], "low": [], "info": [],
    }
    for f in findings:
        by_sev.setdefault(_sev(f), []).append(f)

    identity_findings = [f for f in findings if _is_identity(f)]
    regressed = [f for f in findings if (f.get("remediation_status") or "").lower() == "regressed"]

    endpoints = attack_surface.get("endpoints") or []
    auth_endpoints: list[dict[str, Any]] = []
    sensitive_endpoints: list[dict[str, Any]] = []
    unencrypted_endpoints: list[dict[str, Any]] = []
    for ep in endpoints:
        url = (ep.get("url") or "").lower()
        flags = ep.get("risk_flags") or []
        if any(p in url for p in _AUTH_PATHS):
            auth_endpoints.append(ep)
        if any(p in url for p in _SENSITIVE_PATHS):
            sensitive_endpoints.append(ep)
        if "unencrypted" in flags:
            unencrypted_endpoints.append(ep)

    protection_enabled = bool(asset and asset.get("protection_enabled"))
    blocking_active = bool(asset and asset.get("threat_blocking_active"))

    return {
        "asset": asset,
        "findings": findings,
        "by_sev": by_sev,
        "identity_findings": identity_findings,
        "regressed": regressed,
        "endpoints": endpoints,
        "auth_endpoints": auth_endpoints,
        "sensitive_endpoints": sensitive_endpoints,
        "unencrypted_endpoints": unencrypted_endpoints,
        "protection_enabled": protection_enabled,
        "blocking_active": blocking_active,
    }


def _ref(f: dict[str, Any]) -> dict[str, Any]:
    """Compact, redaction-safe finding reference for ``fix_order`` entries.

    Title is run through ``trust._safe_finding_title`` so URLs, IPs, file
    paths, and request payloads that some scanners embed in raw titles never
    propagate into a chain payload — which is rendered in the same UI as
    the public-safe trust snapshot.
    """
    # Imported lazily so this module stays a leaf (trust imports nothing here).
    from sitewatch.trust import _safe_finding_title
    return {
        "finding_id": f.get("id"),
        "rule_id": f.get("rule_id"),
        "title": _safe_finding_title(f.get("title") or "")[:120],
        "severity": _sev(f),
    }


def _ep_ref(ep: dict[str, Any]) -> str:
    return ep.get("url") or ""


# ---------------------------------------------------------------------------
# Detectors — each returns a chain dict OR None
# ---------------------------------------------------------------------------
def _detect_auth_surface_unprotected(ctx: dict[str, Any]) -> dict[str, Any] | None:
    """Public login/admin surface AND no active blocking layer."""
    auth_eps = ctx["auth_endpoints"]
    if not auth_eps:
        return None
    if ctx["blocking_active"]:
        return None  # protection layer is the mitigation

    severity = "high"
    if not ctx["protection_enabled"] and len(auth_eps) >= 2:
        severity = "critical"

    fix_order = [
        {"step": 1,
         "action": "Enable active threat blocking on this asset (deploy or activate the protection provider)."},
        {"step": 2,
         "action": "Rate-limit and add bot/abuse defense to the login/admin endpoints listed in evidence."},
        {"step": 3,
         "action": "Require MFA on all admin authentication paths."},
    ]
    return {
        "key": "auth_surface_unprotected",
        "title": "Public login/admin surface without active defense",
        "severity": severity,
        "confidence": "high" if len(auth_eps) >= 2 else "medium",
        "why_it_matters": (
            "An exposed authentication or admin URL is the single most "
            "common entry point for credential stuffing and brute-force "
            "takeover. With no active blocking layer in place, an attacker "
            "can attempt thousands of logins before any defense fires."
        ),
        "prerequisites": [
            f"{len(auth_eps)} login/admin endpoint(s) reachable from the public internet",
            "No active threat-blocking layer in front of those endpoints",
        ],
        "likely_next_step": (
            "Credential stuffing or password-spray against the discovered "
            "login surface, followed by session hijack / lateral movement "
            "if a single account compromises."
        ),
        "fix_order": fix_order,
        "evidence": {
            "finding_ids": [],
            "endpoint_urls": [_ep_ref(ep) for ep in auth_eps[:10]],
            "signals": [
                f"protection_enabled={ctx['protection_enabled']}",
                f"threat_blocking_active={ctx['blocking_active']}",
            ],
        },
    }


def _detect_regression_chain(ctx: dict[str, Any]) -> dict[str, Any] | None:
    """A fix that came back open, plus any other identity-surface change."""
    if not ctx["regressed"]:
        return None
    # Only chain if there's another open identity issue OR an auth endpoint —
    # otherwise the regression alone is just a single finding.
    other_id_findings = [f for f in ctx["identity_findings"]
                         if (f.get("remediation_status") or "").lower() != "regressed"]
    if not other_id_findings and not ctx["auth_endpoints"]:
        return None

    sev = "high"
    # Regressions touching identity / auth are critical — same hole twice.
    regressed_ids = [f for f in ctx["regressed"] if _is_identity(f)]
    if regressed_ids:
        sev = "critical"

    refs = [_ref(f) for f in ctx["regressed"]]
    fix_order = [
        {"step": 1,
         "action": "Re-open the regressed ticket(s) and confirm the root-cause patch was deployed (not just the symptom)."},
        {"step": 2,
         "action": "Add a regression test for the regressed rule_id so the next deploy catches it automatically."},
    ]
    if other_id_findings:
        fix_order.append({"step": 3,
                          "action": "Triage the related identity-surface finding(s) listed in evidence — same attack pattern is now reachable from a second angle."})
    return {
        "key": "regression_chain",
        "title": "Previously-fixed finding has regressed",
        "severity": sev,
        "confidence": "high",
        "why_it_matters": (
            "When a previously closed finding reappears, attacker tooling "
            "that already worked against this asset will work again. "
            "Regressions also often signal a deployment process gap — the "
            "fix never made it to production, or a code-revert undid it."
        ),
        "prerequisites": [
            f"{len(ctx['regressed'])} regressed finding(s) currently open",
            ("Identity surface still reachable" if other_id_findings or ctx["auth_endpoints"]
             else "Other related findings still open"),
        ],
        "likely_next_step": (
            "Replay the original exploit path. Public PoCs and prior incident "
            "reports usually still apply unchanged."
        ),
        "fix_order": fix_order,
        "evidence": {
            "finding_ids": [f.get("id") for f in ctx["regressed"]],
            "endpoint_urls": [_ep_ref(ep) for ep in ctx["auth_endpoints"][:5]],
            "signals": [f"regressed_count={len(ctx['regressed'])}",
                        f"regressed_identity_count={len(regressed_ids)}"],
        },
    }


def _detect_compounded_identity(ctx: dict[str, Any]) -> dict[str, Any] | None:
    """Multiple medium identity-exposure findings combine into high practical risk."""
    mediums = [f for f in ctx["identity_findings"] if _sev(f) == "medium"]
    lows = [f for f in ctx["identity_findings"] if _sev(f) == "low"]
    if len(mediums) < 2:
        return None
    sev = "high" if len(mediums) >= 3 else "medium"
    return {
        "key": "compounded_identity_exposure",
        "title": "Multiple identity-surface weaknesses combine into a high-risk path",
        "severity": sev,
        "confidence": "medium" if len(mediums) >= 3 else "low",
        "why_it_matters": (
            "Individually each of these is medium severity — together they "
            "give an attacker a credible chain: gather one signal (cookie "
            "config, exposed admin path, leaked banner), then exploit the "
            "next. Defenders triaging by severity often deprioritise these "
            "and miss the combined risk."
        ),
        "prerequisites": [
            f"{len(mediums)} medium-severity identity finding(s) open",
            f"{len(lows)} low-severity identity finding(s) open" if lows else "",
        ],
        "likely_next_step": (
            "Combine the signals: for example, fingerprint the auth provider, "
            "enumerate valid usernames via login-error differences, then "
            "session-fixate using a missing cookie flag."
        ),
        "fix_order": [
            {"step": 1, "action": "Group these findings into a single hardening sprint instead of triaging individually.",
             "ref": _ref(mediums[0])},
            {"step": 2, "action": "Fix the most reachable one first — usually the cookie/session config.",
             "ref": _ref(mediums[0])},
            {"step": 3, "action": "Re-scan after fixes to confirm score lift on the identity component."},
        ],
        "evidence": {
            "finding_ids": [f.get("id") for f in mediums],
            "endpoint_urls": [],
            "signals": [f"identity_medium_count={len(mediums)}",
                        f"identity_low_count={len(lows)}"],
        },
    }


def _detect_sensitive_endpoint_exposed(ctx: dict[str, Any]) -> dict[str, Any] | None:
    """Sensitive paths (.env, /config, /backup) reachable in passive scan."""
    eps = ctx["sensitive_endpoints"]
    if not eps:
        return None
    sev = "critical"
    return {
        "key": "sensitive_endpoint_exposed",
        "title": "Sensitive operational endpoint reachable on the public surface",
        "severity": sev,
        "confidence": "high",
        "why_it_matters": (
            "Configuration, backup, or debug endpoints often expose "
            "secrets, internal architecture, or direct database access. "
            "These are typically the first paths attacker tooling probes "
            "after discovering an asset."
        ),
        "prerequisites": [
            f"{len(eps)} sensitive path(s) discovered by the passive scanner",
        ],
        "likely_next_step": (
            "Pull configuration/backup contents, extract secrets or "
            "credentials, then pivot into the application or its database."
        ),
        "fix_order": [
            {"step": 1, "action": "Block the sensitive paths at the edge (CDN/WAF rule)."},
            {"step": 2, "action": "Remove the sensitive files from the public document root."},
            {"step": 3, "action": "Rotate any secret that may have been served."},
        ],
        "evidence": {
            "finding_ids": [],
            "endpoint_urls": [_ep_ref(ep) for ep in eps[:10]],
            "signals": [f"sensitive_endpoint_count={len(eps)}"],
        },
    }


def _detect_credential_interception(ctx: dict[str, Any]) -> dict[str, Any] | None:
    """Unencrypted endpoint AND any identity finding = creds-on-the-wire risk."""
    if not ctx["unencrypted_endpoints"]:
        return None
    if not ctx["identity_findings"]:
        return None
    sev = "high"
    return {
        "key": "credential_interception",
        "title": "Credentials may travel over an unencrypted channel",
        "severity": sev,
        "confidence": "medium",
        "why_it_matters": (
            "When part of the surface still serves over plaintext HTTP and "
            "identity surface exists in scope, an on-path attacker can "
            "capture session tokens or credentials in transit. HSTS does "
            "not protect first-visit traffic."
        ),
        "prerequisites": [
            f"{len(ctx['unencrypted_endpoints'])} HTTP (non-HTTPS) endpoint(s) reachable",
            f"{len(ctx['identity_findings'])} identity-surface finding(s) open",
        ],
        "likely_next_step": (
            "Passive interception on a shared network (cafe wifi, hotel wifi, "
            "rogue tower) to capture cookies or credentials, then session "
            "replay against the HTTPS surface."
        ),
        "fix_order": [
            {"step": 1, "action": "Force HTTPS on every endpoint — HTTP→HTTPS 301 plus HSTS preload."},
            {"step": 2, "action": "Set the Secure flag on every authentication cookie."},
        ],
        "evidence": {
            "finding_ids": [f.get("id") for f in ctx["identity_findings"][:5]],
            "endpoint_urls": [_ep_ref(ep) for ep in ctx["unencrypted_endpoints"][:10]],
            "signals": [f"unencrypted_endpoint_count={len(ctx['unencrypted_endpoints'])}"],
        },
    }


_DETECTORS = (
    _detect_auth_surface_unprotected,
    _detect_regression_chain,
    _detect_compounded_identity,
    _detect_sensitive_endpoint_exposed,
    _detect_credential_interception,
)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def synthesize(asset: dict[str, Any] | None,
               findings: list[dict[str, Any]],
               attack_surface: dict[str, Any]) -> list[dict[str, Any]]:
    """Pure function — easy to unit-test with synthetic input."""
    ctx = _gather(asset, findings, attack_surface)
    chains: list[dict[str, Any]] = []
    for det in _DETECTORS:
        try:
            out = det(ctx)
        except Exception:
            # A buggy detector must never poison the whole report.
            continue
        if out:
            chains.append(out)
    chains.sort(key=lambda c: (-_SEV_RANK.get(c["severity"], 0),
                                -_CONF_RANK.get(c["confidence"], 0),
                                c["key"]))
    return chains


def compute_attack_chains(db, asset_id: int | None = None) -> dict[str, Any]:
    """Repository-bound entry point used by the HTTP layer.

    Reuses ``db.list_open_findings_for_asset`` / ``db.list_findings`` /
    ``db.get_attack_surface`` / ``db.get_asset`` — no new tables, no new
    queries beyond what already powers the dashboard.
    """
    asset = db.get_asset(asset_id) if asset_id is not None else None
    # Need full finding rows (severity + category + remediation_status), so
    # use list_findings rather than the trimmed list_open_findings_*.
    if asset_id is not None:
        findings = db.list_findings(asset_id=asset_id)
    else:
        findings = db.list_findings()
    # Filter to open / actionable rows. Closed-out findings shouldn't drive
    # an attack chain.
    actionable = [f for f in findings
                  if (f.get("remediation_status") or "open").lower()
                  in ("open", "in_progress", "regressed")]
    surface = db.get_attack_surface(asset_id) if hasattr(db, "get_attack_surface") else {"endpoints": []}
    chains = synthesize(asset, actionable, surface)
    return {
        "asset_id": asset_id,
        "asset_name": (asset.get("name") if asset else "Workspace"),
        "chain_count": len(chains),
        "chains": chains,
    }
