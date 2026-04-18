from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import urlparse

from sitewatch.scanners.models import UnifiedFinding, finding_fingerprint


NOT_CONFIRMED = "not_externally_confirmed"

SCANNER_ID = "builtin-identity"
CATEGORY = "identity"


LOGIN_PATH_PATTERNS: tuple[str, ...] = (
    "/login",
    "/log-in",
    "/signin",
    "/sign-in",
    "/sign_in",
    "/users/sign_in",
    "/session/new",
    "/sessions/new",
    "/auth/login",
    "/account/login",
    "/customer/account/login",
    "/oauth/authorize",
)

ADMIN_PATH_PATTERNS: tuple[str, ...] = (
    "/admin",
    "/wp-admin",
    "/wp-login.php",
    "/administrator",
    "/manager",
    "/manage",
    "/cpanel",
    "/backend",
)

CONTROL_PATH_PATTERNS: tuple[str, ...] = (
    "/console",
    "/phpmyadmin",
    "/adminer",
    "/grafana",
    "/kibana",
    "/jenkins",
    "/airflow",
    "/portainer",
    "/rabbitmq",
    "/_admin",
    "/server-status",
)

DASHBOARD_PATH_PATTERNS: tuple[str, ...] = (
    "/dashboard",
    "/portal",
    "/account",
    "/my-account",
)

PASSWORD_RESET_PATH_PATTERNS: tuple[str, ...] = (
    "/password/reset",
    "/reset-password",
    "/reset_password",
    "/forgot-password",
    "/forgot_password",
    "/forgot",
    "/account/recover",
    "/users/password/new",
)

SSO_CALLBACK_PATH_PATTERNS: tuple[str, ...] = (
    "/oauth/callback",
    "/oauth2/callback",
    "/auth/callback",
    "/sso/callback",
    "/saml/acs",
    "/saml/consume",
    "/openid/callback",
    "/auth/google/callback",
    "/auth/github/callback",
    "/auth/microsoft/callback",
    "/auth/azure/callback",
    "/auth/okta/callback",
)

STAGING_HOST_MARKERS: tuple[str, ...] = (
    "staging",
    "stage",
    "preprod",
    "pre-prod",
    "uat",
    "qa-",
    "-qa",
    ".qa.",
    "test.",
    "dev.",
    "-dev.",
    ".dev.",
)

MFA_TEXT_MARKERS: tuple[str, ...] = (
    "two-factor",
    "two factor",
    "2fa",
    "multi-factor",
    "multifactor",
    "mfa code",
    "one-time code",
    "one time code",
    "verification code",
    "authenticator app",
    "totp",
    "security key",
    "webauthn",
)

SSO_TEXT_MARKERS: tuple[str, ...] = (
    "sign in with google",
    "continue with google",
    "log in with google",
    "sign in with microsoft",
    "continue with microsoft",
    "sign in with apple",
    "continue with apple",
    "sign in with github",
    "continue with github",
    "sign in with okta",
    "single sign-on",
    "single sign on",
    "sign in with sso",
    "saml login",
    "log in with saml",
)

PASSWORD_RESET_TEXT_MARKERS: tuple[str, ...] = (
    "forgot password",
    "forgot your password",
    "reset password",
    "reset your password",
    "recover account",
    "recover your account",
    "trouble signing in",
)

# Severity table — explicit, no implicit inference elsewhere.
SEVERITY_TABLE: dict[str, str] = {
    "public_login_surface": "info",
    "public_admin_surface": "high",
    "multiple_auth_surfaces": "medium",
    "exposed_staging_or_control_panel": "high",
    "auth_surface_discovered_via_js": "low",
}


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class IdentitySurface:
    url: str
    bucket: str  # login | admin | control | dashboard | password_reset | sso_callback
    discovery_source: str  # "static_html" | "js_rendered"
    posture: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class IdentityAnalysis:
    surfaces: list[IdentitySurface] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    findings: list[UnifiedFinding] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

def _normalised_path(url: str) -> str:
    try:
        parsed = urlparse(url)
    except Exception:
        return ""
    path = (parsed.path or "/").lower()
    # Strip trailing slash for prefix matching, but keep root.
    if path != "/" and path.endswith("/"):
        path = path[:-1]
    return path


def _canonical_surface_key(url: str) -> str:
    """Canonicalize a URL to scheme://host[:port]/path — dropping query and
    fragment. Two URLs differing only in query parameters resolve to the same
    identity surface (e.g. /login?next=a and /login?next=b are one surface).
    """
    try:
        parsed = urlparse(url)
    except Exception:
        return ""
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if not scheme or not host:
        return ""
    netloc = host
    if parsed.port:
        netloc = f"{host}:{parsed.port}"
    # Match classifier normalization: lowercase + strip trailing slash (except
    # root) so "/Login", "/login", and "/login/" all dedupe to one surface.
    path = (parsed.path or "/").lower()
    if path != "/" and path.endswith("/"):
        path = path[:-1]
    return f"{scheme}://{netloc}{path}"


def _path_matches(path: str, patterns: Iterable[str]) -> bool:
    for pattern in patterns:
        if path == pattern or path.startswith(pattern + "/"):
            return True
    return False


def classify_url(url: str) -> str | None:
    """Return the bucket name for a URL, or None if it isn't an identity surface.
    First match wins, in order: control > admin > sso_callback > password_reset > login > dashboard."""
    path = _normalised_path(url)
    if not path:
        return None
    if _path_matches(path, CONTROL_PATH_PATTERNS):
        return "control"
    if _path_matches(path, ADMIN_PATH_PATTERNS):
        return "admin"
    if _path_matches(path, SSO_CALLBACK_PATH_PATTERNS):
        return "sso_callback"
    if _path_matches(path, PASSWORD_RESET_PATH_PATTERNS):
        return "password_reset"
    if _path_matches(path, LOGIN_PATH_PATTERNS):
        return "login"
    if _path_matches(path, DASHBOARD_PATH_PATTERNS):
        return "dashboard"
    return None


def _host_is_staging(url: str) -> bool:
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        return False
    if not host:
        return False
    return any(marker in host for marker in STAGING_HOST_MARKERS)


# ---------------------------------------------------------------------------
# Posture signals
# ---------------------------------------------------------------------------

def _form_password_signal(forms: list[dict[str, Any]] | None) -> Any:
    """Return True if any form has a password input, False if forms were observed
    but none had a password input, NOT_CONFIRMED if no forms data is available."""
    if forms is None:
        return NOT_CONFIRMED
    if not forms:
        # We saw the page but parsed no forms — for a login surface we cannot
        # confirm a password field absence is meaningful (could be JS-only form).
        return NOT_CONFIRMED
    for form in forms:
        if form.get("has_password"):
            return True
        for inp in form.get("inputs") or []:
            if str(inp.get("type") or "").lower() == "password":
                return True
    return False


def _text_marker_signal(body: str | None, markers: Iterable[str]) -> Any:
    """Return True if any marker is present, False if body is non-empty and no
    marker found, NOT_CONFIRMED if no body is available."""
    if body is None:
        return NOT_CONFIRMED
    if not body.strip():
        return NOT_CONFIRMED
    text = body.lower()
    for marker in markers:
        if marker in text:
            return True
    return False


def _build_posture(
    *,
    static_forms: list[dict[str, Any]] | None,
    static_body: str | None,
    js_forms: list[dict[str, Any]] | None,
    js_body: str | None,
) -> dict[str, Any]:
    # Prefer static forms if available, else fall back to JS-rendered forms.
    forms = static_forms if static_forms is not None else js_forms
    # Prefer the longest available body for text marker scanning.
    body_candidates = [b for b in (static_body, js_body) if b]
    body = max(body_candidates, key=len) if body_candidates else None
    return {
        "password_field": _form_password_signal(forms),
        "mfa_marker": _text_marker_signal(body, MFA_TEXT_MARKERS),
        "sso_marker": _text_marker_signal(body, SSO_TEXT_MARKERS),
        "password_reset_marker": _text_marker_signal(body, PASSWORD_RESET_TEXT_MARKERS),
    }


# ---------------------------------------------------------------------------
# Finding builders
# ---------------------------------------------------------------------------

def _make_finding(
    *,
    rule_key: str,
    title: str,
    url: str,
    description: str,
    evidence: str,
    recommendation: str,
    metadata: dict[str, Any],
) -> UnifiedFinding:
    rule_id = f"identity.{rule_key}"
    severity = SEVERITY_TABLE.get(rule_key, "info")
    fp = finding_fingerprint(
        scanner=SCANNER_ID,
        rule_id=rule_id,
        url=url,
        title=title,
        category=CATEGORY,
        metadata=metadata,
    )
    return UnifiedFinding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        url=url,
        description=description,
        evidence=evidence,
        recommendation=recommendation,
        source=SCANNER_ID,
        scanner=SCANNER_ID,
        category=CATEGORY,
        metadata=metadata,
        confidence="medium",
        fingerprint=fp,
        remediation=recommendation,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def analyse_identity_surface(
    *,
    base_url: str,
    endpoints: Iterable[str],
    static_forms_by_url: dict[str, list[dict[str, Any]]] | None = None,
    static_body_by_url: dict[str, str] | None = None,
    js_forms_by_url: dict[str, list[dict[str, Any]]] | None = None,
    js_body_by_url: dict[str, str] | None = None,
    js_discovered_urls: set[str] | None = None,
) -> IdentityAnalysis:
    """Pure, deterministic identity-surface analysis.

    Inputs are already-collected data from the crawl and JS render phases.
    No network I/O, no auth attempts. When evidence for a posture signal is
    missing, the value is the sentinel string NOT_CONFIRMED — never None,
    False-by-guess, or "unknown".
    """
    static_forms_by_url = static_forms_by_url or {}
    static_body_by_url = static_body_by_url or {}
    js_forms_by_url = js_forms_by_url or {}
    js_body_by_url = js_body_by_url or {}
    js_discovered_urls = js_discovered_urls or set()

    # Index posture-evidence maps by canonical key (origin+path) so that
    # redirect targets and query-string variants resolve to the same surface.
    def _index_by_canonical(src: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for raw_key, value in src.items():
            ck = _canonical_surface_key(raw_key)
            if not ck:
                continue
            # First non-empty value wins — keeps deterministic.
            if ck not in out:
                out[ck] = value
        return out

    static_forms_canon = _index_by_canonical(static_forms_by_url)
    static_body_canon = _index_by_canonical(static_body_by_url)
    js_forms_canon = _index_by_canonical(js_forms_by_url)
    js_body_canon = _index_by_canonical(js_body_by_url)
    js_canonical_urls: set[str] = {
        _canonical_surface_key(u) for u in js_discovered_urls if _canonical_surface_key(u)
    }

    seen_canonical: set[str] = set()
    surfaces: list[IdentitySurface] = []

    for raw_url in endpoints:
        if not raw_url:
            continue
        canonical = _canonical_surface_key(raw_url)
        if not canonical or canonical in seen_canonical:
            continue
        seen_canonical.add(canonical)
        bucket = classify_url(raw_url)
        if bucket is None:
            continue
        discovery_source = (
            "js_rendered" if (raw_url in js_discovered_urls or canonical in js_canonical_urls)
            else "static_html"
        )
        # Look up posture data under canonical key first (which collapses redirects
        # and query variants), falling back to the raw URL for safety.
        posture = _build_posture(
            static_forms=static_forms_canon.get(canonical) or static_forms_by_url.get(raw_url),
            static_body=static_body_canon.get(canonical) or static_body_by_url.get(raw_url),
            js_forms=js_forms_canon.get(canonical) or js_forms_by_url.get(raw_url),
            js_body=js_body_canon.get(canonical) or js_body_by_url.get(raw_url),
        )
        surfaces.append(
            IdentitySurface(
                url=canonical,
                bucket=bucket,
                discovery_source=discovery_source,
                posture=posture,
            )
        )

    # Group surfaces by bucket for counts.
    buckets: dict[str, list[IdentitySurface]] = {}
    for surface in surfaces:
        buckets.setdefault(surface.bucket, []).append(surface)

    login_surfaces = buckets.get("login", [])
    admin_surfaces = buckets.get("admin", [])
    control_surfaces = buckets.get("control", [])
    dashboard_surfaces = buckets.get("dashboard", [])
    password_reset_surfaces = buckets.get("password_reset", [])
    sso_callback_surfaces = buckets.get("sso_callback", [])

    findings: list[UnifiedFinding] = []

    # 1. public_login_surface — one finding per distinct login URL (info severity).
    for s in login_surfaces:
        findings.append(_make_finding(
            rule_key="public_login_surface",
            title="Public login surface discovered",
            url=s.url,
            description=(
                "An externally reachable login surface was discovered during the crawl. "
                "Login pages are normal for many apps but should be inventoried as part "
                "of the public attack surface and protected against credential-stuffing "
                "and enumeration."
            ),
            evidence=f"Discovered URL: {s.url}\nDiscovery source: {s.discovery_source}",
            recommendation=(
                "Confirm this login surface is intended to be public. Ensure rate "
                "limiting, lockout policy, and MFA are in place. Consider IP allow-listing "
                "for any login surface that is not for general public use."
            ),
            metadata={
                "bucket": "login",
                "discovery_source": s.discovery_source,
                "posture": s.posture,
            },
        ))

    # 2. public_admin_surface — one finding per admin URL (high severity).
    for s in admin_surfaces:
        findings.append(_make_finding(
            rule_key="public_admin_surface",
            title="Publicly reachable admin surface",
            url=s.url,
            description=(
                "An administrative interface was discovered to be reachable from the "
                "public internet. Admin surfaces are high-value targets and should not "
                "be exposed without strong access controls."
            ),
            evidence=f"Discovered URL: {s.url}\nDiscovery source: {s.discovery_source}",
            recommendation=(
                "Restrict admin surfaces to a trusted network (VPN, IP allow-list, or "
                "zero-trust proxy). If public access is required, enforce MFA, IP-based "
                "rate limiting, and audit logging on every admin action."
            ),
            metadata={
                "bucket": "admin",
                "discovery_source": s.discovery_source,
                "posture": s.posture,
            },
        ))

    # 3. exposed_staging_or_control_panel — control-plane paths OR admin/login on
    #    a staging-named host (high severity, one per matching surface).
    for s in surfaces:
        is_control = s.bucket == "control"
        is_staging_auth = s.bucket in ("login", "admin", "dashboard") and _host_is_staging(s.url)
        if not (is_control or is_staging_auth):
            continue
        if is_control:
            title = "Exposed control panel reachable from the public internet"
            description = (
                "A well-known control-plane interface (e.g. database admin, monitoring "
                "console, or build server UI) was found to be reachable. These tools "
                "frequently ship with default credentials or weak auth and are a "
                "common foothold for attackers."
            )
        else:
            title = "Auth surface exposed on a staging-named host"
            description = (
                "An authentication or admin surface was discovered on a host whose name "
                "suggests a non-production environment (staging, dev, qa, etc.). "
                "Non-production environments often have weaker controls and stale data."
            )
        findings.append(_make_finding(
            rule_key="exposed_staging_or_control_panel",
            title=title,
            url=s.url,
            description=description,
            evidence=f"Discovered URL: {s.url}\nDiscovery source: {s.discovery_source}",
            recommendation=(
                "Place this interface behind a VPN or IP allow-list. If it must remain "
                "reachable, enforce MFA and review access logs regularly. Production "
                "systems should never share authentication surface with staging hosts."
            ),
            metadata={
                "bucket": s.bucket,
                "discovery_source": s.discovery_source,
                "trigger": "control_panel" if is_control else "staging_host",
                "posture": s.posture,
            },
        ))

    # 4. multiple_auth_surfaces — emit once when more than one distinct login URL
    #    is discovered (medium severity). Do not double-count duplicates on the
    #    same path with different query strings — already de-duplicated above.
    if len(login_surfaces) > 1:
        urls = [s.url for s in login_surfaces]
        findings.append(_make_finding(
            rule_key="multiple_auth_surfaces",
            title="Multiple distinct login surfaces discovered",
            url=login_surfaces[0].url,
            description=(
                "More than one externally reachable login surface was found on this "
                "asset. Multiple auth entry points enlarge the attack surface and "
                "complicate detection of credential-stuffing campaigns."
            ),
            evidence="Login surfaces:\n" + "\n".join(f"- {u}" for u in urls),
            recommendation=(
                "Consolidate authentication entry points where possible. If multiple "
                "surfaces are intentional (e.g. customer vs admin login), ensure each "
                "has its own monitoring and rate-limit policy."
            ),
            metadata={
                "count": len(login_surfaces),
                "urls": urls,
            },
        ))

    # 5. auth_surface_discovered_via_js — emit once per JS-rendered auth surface
    #    that wasn't visible in the static HTML (low severity).
    js_only_auth = [
        s for s in surfaces
        if s.bucket in ("login", "admin", "dashboard", "password_reset")
        and s.discovery_source == "js_rendered"
    ]
    for s in js_only_auth:
        findings.append(_make_finding(
            rule_key="auth_surface_discovered_via_js",
            title="Auth surface only visible after JavaScript rendering",
            url=s.url,
            description=(
                "An identity surface was discovered only after rendering JavaScript "
                "in a headless browser, meaning it would be invisible to a basic "
                "static crawl. This commonly hides legitimate routes from attack-surface "
                "inventories — and from defenders."
            ),
            evidence=f"Discovered URL: {s.url}\nDiscovery source: js_rendered",
            recommendation=(
                "Ensure JS-rendered auth routes are included in your own asset and "
                "attack-surface inventories. Consider providing a server-rendered "
                "fallback so monitoring tools can see the route."
            ),
            metadata={
                "bucket": s.bucket,
                "discovery_source": "js_rendered",
                "posture": s.posture,
            },
        ))

    # ── Build summary ──────────────────────────────────────────────────────
    observed_signals = {
        "password_field": _aggregate_signal(s.posture.get("password_field") for s in login_surfaces + admin_surfaces),
        "mfa_marker": _aggregate_signal(s.posture.get("mfa_marker") for s in login_surfaces + admin_surfaces),
        "sso_marker": _aggregate_signal(s.posture.get("sso_marker") for s in login_surfaces + admin_surfaces),
        "password_reset_marker": _aggregate_signal(
            s.posture.get("password_reset_marker") for s in login_surfaces + admin_surfaces + password_reset_surfaces
        ),
    }
    summary = {
        "base_url": base_url,
        "login_surface_count": len(login_surfaces),
        "admin_surface_count": len(admin_surfaces),
        "control_surface_count": len(control_surfaces),
        "dashboard_surface_count": len(dashboard_surfaces),
        "password_reset_surface_count": len(password_reset_surfaces),
        "sso_callback_count": len(sso_callback_surfaces),
        "js_discovered_auth_count": len(js_only_auth),
        "observed_signals": observed_signals,
        "surfaces": [
            {
                "url": s.url,
                "bucket": s.bucket,
                "discovery_source": s.discovery_source,
                "posture": s.posture,
            }
            for s in surfaces
        ],
        "finding_count": len(findings),
    }

    return IdentityAnalysis(surfaces=surfaces, summary=summary, findings=findings)


def _aggregate_signal(values: Iterable[Any]) -> Any:
    """Aggregate a per-surface signal across all surfaces.
    Returns True if any True observed; False if none True and at least one False
    observed; NOT_CONFIRMED if no surface had a confirmed observation."""
    saw_false = False
    for value in values:
        if value is True:
            return True
        if value is False:
            saw_false = True
    if saw_false:
        return False
    return NOT_CONFIRMED
