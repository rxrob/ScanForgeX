from __future__ import annotations

import hashlib
import hmac
import json
import logging
import mimetypes
import os
import re
import secrets
import subprocess
import threading
import uuid
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


# Phase 13 — surface the build identity in the rendered HTML so an
# operator can confirm which commit they are looking at without
# opening DevTools. Computed once at import time; falls back to
# "unknown" when git is not available (e.g. some deployment
# environments strip the .git directory).
def _compute_build_label() -> str:
    label_phase = os.environ.get("SW_BUILD_PHASE", "Phase 13")
    sha = os.environ.get("SW_BUILD_COMMIT", "")
    if not sha:
        try:
            sha = subprocess.check_output(
                ["git", "rev-parse", "--short", "HEAD"],
                cwd=Path(__file__).resolve().parent.parent,
                stderr=subprocess.DEVNULL,
                timeout=2,
            ).decode("utf-8").strip()
        except Exception:
            sha = "unknown"
    return f"{label_phase} / {sha}"


SW_BUILD_LABEL = _compute_build_label()
from typing import Any
import urllib.error
import urllib.request
from urllib.parse import parse_qs, quote, urlparse

_EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$")

# Status codes + Server/Via signatures that indicate a WAF/CDN is blocking us.
# Used by the /api/scans pre-flight to bail out with a friendly advisory
# before burning a scan slot on a request the origin will refuse.
WAF_BLOCK_SIGNATURES = ("cloudflare", "akamai", "sucuri", "imperva",
                        "cloudfront", "fastly", "barracuda")
WAF_BLOCK_STATUS = (401, 403, 406, 409, 429, 451, 503)


def evaluate_waf_block(status: int, headers) -> dict | None:
    """Return an evidence dict when the (status, headers) pair looks like a
    WAF/CDN block; return None otherwise. Pure function so it can be unit
    tested without spinning up the HTTP server."""
    try:
        status_i = int(status)
    except Exception:
        return None
    if status_i not in WAF_BLOCK_STATUS:
        return None
    try:
        server = (headers.get("Server") or "").lower() if headers else ""
        cf_ray = (headers.get("CF-RAY") or "") if headers else ""
        via = (headers.get("Via") or "").lower() if headers else ""
    except Exception:
        server, cf_ray, via = "", "", ""
    if cf_ray or any(sig in server for sig in WAF_BLOCK_SIGNATURES) \
            or any(sig in via for sig in WAF_BLOCK_SIGNATURES):
        evidence = {"status_code": status_i}
        if server:
            evidence["server"] = server[:120]
        if cf_ray:
            evidence["cf_ray"] = cf_ray[:80]
        return evidence
    return None


def _short_text(text: str, max_len: int = 280) -> str:
    text = (text or "").strip()
    if not text:
        return ""
    # Drop common technical noise that creeps into descriptions.
    text = re.sub(r"\s+", " ", text)
    if len(text) <= max_len:
        return text
    return text[: max_len - 1].rsplit(" ", 1)[0] + "…"


_BUSINESS_IMPACT = {
    "critical": "Could lead to data exposure, account takeover, or service disruption affecting customers.",
    "high": "Significant risk to customer trust, regulated data, or business continuity if exploited.",
    "medium": "Reduces your overall security posture and may be combined with other issues by an attacker.",
    "low": "Minor weakness — best practice gap that reduces resilience over time.",
    "info": "Informational observation — useful to be aware of, no immediate action required.",
}


def _business_impact_for(severity: str) -> str:
    return _BUSINESS_IMPACT.get(str(severity or "info").lower(), _BUSINESS_IMPACT["info"])


def _risk_summary_text(risk_rating: str, sev_counts: dict[str, int]) -> str:
    crit = int(sev_counts.get("critical", 0) or 0)
    high = int(sev_counts.get("high", 0) or 0)
    medium = int(sev_counts.get("medium", 0) or 0)
    if risk_rating == "HIGH":
        if crit:
            return (
                f"Your site currently has {crit} critical issue{'s' if crit != 1 else ''} "
                "that should be addressed quickly. These are the kinds of weaknesses that "
                "attackers actively look for, and fixing them sharply reduces your risk."
            )
        return (
            f"Several high-severity issues were identified ({high}). "
            "These represent material risk to your business and should be prioritized in the next sprint."
        )
    if risk_rating == "MEDIUM":
        return (
            "Your site is in reasonable shape, but a handful of issues were identified that are worth fixing. "
            "Most are quick wins that strengthen your overall security posture."
        )
    return (
        "Your site is in good shape — no critical or high-severity issues were found. "
        "A few minor recommendations are included to keep things tight."
    )


def _next_steps_for(risk_rating: str, sev_counts: dict[str, int]) -> list[str]:
    crit = int(sev_counts.get("critical", 0) or 0)
    high = int(sev_counts.get("high", 0) or 0)
    medium = int(sev_counts.get("medium", 0) or 0)
    steps: list[str] = []
    if crit:
        steps.append(f"Address the {crit} critical finding{'s' if crit != 1 else ''} this week — these have the highest blast radius.")
    if high:
        steps.append(f"Plan remediation for the {high} high-severity finding{'s' if high != 1 else ''} in your next sprint.")
    if medium and not crit and not high:
        steps.append(f"Group the {medium} medium-severity finding{'s' if medium != 1 else ''} into a hardening sprint.")
    steps.append("Re-run the assessment after fixes to confirm the issues are resolved.")
    if risk_rating == "LOW":
        steps.append("Consider scheduling a recurring scan so you catch regressions early.")
    return steps


def _is_valid_email(email: str) -> bool:
    return bool(_EMAIL_RE.match(email.strip())) and len(email) < 255

from sitewatch import ai_service
from sitewatch.api_contract import error_payload, response_status_for_error, with_contract_version
from sitewatch.assets import (
    default_base_url_for_host,
    generate_verification_token,
    host_within_scope,
    is_dangerous_target,
    normalize_hostname,
    scope_label,
    verification_status_label,
)
from sitewatch.auth_profiles import auth_profile_public_view, auth_secret_storage_status, normalize_auth_profile
from sitewatch.config import AppConfig
from sitewatch.db import Database, utc_now
from sitewatch.scan_manager import ScanManager
from sitewatch.scanners.models import ScanArtifact
from sitewatch.scanners.zap_report import ZapReportError, parse_zap_report
from sitewatch.verification import AUTO_METHOD, VERIFICATION_METHODS, AssetVerificationService


@dataclass(slots=True)
class AppState:
    config: AppConfig
    database: Database
    scan_manager: ScanManager
    verifier: AssetVerificationService
    static_dir: Path
    job_queue: Any = None
    logger: Any = None
    # Step 9 — Active Defense Layer engine. Instantiated in create_server.
    active_defense: Any = None


class SiteWatchHTTPServer(ThreadingHTTPServer):
    def __init__(self, server_address: tuple[str, int], state: AppState) -> None:
        super().__init__(server_address, SiteWatchHandler)
        self.state = state


ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": {
        "scan.create", "scan.view", "finding.view", "finding.status", "finding.assign",
        "finding.comment", "finding.ticket", "finding.verify", "finding.ai",
        "integration.manage",
        "schedule.manage", "channel.manage", "user.manage", "audit.view", "report.view",
        "asset.manage", "alert.manage", "report.share",
    },
    "analyst": {
        "scan.create", "scan.view", "finding.view", "finding.status", "finding.assign",
        "finding.comment", "finding.ticket", "finding.verify", "finding.ai",
        "schedule.manage",
        "channel.manage", "report.view", "asset.manage", "alert.manage", "audit.view",
        "report.share",
    },
    "developer": {
        "scan.view", "finding.view", "finding.status", "finding.comment", "finding.ai",
        "report.view", "alert.manage", "audit.view",
    },
    "viewer": {
        "scan.view", "finding.view", "report.view",
    },
    # Client portal users have NO permissions on the internal API surface.
    # They are routed through dedicated /api/client/* endpoints which check
    # tenant membership instead of role permissions.
    "client_viewer": set(),
}

# Permission for managing client tenants from the internal app.
ROLE_PERMISSIONS["admin"].add("client.manage")
ROLE_PERMISSIONS["analyst"].add("client.manage")
# Mutating background-queue actions (cancel/retry) — admin only by default.
ROLE_PERMISSIONS["admin"].add("job.manage")

# View-tier permissions: every endpoint that returns workspace data requires
# an explicit role check. Read access is granted broadly so existing roles
# keep working; sensitive surfaces (credentials, integrations, scanner inventory)
# are restricted to higher trust tiers.
for _r in ("admin", "analyst", "developer", "viewer"):
    ROLE_PERMISSIONS[_r].update({
        "asset.view", "alert.view", "schedule.view",
        "branding.view", "dashboard.view",
    })
for _r in ("admin", "analyst", "developer"):
    ROLE_PERMISSIONS[_r].update({
        "auth_profile.view", "channel.view", "scanner.view",
    })
ROLE_PERMISSIONS["admin"].add("integration.view")
ROLE_PERMISSIONS["analyst"].add("integration.view")

# super_admin (platform operator) is a strict superset of admin — it
# inherits every admin permission and additionally bypasses tenant-scope
# filters in the DB layer (see `_tenant_clause` / `user_can_access_asset`
# in sitewatch/db.py). This must be wired here so `_require_permission`
# does not 403 the operator on permission-guarded routes.
ROLE_PERMISSIONS["super_admin"] = set(ROLE_PERMISSIONS["admin"])

# Phase 5 — single source of truth for the *visible* role label. The
# stored role string ("admin", "super_admin", …) stays unchanged so
# existing audit rows / DB rows are not invalidated, but every UI
# surface should render `role_label(role)` instead so a per-tenant
# admin never looks like a platform operator.
ROLE_LABELS: dict[str, str] = {
    "super_admin": "Platform Owner",
    "admin": "Company Admin",
    "analyst": "Analyst",
    "developer": "Developer",
    "viewer": "Viewer",
    "client_viewer": "Client Viewer",
}


def role_label(role: str | None) -> str:
    return ROLE_LABELS.get(str(role or "").lower(), str(role or "").title() or "User")

PUBLIC_PATHS = {
    "/api/auth/login", "/api/auth/register", "/api/auth/me",
    # Password-reset endpoints are intentionally public — the whole
    # point is that the caller has lost their credentials.
    "/api/auth/forgot-password", "/api/auth/reset-password",
}

PUBLIC_PREFIXES: list[str] = ["/share/", "/api/client/auth/", "/client/auth/"]

SHARE_UNLOCK_COOKIE_PREFIX = "sw_share_"
SHARE_UNLOCK_TTL_SECONDS = 60 * 60 * 4  # 4 hours

# In-memory rate limiter for the public /share/* surface.
# Keyed by (bucket, ip). bucket is a string like "share_unlock" or "share_view".
_RATE_BUCKETS: dict[tuple[str, str], list[float]] = {}
_RATE_LOCK = threading.Lock()
_SHARE_SECRET_HOLDER: dict[str, bytes] = {}


def _rate_limit_check(bucket: str, ip: str, max_hits: int, window_seconds: float) -> bool:
    """Returns True if request is allowed, False if rate-limited."""
    import time as _time
    now = _time.monotonic()
    key = (bucket, ip or "")
    with _RATE_LOCK:
        hits = [t for t in _RATE_BUCKETS.get(key, []) if (now - t) < window_seconds]
        if len(hits) >= max_hits:
            _RATE_BUCKETS[key] = hits
            return False
        hits.append(now)
        _RATE_BUCKETS[key] = hits
        # opportunistic cleanup
        if len(_RATE_BUCKETS) > 5000:
            for k in list(_RATE_BUCKETS.keys())[:1000]:
                if not _RATE_BUCKETS[k] or (now - _RATE_BUCKETS[k][-1]) > window_seconds * 4:
                    _RATE_BUCKETS.pop(k, None)
    return True

SESSION_COOKIE_NAME = "sw_session"
CLIENT_SESSION_COOKIE_NAME = "sw_client"


class SiteWatchHandler(BaseHTTPRequestHandler):
    server: SiteWatchHTTPServer
    _current_user: dict[str, Any] | None

    def _extract_session_user(self) -> dict[str, Any] | None:
        cookie_header = self.headers.get("Cookie", "")
        token = ""
        for part in cookie_header.split(";"):
            part = part.strip()
            if part.startswith(f"{SESSION_COOKIE_NAME}="):
                token = part[len(SESSION_COOKIE_NAME) + 1:]
                break
        if not token:
            return None
        return self.server.state.database.validate_session(token)

    def _extract_client_session(self) -> dict[str, Any] | None:
        cookie_header = self.headers.get("Cookie", "")
        token = ""
        for part in cookie_header.split(";"):
            part = part.strip()
            if part.startswith(f"{CLIENT_SESSION_COOKIE_NAME}="):
                token = part[len(CLIENT_SESSION_COOKIE_NAME) + 1:]
                break
        if not token:
            return None
        return self.server.state.database.get_client_session(token)

    def _require_client(self) -> dict[str, Any] | None:
        session = self._extract_client_session()
        if not session:
            self._json_error(
                "unauthorized", "Client authentication required",
                category="auth", phase="request", status=HTTPStatus.UNAUTHORIZED,
            )
            return None
        return session

    def _audit_client(self, action_type: str, entity_type: str, entity_id: str = "", metadata: dict[str, Any] | None = None) -> None:
        session = self._extract_client_session()
        actor = ""
        if session:
            actor = f"client:{session.get('email','')}"
        self.server.state.database.log_audit(
            action_type, entity_type, entity_id,
            actor_user_id=None,
            actor_name=actor,
            metadata=metadata,
        )

    def _require_auth(self) -> dict[str, Any] | None:
        user = self._current_user
        if not user:
            self._json_error("unauthorized", "Authentication required", category="auth", phase="request", status=HTTPStatus.UNAUTHORIZED)
            return None
        return user

    def _require_permission(self, permission: str) -> dict[str, Any] | None:
        user = self._require_auth()
        if not user:
            self._log_auth_denied(permission, reason="unauthenticated")
            return None
        perms = ROLE_PERMISSIONS.get(user["role"], set())
        if permission not in perms:
            self._log_auth_denied(permission, reason="insufficient_role", user=user)
            self._json_error("forbidden", "Insufficient permissions", category="auth", phase="request", status=HTTPStatus.FORBIDDEN)
            return None
        return user

    def _log_auth_denied(self, permission: str, *, reason: str, user: dict[str, Any] | None = None) -> None:
        try:
            from sitewatch.logging_setup import log_warn
            logger = getattr(self.server.state, "logger", None)
            if logger is None:
                import logging as _logging
                logger = _logging.getLogger("sitewatch.http")
            log_warn(
                logger,
                "AUTH_DENIED",
                "permission check failed",
                user=(user or {}).get("email", "anonymous"),
                role=(user or {}).get("role", "none"),
                permission=permission or "-",
                route=self.path,
                method=self.command,
                reason=reason,
            )
        except Exception:
            pass

    def _audit(self, action_type: str, entity_type: str, entity_id: str = "", metadata: dict[str, Any] | None = None) -> None:
        user = self._current_user
        self.server.state.database.log_audit(
            action_type, entity_type, entity_id,
            actor_user_id=user["user_id"] if user else None,
            actor_name=user.get("name", "") if user else "",
            metadata=metadata,
        )

    def _actor_id(self) -> str:
        user = self._current_user
        if user:
            return str(user["user_id"])
        return "local-operator"

    def _actor_name(self) -> str:
        user = self._current_user
        if user:
            return user.get("name", "")
        return "local-operator"

    def _safe_dispatch(self, fn, parsed) -> None:
        try:
            fn(parsed)
        except Exception as exc:
            try:
                from sitewatch.logging_setup import log_error
                log_error(
                    self.server.state.logger,
                    "HTTP_ERROR",
                    "unhandled dispatcher exception",
                    method=self.command,
                    route=self.path,
                    error=str(exc),
                    exc_info=True,
                )
            except Exception:
                pass
            try:
                self._json_error(
                    "internal_error",
                    "Something went wrong on our side. Please try again.",
                    category="server",
                    phase="request",
                    status=HTTPStatus.INTERNAL_SERVER_ERROR,
                )
            except Exception:
                pass

    # Step 9 — Active Defense gate. Returns True if the request was handled
    # (blocked + responded) and the dispatcher should bail out. False means
    # "continue normally". Authenticated dashboard users bypass blocks (so
    # an admin who locks their own IP via a buggy script can recover from
    # another tab); auto-blocked IPs hitting unauthenticated endpoints get a
    # 403 with a small JSON body.
    def _active_defense_gate(self, parsed) -> bool:
        engine = getattr(self.server.state, "active_defense", None)
        if engine is None:
            return False
        ip = self._client_ip()
        ua = self.headers.get("User-Agent", "") or ""
        method = self.command or ""
        path = parsed.path or ""
        # Engine-management endpoints and the login endpoint itself must
        # always be reachable so an operator can recover. (The login path
        # still feeds record_failed_login on bad attempts, so a true
        # brute-forcer keeps getting auto-blocked downstream.)
        if path.startswith("/api/protection") or path == "/api/auth/login":
            return False
        is_auth = bool(self._current_user)
        decision = engine.evaluate_request(
            ip=ip, method=method, path=path, user_agent=ua,
            is_authenticated=is_auth,
        )
        if decision.skip_logging:
            return False
        if decision.blocked:
            engine.log_event(
                ip=ip, path=path, method=method, user_agent=ua,
                reason=decision.reason, severity=decision.severity, blocked=True,
            )
            try:
                self._json_error(
                    "blocked",
                    "Request blocked by active defense.",
                    category="security", phase="request",
                    status=HTTPStatus.FORBIDDEN,
                )
            except Exception:
                pass
            return True
        # Non-blocking detection signals (e.g. a single suspicious-path hit
        # below the burst threshold) still get logged so the dashboard can
        # surface them.
        if decision.reason:
            engine.log_event(
                ip=ip, path=path, method=method, user_agent=ua,
                reason=decision.reason, severity=decision.severity, blocked=False,
            )
        return False

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        self._current_user = self._extract_session_user()
        if self._active_defense_gate(parsed):
            return
        if parsed.path.startswith("/share/"):
            self._safe_dispatch(self._handle_share_get, parsed)
            return
        # Client portal routes (public surface authenticated by sw_client cookie).
        if parsed.path.startswith("/client/auth/verify"):
            self._safe_dispatch(self._client_auth_verify, parsed)
            return
        if parsed.path == "/client" or parsed.path == "/client/" or parsed.path.startswith("/client/"):
            # Static portal page (single SPA file). The page itself calls /api/client/me
            # to determine login state and shows the login form if unauthenticated.
            self._serve_client_portal()
            return
        if parsed.path.startswith("/api/client/"):
            self._safe_dispatch(self._handle_client_api_get, parsed)
            return
        if parsed.path.startswith("/api/"):
            if parsed.path not in PUBLIC_PATHS and not any(parsed.path.startswith(p) for p in PUBLIC_PREFIXES):
                if not self._current_user:
                    self._log_auth_denied("", reason="unauthenticated")
                    self._json_error("unauthorized", "Authentication required", category="auth", phase="request", status=HTTPStatus.UNAUTHORIZED)
                    return
            self._safe_dispatch(self._handle_api_get, parsed)
            return
        self._serve_static(parsed.path)

    def do_PUT(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        self._current_user = self._extract_session_user()
        if self._active_defense_gate(parsed):
            return
        if not self._current_user:
            self._log_auth_denied("", reason="unauthenticated")
            self._json_error("unauthorized", "Authentication required", category="auth", phase="request", status=HTTPStatus.UNAUTHORIZED)
            return
        if parsed.path.startswith("/api/findings/") and parsed.path.endswith("/ai-suggest"):
            try:
                self._save_finding_ai_suggestion(parsed.path)
            except Exception as exc:
                try:
                    self.server.state.logger.error("[HTTP_ERROR] PUT %s failed: %s", self.path, exc, exc_info=True)
                except Exception:
                    pass
                try:
                    self._json_error("internal_error", "Something went wrong on our side. Please try again.", category="server", phase="request", status=HTTPStatus.INTERNAL_SERVER_ERROR)
                except Exception:
                    pass
            return
        self._json_error("not_found", "Not found", category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        self._current_user = self._extract_session_user()
        if self._active_defense_gate(parsed):
            return
        try:
            self._do_post_dispatch(parsed)
        except Exception as exc:
            try:
                self.server.state.logger.error("[HTTP_ERROR] POST %s failed: %s", self.path, exc, exc_info=True)
            except Exception:
                pass
            try:
                self._json_error("internal_error", "Something went wrong on our side. Please try again.", category="server", phase="request", status=HTTPStatus.INTERNAL_SERVER_ERROR)
            except Exception:
                pass

    def _do_post_dispatch(self, parsed) -> None:
        if parsed.path.startswith("/share/"):
            self._handle_share_post(parsed)
            return
        # Client portal POSTs
        if parsed.path == "/api/client/auth/request":
            self._client_auth_request()
            return
        if parsed.path == "/api/client/auth/logout":
            self._client_auth_logout()
            return
        # Internal admin: client tenant management
        if parsed.path == "/api/clients":
            self._create_client_tenant()
            return
        if parsed.path.startswith("/api/clients/") and parsed.path.endswith("/invite"):
            self._invite_client_member(parsed.path)
            return
        if parsed.path.startswith("/api/clients/") and "/members/" in parsed.path and parsed.path.endswith("/revoke"):
            self._revoke_client_member_route(parsed.path)
            return
        if parsed.path.startswith("/api/jobs/") and parsed.path.endswith("/cancel"):
            self._cancel_job_route(parsed.path)
            return
        if parsed.path.startswith("/api/jobs/") and parsed.path.endswith("/retry"):
            self._retry_job_route(parsed.path)
            return
        if parsed.path.startswith("/api/assets/") and parsed.path.endswith("/assign-client"):
            self._assign_asset_to_client_route(parsed.path)
            return
        # Step 9 — Active Defense write endpoints. Use POST (this server has
        # no PATCH/DELETE handlers) to add or release a manual block and to
        # toggle per-asset protection metadata.
        if parsed.path == "/api/protection/blocks":
            self._protection_create_block()
            return
        if parsed.path.startswith("/api/protection/blocks/") and parsed.path.endswith("/unblock"):
            self._protection_unblock(parsed.path)
            return
        if parsed.path.startswith("/api/assets/") and parsed.path.endswith("/protection"):
            self._protection_update_asset(parsed.path)
            return

        # Step 10 — Trust scorecard write endpoints.
        if parsed.path == "/api/trust/snapshot/capture":
            self._trust_capture_snapshot()
            return
        if parsed.path == "/api/trust/share":
            self._trust_create_share()
            return

        if parsed.path == "/api/auth/login":
            self._auth_login()
            return
        if parsed.path == "/api/auth/register":
            self._auth_register()
            return
        if parsed.path == "/api/auth/logout":
            self._auth_logout()
            return
        if parsed.path == "/api/auth/password":
            self._auth_change_password()
            return
        if parsed.path == "/api/auth/forgot-password":
            self._auth_forgot_password()
            return
        if parsed.path == "/api/auth/reset-password":
            self._auth_reset_password()
            return
        if parsed.path == "/api/scan-access/regenerate":
            self._scan_access_regenerate()
            return
        if parsed.path == "/api/assessment-access/test":
            self._assessment_access_test()
            return
        if parsed.path == "/api/onboarding/advance":
            self._onboarding_advance()
            return
        if parsed.path == "/api/onboarding/skip":
            self._onboarding_skip()
            return
        if parsed.path not in PUBLIC_PATHS:
            if not self._current_user:
                self._log_auth_denied("", reason="unauthenticated")
                self._json_error("unauthorized", "Authentication required", category="auth", phase="request", status=HTTPStatus.UNAUTHORIZED)
                return
        if parsed.path == "/api/auth-profiles":
            self._create_auth_profile()
            return
        if parsed.path.startswith("/api/assets/") and parsed.path.endswith("/auth-profile"):
            self._assign_asset_auth_profile(parsed.path)
            return
        if parsed.path == "/api/assets":
            self._create_asset()
            return
        if parsed.path.startswith("/api/assets/") and parsed.path.endswith("/verify"):
            self._run_asset_verification(parsed.path)
            return
        if parsed.path == "/api/scans":
            self._queue_scan()
            return
        if parsed.path.startswith("/api/scans/") and parsed.path.endswith("/cancel"):
            self._cancel_scan_route(parsed.path)
            return
        if parsed.path.startswith("/api/scans/") and parsed.path.endswith("/delete"):
            self._delete_scan_route(parsed.path)
            return
        if parsed.path.startswith("/api/scans/") and parsed.path.endswith("/retry"):
            self._retry_scan(parsed.path)
            return
        if parsed.path.startswith("/api/scan-groups/") and parsed.path.endswith("/retry-affected"):
            self._retry_scan_group_affected(parsed.path)
            return
        if parsed.path == "/api/test-target":
            self._queue_test_target_scan()
            return
        if parsed.path == "/api/zap-import":
            self._import_zap_report()
            return
        if parsed.path.startswith("/api/scans/") and parsed.path.endswith("/branding"):
            self._save_report_branding(parsed.path)
            return
        if parsed.path == "/api/branding":
            self._save_workspace_branding()
            return
        if parsed.path.startswith("/api/clients/") and parsed.path.endswith("/branding"):
            self._save_client_branding_route(parsed.path)
            return
        if parsed.path == "/api/schedules":
            self._create_schedule()
            return
        if parsed.path.startswith("/api/schedules/") and parsed.path.endswith("/toggle"):
            self._toggle_schedule(parsed.path)
            return
        if parsed.path.startswith("/api/schedules/") and parsed.path.endswith("/delete"):
            self._delete_schedule(parsed.path)
            return
        if parsed.path.startswith("/api/alerts/") and parsed.path.endswith("/dismiss"):
            self._dismiss_alert(parsed.path)
            return
        if parsed.path.startswith("/api/alerts/") and parsed.path.endswith("/read"):
            self._mark_alert_read(parsed.path)
            return
        if parsed.path.startswith("/api/findings/") and parsed.path.endswith("/status"):
            self._update_finding_status(parsed.path)
            return
        if parsed.path.startswith("/api/findings/") and parsed.path.endswith("/assignee"):
            self._update_finding_assignee(parsed.path)
            return
        if parsed.path.startswith("/api/findings/") and parsed.path.endswith("/comments"):
            self._add_finding_comment(parsed.path)
            return
        if parsed.path.startswith("/api/findings/") and parsed.path.endswith("/verify-scan"):
            self._queue_verify_scan(parsed.path)
            return
        if parsed.path.startswith("/api/findings/") and parsed.path.endswith("/ticket"):
            self._create_finding_ticket(parsed.path)
            return
        if parsed.path.startswith("/api/findings/") and parsed.path.endswith("/ticket-refresh"):
            self._refresh_finding_ticket(parsed.path)
            return
        if parsed.path.startswith("/api/findings/") and parsed.path.endswith("/ai-suggest"):
            self._generate_finding_ai_suggestion(parsed.path)
            return
        if parsed.path.startswith("/api/scans/") and parsed.path.endswith("/share"):
            self._create_report_share(parsed.path)
            return
        if parsed.path.startswith("/api/scans/") and "/shares/" in parsed.path and parsed.path.endswith("/revoke"):
            self._revoke_report_share(parsed.path)
            return
        if parsed.path == "/api/shares":
            self._create_share_generic()
            return
        if parsed.path == "/api/demo/seed":
            # Demo seeding has been retired — every scan in production
            # must be a real customer scan, never a sample. The unseed
            # endpoint stays so an operator can clean up legacy data.
            self._json_error(
                "demo_seeding_disabled",
                "Sample-data seeding has been removed. Connect a real asset to start scanning.",
                category="gating", phase="request",
            )
            return
        if parsed.path == "/api/demo/unseed":
            self._unseed_demo_workspace()
            return
        if parsed.path.startswith("/api/shares/") and parsed.path.endswith("/revoke"):
            self._revoke_share_generic(parsed.path)
            return
        if parsed.path == "/api/integrations":
            self._save_integration()
            return
        if parsed.path == "/api/notification-channels":
            self._save_notification_channel()
            return
        if parsed.path.startswith("/api/notification-channels/") and parsed.path.endswith("/test"):
            self._test_notification_channel(parsed.path)
            return
        if parsed.path.startswith("/api/notification-channels/") and parsed.path.endswith("/delete"):
            self._delete_notification_channel(parsed.path)
            return
        if parsed.path == "/api/users":
            self._create_user()
            return
        if parsed.path.startswith("/api/users/") and parsed.path.endswith("/update"):
            self._update_user(parsed.path)
            return
        if parsed.path.startswith("/api/users/") and parsed.path.endswith("/delete"):
            self._delete_user(parsed.path)
            return
        if parsed.path == "/api/platform/onboard":
            self._platform_onboard()
            return
        if parsed.path.startswith("/api/platform/tenants/"):
            parts = parsed.path.split("/")
            # /api/platform/tenants/{id}/{action}
            if len(parts) == 6 and parts[5] in ("suspend", "reactivate", "purge"):
                self._platform_tenant_action(parts[4], parts[5])
                return
        self._json_error("not_found", "Not found", category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)

    def log_message(self, fmt: str, *args: Any) -> None:
        print(f"{self.address_string()} - {fmt % args}")

    def _handle_api_get(self, parsed_url: Any) -> None:
        if parsed_url.path == "/api/config":
            config = self.server.state.config
            self._json_response(
                {
                    "app_name": config.app_name,
                    "allowlist_hosts": config.allowlist_hosts,
                    "scan": {
                        "max_pages": config.scan.max_pages,
                        "timeout_seconds": config.scan.timeout_seconds,
                        "passive_max_runtime_seconds": config.scan.passive_max_runtime_seconds,
                    },
                    "queue": {
                        "max_concurrent_scans": config.queue.max_concurrent_scans,
                        "max_queued_scans": config.queue.max_queued_scans,
                        "per_asset_cooldown_seconds": config.queue.per_asset_cooldown_seconds,
                        "per_asset_window_seconds": config.queue.per_asset_window_seconds,
                        "per_asset_max_submissions": config.queue.per_asset_max_submissions,
                        "per_user_window_seconds": config.queue.per_user_window_seconds,
                        "per_user_max_submissions": config.queue.per_user_max_submissions,
                    },
                    "scan_policies": {
                        name: {
                            "require_verified": config.scan_policies.get(name).require_verified,
                            "max_runtime_seconds": config.scan_policies.get(name).max_runtime_seconds,
                        }
                        for name in ("passive", "quick", "full")
                    },
                    "auth_profiles": {
                        "secret_storage": auth_secret_storage_status(),
                    },
                    "test_target_url": config.test_target_url,
                }
            )
            return

        if parsed_url.path == "/api/scan-access":
            self._scan_access_get()
            return

        if parsed_url.path == "/api/assessment-access":
            self._assessment_access_get(parse_qs(parsed_url.query))
            return

        if parsed_url.path == "/api/assessment-access/list":
            self._assessment_access_list(parse_qs(parsed_url.query))
            return

        if parsed_url.path == "/api/platform/tenants":
            self._platform_tenants_list()
            return

        if parsed_url.path == "/api/platform/scans":
            self._platform_scans_list()
            return

        if parsed_url.path == "/api/platform/health":
            # Aggregated platform-ops payload for the admin Platform page:
            # cross-tenant counts, scanner readiness, and job-queue stats
            # in a single round-trip. super_admin only.
            self._platform_health()
            return

        if parsed_url.path == "/api/platform/monitoring":
            # Phase 7 — Platform Monitoring surface for the platform owner.
            # super_admin only; never weakens per-tenant isolation because
            # company admins are routed through the standard tenant-scoped
            # endpoints and this handler short-circuits with a 403.
            self._platform_monitoring()
            return

        if parsed_url.path == "/api/auth/me":
            user = self._current_user
            if user:
                # Augment with onboarding state so the SPA can decide whether
                # to show the dashboard or punt to the onboarding flow.
                full = self.server.state.database.get_user_by_id(user.get("user_id")) if user.get("user_id") else None
                payload = dict(user)
                if full:
                    payload["onboarding_step"] = full.get("onboarding_step", 0)
                    payload["onboarding_complete"] = full.get("onboarding_complete", False)
                # Phase 5: send the human role label so the SPA does
                # not have to keep its own copy of the mapping.
                payload["role_label"] = role_label(payload.get("role"))
                payload["is_platform_owner"] = (str(payload.get("role") or "") == "super_admin")
                self._json_response({"authenticated": True, "user": payload})
            else:
                self._json_response({"authenticated": False, "user": None})
            return

        if parsed_url.path == "/api/onboarding/state":
            user = self._current_user
            if not user:
                self._log_auth_denied("", reason="unauthenticated")
                self._json_error("unauthorized", "Authentication required",
                                 category="auth", phase="request", status=HTTPStatus.UNAUTHORIZED)
                return
            full = self.server.state.database.get_user_by_id(user.get("user_id"))
            self._json_response({
                "ok": True,
                "step": int((full or {}).get("onboarding_step") or 0),
                "complete": bool((full or {}).get("onboarding_complete") or False),
            })
            return

        if parsed_url.path == "/api/users/list":
            # Paginated, filterable user list for the admin Team view.
            # Distinct from /api/users (which returns every row).
            #
            # Phase 5 audit hardening: this endpoint enumerates users
            # across every tenant. Only the platform operator may call
            # it; per-tenant admins managing their own team go through
            # /api/users (which the SPA still scopes via the UI).
            if not self._require_super_admin():
                return
            self._users_list_paginated(parse_qs(parsed_url.query))
            return

        if parsed_url.path == "/api/users":
            # Phase 5: this returns *every* user across every tenant
            # and has no scope filter. Lock it to the platform owner
            # so a Company Admin can no longer enumerate cross-tenant
            # accounts (was previously gated by `user.manage`, which
            # tenant admins also hold).
            if not self._require_super_admin():
                return
            self._json_response({"users": self.server.state.database.list_users()})
            return

        if parsed_url.path == "/api/team-dashboard":
            user = self._require_permission("dashboard.view")
            if not user:
                return
            self._json_response(self.server.state.database.team_dashboard(user["user_id"]))
            return

        if parsed_url.path == "/api/audit-log":
            if not self._require_permission("audit.view"):
                return
            params = parse_qs(parsed_url.query)
            action_type = params.get("action_type", [""])[0]
            entity_type = params.get("entity_type", [""])[0]
            actor_user_id_raw = params.get("actor_user_id", [""])[0]
            actor_uid = int(actor_user_id_raw) if actor_user_id_raw.isdigit() else None
            try:
                limit = min(int(params.get("limit", ["100"])[0] or "100"), 500)
                offset_val = int(params.get("offset", ["0"])[0] or "0")
            except (ValueError, TypeError):
                self._json_error("invalid_paging", "limit/offset must be integers", category="validation", phase="request")
                return
            self._json_response(self.server.state.database.list_audit_log(
                limit=limit, offset=offset_val,
                action_type=action_type, entity_type=entity_type, actor_user_id=actor_uid,
            ))
            return

        if parsed_url.path == "/api/dashboard":
            user = self._require_permission("dashboard.view")
            if not user:
                return
            self._json_response(self.server.state.database.dashboard_summary(
                viewer_user_id=user.get("user_id"),
                viewer_role=user.get("role"),
            ))
            return

        if parsed_url.path == "/api/test-target":
            if not self._require_permission("scanner.view"):
                return
            self._json_response(self._test_target_payload())
            return

        if parsed_url.path == "/api/scanners":
            if not self._require_permission("scanner.view"):
                return
            self._json_response({"scanners": self.server.state.scan_manager.list_scanners()})
            return

        if parsed_url.path == "/api/auth-profiles":
            if not self._require_permission("auth_profile.view"):
                return
            self._json_response({"auth_profiles": self.server.state.database.list_auth_profiles()})
            return

        if parsed_url.path == "/api/assets/list":
            # Paginated, filterable asset list for the new admin Assets page.
            # Distinct from /api/assets (which returns every row). Tenant
            # isolation is enforced by list_assets_paginated.
            user = self._require_permission("asset.view")
            if not user:
                return
            self._assets_list_paginated(user, parse_qs(parsed_url.query))
            return

        if parsed_url.path == "/api/assets":
            user = self._require_permission("asset.view")
            if not user:
                return
            self._json_response({"assets": self.server.state.database.list_assets(
                viewer_user_id=user.get("user_id"),
                viewer_role=user.get("role"),
            )})
            return

        if parsed_url.path == "/api/findings/list":
            # Paginated, filterable findings list for the new admin Findings
            # page. Distinct from /api/findings (which has a hard LIMIT 250
            # and no client filter). Tenant isolation via the owning asset.
            user = self._require_permission("finding.view")
            if not user:
                return
            self._findings_list_paginated(user, parse_qs(parsed_url.query))
            return

        if parsed_url.path == "/api/reports/list":
            # Paginated reports list for the new admin Reports page. A
            # "report" is a completed scan plus its share + branding state.
            # Tenant isolation via the owning asset.
            user = self._require_permission("scan.view")
            if not user:
                return
            self._reports_list_paginated(user, parse_qs(parsed_url.query))
            return

        if parsed_url.path == "/api/clients/list":
            # Paginated client list for the admin Clients view. Lighter
            # than /api/clients (which returns every row) and includes a
            # has_branding flag + last_scan_at so the row renders without
            # extra fetches.
            #
            # Phase 5 audit hardening: clients are cross-cutting customer
            # records and this endpoint has no tenant clause, so it is
            # gated to platform-operator only. Per-tenant admins use
            # /api/clients (UI-scoped to their owned/member clients).
            if not self._require_super_admin():
                return
            self._clients_list_paginated(parse_qs(parsed_url.query))
            return

        if parsed_url.path == "/api/clients":
            # Phase 5: same enumeration concern as /api/users above —
            # `list_clients()` is global with no tenant filter, so we
            # restrict GET to the platform owner. Tenant-scoped client
            # management still flows through other endpoints.
            if not self._require_super_admin():
                return
            self._json_response({"clients": self.server.state.database.list_clients()})
            return
        if parsed_url.path.startswith("/api/clients/") and parsed_url.path.endswith("/members"):
            user = self._require_permission("client.manage")
            if not user:
                return
            try:
                client_id = int(parsed_url.path.split("/")[3])
            except (ValueError, IndexError):
                self._json_error("invalid_client_id", "Invalid client id",
                                 category="validation", phase="request")
                return
            if not self.server.state.database.get_client(client_id):
                self._json_error("client_not_found", "Client not found",
                                 category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)
                return
            self._json_response({
                "members": self.server.state.database.list_client_members(client_id),
            })
            return
        if parsed_url.path == "/api/shares":
            self._list_shares_generic(parsed_url.query)
            return
        if parsed_url.path.startswith("/api/shares/") and parsed_url.path.endswith("/access-log"):
            self._share_access_log(parsed_url.path)
            return
        if parsed_url.path == "/api/branding":
            # Workspace-level branding is readable by anyone signed in so the UI
            # can render the logo / company name everywhere.
            if not self._require_permission("branding.view"):
                return
            self._json_response({"branding": self.server.state.database.get_workspace_branding()})
            return
        if parsed_url.path.startswith("/api/clients/") and parsed_url.path.endswith("/branding"):
            user = self._require_permission("client.manage")
            if not user:
                return
            try:
                client_id = int(parsed_url.path.split("/")[3])
            except (ValueError, IndexError):
                self._json_error("invalid_client_id", "Invalid client id",
                                 category="validation", phase="request")
                return
            self._json_response({
                "branding": self.server.state.database.get_client_branding(client_id),
            })
            return
        if parsed_url.path == "/api/jobs":
            if not self._require_permission("audit.view"):
                return
            params = parse_qs(parsed_url.query)
            status_filter = (params.get("status", [""])[0] or "").strip() or None
            type_filter = (params.get("type", [""])[0] or "").strip() or None
            try:
                limit = min(int(params.get("limit", ["100"])[0] or "100"), 500)
                offset_val = int(params.get("offset", ["0"])[0] or "0")
            except (ValueError, TypeError):
                self._json_error("invalid_paging", "limit/offset must be integers", category="validation", phase="request")
                return
            db = self.server.state.database
            self._json_response({
                "jobs": db.list_jobs(
                    status=status_filter, job_type=type_filter,
                    limit=limit, offset=offset_val,
                ),
                "summary": db.count_jobs_by_status(),
            })
            return
        if parsed_url.path.startswith("/api/assets/"):
            user = self._require_permission("asset.view")
            if not user:
                return
            if parsed_url.path.endswith("/verification"):
                self._asset_verification_detail(parsed_url.path)
                return
            self._asset_detail(parsed_url.path)
            return

        if parsed_url.path == "/api/scans/list":
            # Paginated, filterable scan list for the new admin Scans page.
            # Distinct from /api/scans (which is per-asset and returns a hard
            # LIMIT 50). Tenant isolation is enforced by list_scans_paginated.
            user = self._require_permission("scan.view")
            if not user:
                return
            self._scans_list_paginated(user, parse_qs(parsed_url.query))
            return

        if parsed_url.path == "/api/scans":
            user = self._require_permission("scan.view")
            if not user:
                return
            params = parse_qs(parsed_url.query)
            try:
                asset_id = int(params["asset_id"][0]) if params.get("asset_id") else None
            except (ValueError, TypeError):
                self._json_error("invalid_asset_id", "Invalid asset id", category="validation", phase="request")
                return
            db = self.server.state.database
            # Buyer-trial F-02 fix: when asset_id is supplied, the asset must
            # exist AND belong to the caller (admins bypass). Without this
            # guard, a non-admin could pass another tenant's asset_id and get
            # a 200 with their scans — the original /api/scans isolation gap.
            if asset_id is not None:
                if not db.get_asset(asset_id):
                    self._json_error("not_found", "Asset not found",
                                     category="not_found", phase="request",
                                     status=HTTPStatus.NOT_FOUND)
                    return
                if not db.user_can_access_asset(asset_id, user.get("user_id"), user.get("role")):
                    self._json_error("not_found", "Asset not found",
                                     category="not_found", phase="request",
                                     status=HTTPStatus.NOT_FOUND)
                    return
            self._json_response({"scans": db.list_scans(
                asset_id,
                viewer_user_id=user.get("user_id"),
                viewer_role=user.get("role"),
            )})
            return

        if parsed_url.path.startswith("/api/scan-groups/"):
            if not self._require_permission("scan.view"):
                return
            try:
                group_id = parsed_url.path.split("/")[3]
            except IndexError:
                self._json_error("invalid_group_id", "Invalid scan group id", category="validation", phase="request")
                return
            if not group_id:
                self._json_error("invalid_group_id", "Invalid scan group id", category="validation", phase="request")
                return
            # IDOR hardening — _scan_group_payload returns a default
            # "completed/empty" envelope for any string, including
            # group ids that don't exist. Reject unknown group ids
            # with 404 so the endpoint can't be used as an oracle and
            # so future tenants' group ids can't be probed.
            _group_scans = self.server.state.database.list_scans_by_group(group_id)
            if not _group_scans:
                self._json_error("not_found", "Scan group not found",
                                 category="not_found", phase="request",
                                 status=HTTPStatus.NOT_FOUND)
                return
            # Buyer-trial F-02: a scan group bundles per-scanner runs over
            # one or more assets. Non-admin callers must own every member
            # asset, otherwise the group payload would expose foreign
            # findings. Uniform 404 to avoid an existence oracle.
            _u = self._current_user or {}
            _uid = _u.get("user_id") or _u.get("id")
            _role = _u.get("role")
            _asset_ids = {int(s["asset_id"]) for s in _group_scans if s.get("asset_id")}
            if any(not self.server.state.database.user_can_access_asset(_aid, _uid, _role)
                   for _aid in _asset_ids):
                self._json_error("not_found", "Scan group not found",
                                 category="not_found", phase="request",
                                 status=HTTPStatus.NOT_FOUND)
                return
            self._json_response(self._scan_group_payload(group_id))
            return

        if parsed_url.path == "/api/admin/scanner-diagnostics":
            if not self._require_admin():
                return
            self._json_response(self._scanner_diagnostics_payload())
            return

        if parsed_url.path == "/api/admin/system-health":
            if not self._require_admin():
                return
            self._json_response(self._system_health_payload())
            return

        if parsed_url.path.startswith("/api/scans/"):
            if parsed_url.path.endswith("/export.json"):
                if not self._require_permission("scan.view"):
                    return
                self._export_scan_json(parsed_url.path)
                return
            if parsed_url.path.endswith("/report.txt"):
                if not self._require_permission("scan.view"):
                    return
                self._export_scan_report(parsed_url.path)
                return
            if parsed_url.path.endswith("/report.pdf"):
                if not self._require_permission("scan.view"):
                    return
                self._export_scan_pdf(self.path)
                return
            if parsed_url.path.endswith("/branding"):
                if not self._require_permission("branding.view"):
                    return
                try:
                    scan_id = int(parsed_url.path.split("/")[3])
                except (ValueError, IndexError):
                    self._json_error("invalid_scan_id", "Invalid scan id", category="validation", phase="request")
                    return
                branding = self.server.state.database.get_report_branding(scan_id)
                self._json_response(branding or {"scan_id": scan_id, "company_name": "", "report_title": "", "client_name": ""})
                return
            if parsed_url.path.endswith("/shares"):
                self._list_report_shares(parsed_url.path)
                return
            user = self._require_permission("scan.view")
            if not user:
                return
            try:
                scan_id = int(parsed_url.path.rsplit("/", 1)[-1])
            except ValueError:
                self._json_error("invalid_scan_id", "Invalid scan id", category="validation", phase="request")
                return
            scan = self.server.state.database.get_scan_detail(scan_id)
            if not scan:
                self._json_error("scan_not_found", "Scan not found", category="not_found", phase="request")
                return
            # Buyer-trial F-02 fix: cross-tenant scan probe must 404.
            if not self.server.state.database.user_can_access_asset(
                int(scan["asset_id"]), user.get("user_id"), user.get("role")
            ):
                self._json_error("scan_not_found", "Scan not found",
                                 category="not_found", phase="request",
                                 status=HTTPStatus.NOT_FOUND)
                return
            self._json_response(self._scan_detail_payload(scan))
            return

        # Step 9 — Active Defense / Protection endpoints (read).
        if parsed_url.path == "/api/protection/status":
            if not self._require_permission("alert.manage"):
                return
            engine = self.server.state.active_defense
            stats = engine.get_stats(window_hours=24)
            stats["recent_events"] = engine.list_recent_events(limit=20)
            self._json_response(stats)
            return
        if parsed_url.path == "/api/protection/blocks":
            if not self._require_permission("alert.manage"):
                return
            engine = self.server.state.active_defense
            self._json_response({"blocks": engine.list_active_blocks()})
            return
        if parsed_url.path == "/api/protection/recommendations":
            if not self._require_permission("finding.view"):
                return
            from sitewatch.active_defense import derive_recommendations
            params = parse_qs(parsed_url.query)
            try:
                asset_id = int(params["asset_id"][0]) if params.get("asset_id") else None
            except (ValueError, TypeError):
                self._json_error("invalid_asset_id", "Invalid asset id",
                                 category="validation", phase="request")
                return
            db = self.server.state.database
            # Buyer-trial F-02: ownership-gate per-asset queries; without
            # the check non-admins can read foreign open-finding-derived
            # recommendations. Uniform 404 to avoid existence oracle.
            if not self._require_asset_id_for_non_admin(asset_id):
                return
            _u = self._current_user or {}
            if asset_id is not None and not db.user_can_access_asset(
                    asset_id, _u.get("user_id") or _u.get("id"), _u.get("role")):
                self._json_error("not_found", "Asset not found",
                                 category="not_found", phase="request",
                                 status=HTTPStatus.NOT_FOUND)
                return
            findings = (db.list_open_findings_for_asset(asset_id)
                        if asset_id is not None else db.list_open_findings_all())
            recos = derive_recommendations(findings)
            self._json_response({"asset_id": asset_id, "recommendations": recos})
            return

        # Step 10 — Trust scorecard / Security Proof endpoints (read).
        if parsed_url.path in ("/api/trust/scorecard", "/api/trust/compliance",
                                "/api/trust/snapshot", "/api/trust/weekly"):
            # Spec T002: gated on report.view (analyst/viewer/admin all carry it).
            # Previously used finding.view which was too broad — workspace-level
            # trust posture is a report-tier deliverable, not raw scanner data.
            if not self._require_permission("report.view"):
                return
            from sitewatch import trust as _trust
            params = parse_qs(parsed_url.query)
            asset_id = None
            if params.get("asset_id"):
                try:
                    asset_id = int(params["asset_id"][0])
                except (ValueError, TypeError):
                    self._json_error("invalid_asset_id", "Invalid asset id",
                                     category="validation", phase="request")
                    return
            db = self.server.state.database
            # Hardening — when asset_id is supplied, verify it actually
            # exists before passing it to the trust engine. Without this
            # guard the engine silently falls back to "Workspace" scope
            # for any unknown id (negative numbers, future ids, ids that
            # belong to a different tenant in a multi-tenant deploy),
            # which mints a 200 response that masks the real
            # authorization decision and becomes a horizontal-privesc
            # landmine the moment a second tenant exists. Match the
            # /api/trust/snapshot pattern (already returned 404 here).
            if not self._require_asset_id_for_non_admin(asset_id):
                return
            if asset_id is not None:
                _u = self._current_user or {}
                if not db.user_can_access_asset(
                        asset_id, _u.get("user_id") or _u.get("id"), _u.get("role")):
                    self._json_error("not_found", "Asset not found",
                                      category="not_found", phase="request",
                                      status=HTTPStatus.NOT_FOUND)
                    return
            try:
                if parsed_url.path == "/api/trust/scorecard":
                    self._json_response(_trust.compute_scorecard(db, asset_id))
                    return
                if parsed_url.path == "/api/trust/compliance":
                    self._json_response({"asset_id": asset_id,
                                          "categories": _trust.compute_compliance(db, asset_id)})
                    return
                if parsed_url.path == "/api/trust/snapshot":
                    if asset_id is None:
                        self._json_error("asset_required",
                                          "asset_id is required for the client snapshot",
                                          category="validation", phase="request")
                        return
                    snap = _trust.compute_snapshot(db, asset_id)
                    if snap is None:
                        self._json_error("not_found", "Asset not found",
                                          category="not_found", phase="request",
                                          status=HTTPStatus.NOT_FOUND)
                        return
                    self._json_response(snap)
                    return
                if parsed_url.path == "/api/trust/weekly":
                    self._json_response(_trust.compute_weekly(db, asset_id))
                    return
            except Exception as exc:
                self.server.state.logger.error(
                    "[TRUST] %s failed: %s", parsed_url.path, exc, exc_info=True,
                )
                self._json_error("trust_failed", "Failed to compute trust report",
                                  category="internal", phase="request",
                                  status=HTTPStatus.INTERNAL_SERVER_ERROR)
                return

        # Tier 2 — attack-chain synthesis (read-only).
        # Reuses the same scoping + IDOR guard pattern as /api/trust/* —
        # asset_id must reference a real asset, otherwise 404. The actual
        # synthesis lives in sitewatch.attack_chains and pulls from existing
        # repositories only (no new tables, no parallel data structures).
        if parsed_url.path == "/api/attack-chains":
            if not self._require_permission("report.view"):
                return
            from sitewatch import attack_chains as _ac
            params = parse_qs(parsed_url.query)
            asset_id = None
            if params.get("asset_id"):
                try:
                    asset_id = int(params["asset_id"][0])
                except (ValueError, TypeError):
                    self._json_error("invalid_asset_id", "Invalid asset id",
                                     category="validation", phase="request")
                    return
            db = self.server.state.database
            if not self._require_asset_id_for_non_admin(asset_id):
                return
            _u = self._current_user or {}
            if asset_id is not None and not db.user_can_access_asset(
                    asset_id, _u.get("user_id") or _u.get("id"), _u.get("role")):
                self._json_error("not_found", "Asset not found",
                                 category="not_found", phase="request",
                                 status=HTTPStatus.NOT_FOUND)
                return
            try:
                self._json_response(_ac.compute_attack_chains(db, asset_id))
            except Exception as exc:
                self.server.state.logger.error(
                    "[ATTACK_CHAINS] %s failed: %s", parsed_url.path, exc, exc_info=True,
                )
                self._json_error("attack_chains_failed",
                                 "Failed to synthesize attack chains",
                                 category="internal", phase="request",
                                 status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        # Tier 5 — Above-the-Fold Threat Compression. Pure compression of
        # the Tier 4 executive summary into 4 fields. Single internal call,
        # no new DB reads.
        if parsed_url.path == "/api/threat-summary":
            if not self._require_permission("report.view"):
                return
            from sitewatch import threat_summary as _ts
            params = parse_qs(parsed_url.query)
            asset_id = None
            if params.get("asset_id"):
                try:
                    asset_id = int(params["asset_id"][0])
                except (ValueError, TypeError):
                    self._json_error("invalid_asset_id", "Invalid asset id",
                                     category="validation", phase="request")
                    return
            db = self.server.state.database
            if not self._require_asset_id_for_non_admin(asset_id):
                return
            _u = self._current_user or {}
            if asset_id is not None and not db.user_can_access_asset(
                    asset_id, _u.get("user_id") or _u.get("id"), _u.get("role")):
                self._json_error("not_found", "Asset not found",
                                 category="not_found", phase="request",
                                 status=HTTPStatus.NOT_FOUND)
                return
            try:
                _ts_payload = _ts.build_threat_summary(db, asset_id)
                _ts_public = {k: v for k, v in _ts_payload.items() if not k.startswith("_")}
                self._json_response(_ts_public)
            except Exception as exc:
                self.server.state.logger.error(
                    "[THREAT_SUMMARY] %s failed: %s", parsed_url.path, exc, exc_info=True,
                )
                self._json_error("threat_summary_failed",
                                 "Failed to build threat summary",
                                 category="internal", phase="request",
                                 status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        # Tier 4 — Executive Security Narrative Layer. Pure interpretation
        # over the Tier 3 fix-plan + the trust scorecard. Does not recompute
        # scoring, does not duplicate DB reads beyond what fix_plan / trust
        # already perform.
        if parsed_url.path == "/api/executive-summary":
            if not self._require_permission("report.view"):
                return
            from sitewatch import executive_summary as _es
            params = parse_qs(parsed_url.query)
            asset_id = None
            if params.get("asset_id"):
                try:
                    asset_id = int(params["asset_id"][0])
                except (ValueError, TypeError):
                    self._json_error("invalid_asset_id", "Invalid asset id",
                                     category="validation", phase="request")
                    return
            db = self.server.state.database
            if not self._require_asset_id_for_non_admin(asset_id):
                return
            _u = self._current_user or {}
            if asset_id is not None and not db.user_can_access_asset(
                    asset_id, _u.get("user_id") or _u.get("id"), _u.get("role")):
                self._json_error("not_found", "Asset not found",
                                 category="not_found", phase="request",
                                 status=HTTPStatus.NOT_FOUND)
                return
            try:
                _es_payload = _es.build_executive_summary(db, asset_id)
                # Same scrub as /api/fix-plan: strip any leading-underscore
                # keys before serializing to the HTTP client.
                _es_public = {k: v for k, v in _es_payload.items() if not k.startswith("_")}
                self._json_response(_es_public)
            except Exception as exc:
                self.server.state.logger.error(
                    "[EXEC_SUMMARY] %s failed: %s", parsed_url.path, exc, exc_info=True,
                )
                self._json_error("executive_summary_failed",
                                 "Failed to build executive summary",
                                 category="internal", phase="request",
                                 status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        # Tier 3 — Fix prioritization & decision engine. Synthesis lives in
        # ``sitewatch.fix_plan`` and reads only from existing repositories
        # (findings, attack surface, asset, attack chains). Same auth tier
        # and IDOR guard as /api/attack-chains.
        if parsed_url.path == "/api/fix-plan":
            # NB: build_fix_plan returns an internal `_context` block (raw
            # surface URLs etc.) intended ONLY for in-process consumption
            # by Tier 4. It is stripped below before serializing to the
            # client to prevent leaking the internal endpoint map.
            if not self._require_permission("report.view"):
                return
            from sitewatch import fix_plan as _fp
            params = parse_qs(parsed_url.query)
            asset_id = None
            if params.get("asset_id"):
                try:
                    asset_id = int(params["asset_id"][0])
                except (ValueError, TypeError):
                    self._json_error("invalid_asset_id", "Invalid asset id",
                                     category="validation", phase="request")
                    return
            db = self.server.state.database
            if not self._require_asset_id_for_non_admin(asset_id):
                return
            _u = self._current_user or {}
            if asset_id is not None and not db.user_can_access_asset(
                    asset_id, _u.get("user_id") or _u.get("id"), _u.get("role")):
                self._json_error("not_found", "Asset not found",
                                 category="not_found", phase="request",
                                 status=HTTPStatus.NOT_FOUND)
                return
            try:
                _plan = _fp.build_fix_plan(db, asset_id)
                # Strip every leading-underscore key (today: `_context`).
                # These carry raw URLs / internal denominators meant only for
                # sibling Tier-4 in-process consumers, never for HTTP clients.
                _public_plan = {k: v for k, v in _plan.items() if not k.startswith("_")}
                self._json_response(_public_plan)
            except Exception as exc:
                self.server.state.logger.error(
                    "[FIX_PLAN] %s failed: %s", parsed_url.path, exc, exc_info=True,
                )
                self._json_error("fix_plan_failed",
                                 "Failed to build fix plan",
                                 category="internal", phase="request",
                                 status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if parsed_url.path == "/api/remediation/tasks":
            # Step 8 — global Tasks view. Treats every open / in_progress /
            # regressed finding as a task and joins the asset name for display.
            user = self._require_permission("finding.view")
            if not user:
                return
            params = parse_qs(parsed_url.query)
            status = params.get("status", [None])[0] or None
            quick_filter = params.get("filter", [None])[0] or None
            try:
                asset_id = int(params["asset_id"][0]) if params.get("asset_id") else None
            except (ValueError, TypeError):
                self._json_error("invalid_asset_id", "Invalid asset id", category="validation", phase="request")
                return
            db = self.server.state.database
            # Buyer-trial F-01 fix: verify ownership when an asset_id filter
            # is supplied; uniform 404 prevents id-probing.
            if asset_id is not None and not db.user_can_access_asset(
                    asset_id, user.get("user_id"), user.get("role")):
                self._json_error("not_found", "Asset not found",
                                 category="not_found", phase="request",
                                 status=HTTPStatus.NOT_FOUND)
                return
            tasks = db.list_remediation_tasks(
                status=status, quick_filter=quick_filter, asset_id=asset_id,
                viewer_user_id=user.get("user_id"), viewer_role=user.get("role"),
            )
            self._json_response({"tasks": tasks, "count": len(tasks)})
            return

        if parsed_url.path == "/api/findings":
            user = self._require_permission("finding.view")
            if not user:
                return
            params = parse_qs(parsed_url.query)
            severity = params.get("severity", [None])[0] or None
            query = params.get("q", [None])[0] or None
            try:
                asset_id = int(params["asset_id"][0]) if params.get("asset_id") else None
            except (ValueError, TypeError):
                self._json_error("invalid_asset_id", "Invalid asset id", category="validation", phase="request")
                return
            db = self.server.state.database
            # Buyer-trial F-02 fix: verify asset exists AND is owned by the
            # caller; otherwise 404 (matches /api/scans and trust endpoints).
            if asset_id is not None:
                if not db.get_asset(asset_id):
                    self._json_error("not_found", "Asset not found",
                                     category="not_found", phase="request",
                                     status=HTTPStatus.NOT_FOUND)
                    return
                if not db.user_can_access_asset(asset_id, user.get("user_id"), user.get("role")):
                    self._json_error("not_found", "Asset not found",
                                     category="not_found", phase="request",
                                     status=HTTPStatus.NOT_FOUND)
                    return
            remediation_status = params.get("remediation_status", [None])[0] or None
            assignee_uid_raw = params.get("assignee_user_id", [""])[0]
            assignee_user_id = int(assignee_uid_raw) if assignee_uid_raw.isdigit() else None
            findings = db.list_findings(
                severity=severity,
                asset_id=asset_id,
                query=query,
                remediation_status=remediation_status,
                assignee_user_id=assignee_user_id,
                viewer_user_id=user.get("user_id"),
                viewer_role=user.get("role"),
            )
            self._json_response({"findings": findings})
            return

        if parsed_url.path.startswith("/api/findings/") and parsed_url.path.endswith("/history"):
            if not self._require_permission("finding.view"):
                return
            try:
                finding_id = int(parsed_url.path.split("/")[3])
            except (IndexError, ValueError):
                self._json_error("invalid_id", "Invalid finding ID", status=HTTPStatus.BAD_REQUEST)
                return
            # Buyer-trial F-02: enforce ownership on finding-id history reads.
            if not self._load_authorized_finding(finding_id):
                return
            data = self.server.state.database.get_finding_history(finding_id)
            self._json_response(data)
            return

        if parsed_url.path == "/api/integrations":
            if not self._require_permission("integration.view"):
                return
            configs = self.server.state.database.get_integration_configs()
            self._json_response({"integrations": configs})
            return

        if parsed_url.path == "/api/remediation-summary":
            if not self._require_permission("report.view"):
                return
            data = self.server.state.database.get_remediation_summary()
            self._json_response(data)
            return

        if parsed_url.path == "/api/first-scan-discovery":
            if not self._require_permission("report.view"):
                return
            data = self.server.state.database.get_first_scan_discovery()
            self._json_response(data)
            return

        if parsed_url.path == "/api/attack-surface":
            if not self._require_permission("report.view"):
                return
            params = parse_qs(parsed_url.query)
            try:
                asset_id = int(params["asset_id"][0]) if params.get("asset_id") else None
            except (ValueError, TypeError):
                self._json_error("invalid_asset_id", "Invalid asset id", category="validation", phase="request")
                return
            data = self.server.state.database.get_attack_surface(asset_id)
            self._json_response({"ok": True, "data": data})
            return

        if parsed_url.path == "/api/schedules":
            if not self._require_permission("schedule.view"):
                return
            params = parse_qs(parsed_url.query)
            try:
                asset_id = int(params["asset_id"][0]) if params.get("asset_id") else None
            except (ValueError, TypeError):
                self._json_error("invalid_asset_id", "Invalid asset id", category="validation", phase="request")
                return
            schedules = self.server.state.database.list_schedules(asset_id)
            self._json_response({"schedules": schedules})
            return

        if parsed_url.path == "/api/alerts/list":
            # Paginated, filterable cross-asset alerts list for the
            # admin Alerts view. Distinct from /api/alerts (which is
            # asset-scoped and capped). Tenant isolation via the
            # owning asset.
            user = self._require_permission("alert.view")
            if not user:
                return
            self._alerts_list_paginated(user, parse_qs(parsed_url.query))
            return

        if parsed_url.path == "/api/alerts":
            if not self._require_permission("alert.view"):
                return
            params = parse_qs(parsed_url.query)
            try:
                asset_id = int(params["asset_id"][0]) if params.get("asset_id") else None
            except (ValueError, TypeError):
                self._json_error("invalid_asset_id", "Invalid asset id", category="validation", phase="request")
                return
            include_dismissed = params.get("include_dismissed", ["0"])[0] == "1"
            alerts = self.server.state.database.list_alerts(asset_id, include_dismissed)
            summary = self.server.state.database.alert_summary()
            self._json_response({"alerts": alerts, "summary": summary})
            return

        if parsed_url.path == "/api/notification-channels":
            if not self._require_permission("channel.view"):
                return
            channels = self.server.state.database.get_notification_channels()
            self._json_response({"channels": channels})
            return

        if parsed_url.path.startswith("/api/notification-channels/") and parsed_url.path.endswith("/logs"):
            if not self._require_permission("channel.view"):
                return
            try:
                channel_id = int(parsed_url.path.split("/")[3])
            except (ValueError, IndexError):
                self._json_error("invalid_id", "Invalid channel id", category="validation", phase="request")
                return
            logs = self.server.state.database.get_delivery_logs_for_channel(channel_id)
            self._json_response({"logs": logs})
            return

        if parsed_url.path.startswith("/api/alerts/") and parsed_url.path.endswith("/deliveries"):
            if not self._require_permission("alert.view"):
                return
            try:
                alert_id = int(parsed_url.path.split("/")[3])
            except (ValueError, IndexError):
                self._json_error("invalid_id", "Invalid alert id", category="validation", phase="request")
                return
            logs = self.server.state.database.get_delivery_logs_for_alert(alert_id)
            self._json_response({"deliveries": logs})
            return

        self._json_error("not_found", "Not found", category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)

    def _create_asset(self) -> None:
        creator = self._require_permission("asset.manage")
        if not creator:
            return
        # Anti-abuse: cap asset creation per user. A normal onboarding
        # flow creates a handful of assets; 10/min is generous and stops
        # row-flood attacks against the assets table.
        if not self._throttle_authed("asset.create", max_hits=10, window_seconds=60):
            return
        try:
            payload = self._read_json_body()
        except ValueError as exc:
            self._json_error("invalid_json", str(exc), category="validation", phase="request")
            return
        self._audit("asset.create_attempt", "asset", "", {"name": str(payload.get("name", ""))[:120]})
        name = str(payload.get("name", "")).strip()
        root_input = str(payload.get("root_hostname") or payload.get("hostname") or "").strip()
        base_url = str(payload.get("base_url", "")).strip()
        allow_subdomains = bool(payload.get("allow_subdomains"))
        asset_type = str(payload.get("asset_type") or "website").strip().lower() or "website"
        environment = str(payload.get("environment") or "production").strip().lower() or "production"
        authorization_note = (
            str(payload.get("authorization_note") or "Confirmed during SiteWatch asset registration.").strip()
        )
        authorized = bool(payload.get("authorized"))

        if not name or not (root_input or base_url):
            self._json_error(
                "missing_asset_fields",
                "name and a root domain or hostname are required",
                category="validation",
                phase="request",
            )
            return
        if not authorized:
            self._json_error(
                "authorization_required",
                "You must confirm that you are authorized to assess this asset.",
                category="gating",
                phase="request",
            )
            return

        try:
            normalized_root_hostname = normalize_hostname(root_input or base_url)
        except (ValueError, UnicodeError, Exception) as exc:  # noqa: BLE001 — defensive
            # IPv6 brackets and other odd inputs previously bubbled up as
            # 500 internal_error; reject as a clean 400 instead.
            self._json_error("invalid_hostname", str(exc) or "Invalid hostname",
                             category="validation", phase="request")
            return

        # SSRF gate — refuse to register loopback/private/link-local/
        # reserved/multicast IP literals (in any encoding) and known
        # cloud-metadata hostnames, including DNS names that resolve to
        # any of the above. Without this, an authenticated user could
        # weaponise the scanner against the host it runs on or against
        # the cloud provider's instance metadata service (AWS IMDS,
        # GCP metadata.google.internal, Azure 169.254.169.254 etc).
        # Defence-in-depth: allow_host_runtime() also performs the same
        # check, but rejecting here yields a clearer error message.
        bad, reason = is_dangerous_target(normalized_root_hostname)
        if bad:
            self._audit("asset.create_blocked.ssrf", "asset", "",
                        {"hostname": normalized_root_hostname, "reason": reason})
            self._json_error(
                "ssrf_blocked",
                f"Cannot register {normalized_root_hostname}: {reason}.",
                category="gating", phase="request",
                status=HTTPStatus.FORBIDDEN,
            )
            return

        # Self-serve unblock: a user who explicitly attested ownership above
        # has cleared the legal/authorization gate. Aggressive scans still
        # require domain ownership verification (DNS TXT / file upload), so
        # auto-allowlist their host here instead of forcing an admin to edit
        # config.json. The runtime allowlist is in-memory only.
        self.server.state.config.allow_host_runtime(normalized_root_hostname)
        if not self.server.state.config.is_host_allowed(normalized_root_hostname):
            self._json_error(
                "host_not_allowlisted",
                f"{normalized_root_hostname} could not be added to the allowlist.",
                category="gating",
                phase="request",
            )
            return

        if base_url:
            parsed = urlparse(base_url)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                self._json_error(
                    "invalid_base_url",
                    "base_url must be a valid http or https URL when provided.",
                    category="validation",
                    phase="request",
                )
                return
            try:
                normalized_base_hostname = normalize_hostname(parsed.hostname)
            except (ValueError, UnicodeError, Exception) as exc:  # noqa: BLE001
                self._json_error("invalid_base_url", str(exc) or "Invalid base_url hostname",
                                 category="validation", phase="request")
                return
            # SSRF gate (base_url) — root_hostname was already checked,
            # but base_url's hostname can differ (subdomain). Even though
            # it must pass host_within_scope below, an attacker can
            # control DNS for a subdomain of their own root and point it
            # at a private IP, so re-check explicitly.
            bad, reason = is_dangerous_target(normalized_base_hostname)
            if bad:
                self._audit("asset.create_blocked.ssrf", "asset", "",
                            {"hostname": normalized_base_hostname, "reason": reason, "field": "base_url"})
                self._json_error(
                    "ssrf_blocked",
                    f"Cannot register {normalized_base_hostname}: {reason}.",
                    category="gating", phase="request",
                    status=HTTPStatus.FORBIDDEN,
                )
                return
            if not host_within_scope(
                normalized_base_hostname,
                normalized_root_hostname,
                allow_subdomains=allow_subdomains,
            ):
                self._json_error(
                    "asset_scope_rejected",
                    (
                        "base_url must stay within the registered asset scope. "
                        "Use the exact hostname or allow verified subdomains for this asset."
                    ),
                    category="gating",
                    phase="request",
                )
                return
            self.server.state.config.allow_host_runtime(normalized_base_hostname)
            if not self.server.state.config.is_host_allowed(normalized_base_hostname):
                self._json_error(
                    "host_not_allowlisted",
                    f"{normalized_base_hostname} could not be added to the allowlist.",
                    category="gating",
                    phase="request",
                )
                return
            normalized_netloc = normalized_base_hostname
            if parsed.port:
                normalized_netloc = f"{normalized_netloc}:{parsed.port}"
            normalized_url = (
                parsed._replace(netloc=normalized_netloc, path="", params="", query="", fragment="").geturl().rstrip("/")
            )
        else:
            normalized_url = default_base_url_for_host(normalized_root_hostname)
            normalized_base_hostname = normalized_root_hostname

        try:
            asset = self.server.state.database.create_asset(
                name=name,
                base_url=normalized_url,
                host=normalized_base_hostname,
                authorization_note=authorization_note,
                root_hostname=normalized_root_hostname,
                allow_subdomains=allow_subdomains,
                asset_type=asset_type,
                environment=environment,
                verification_token=generate_verification_token(),
                verification_status="unverified",
                # Buyer-trial F-01 fix: stamp the asset with the
                # creating user's id so list/detail tenant scoping
                # has a column to filter on.
                owner_user_id=int(creator.get("user_id")) if creator.get("user_id") else None,
            )
        except Exception as exc:
            self._json_error("asset_create_failed", str(exc), category="validation", phase="request")
            return

        detail = self.server.state.database.get_asset_detail(int(asset["id"])) or asset
        self._json_response(self._asset_payload(detail), HTTPStatus.CREATED)

    def _create_auth_profile(self) -> None:
        if not self._require_permission("asset.manage"):
            return
        try:
            payload = self._read_json_body()
        except ValueError as exc:
            self._json_error("invalid_json", str(exc), category="validation", phase="request")
            return
        self._audit("auth_profile.create_attempt", "auth_profile", "", {"name": str(payload.get("name", ""))[:120], "type": str(payload.get("profile_type", ""))[:60]})

        name = str(payload.get("name") or "").strip()
        profile_type = str(payload.get("profile_type") or "").strip()
        settings = payload.get("settings") if isinstance(payload.get("settings"), dict) else payload
        if not name:
            self._json_error("missing_name", "name is required", category="validation", phase="request")
            return
        try:
            normalized_type, normalized_settings = normalize_auth_profile(profile_type, settings)
        except ValueError as exc:
            self._json_error("invalid_auth_profile", str(exc), category="validation", phase="request")
            return

        try:
            profile = self.server.state.database.create_auth_profile(name, normalized_type, normalized_settings)
        except ValueError as exc:
            self._json_error("secret_storage_unavailable", str(exc), category="gating", phase="request")
            return
        self._json_response({"auth_profile": auth_profile_public_view(profile)}, HTTPStatus.CREATED)

    def _assign_asset_auth_profile(self, raw_path: str) -> None:
        if not self._require_permission("asset.manage"):
            return
        asset_id = self._parse_asset_id(raw_path, suffix="auth-profile")
        if asset_id is None:
            self._json_error("invalid_asset_id", "Invalid asset id", category="validation", phase="request")
            return
        self._audit("asset.assign_auth_profile", "asset", str(asset_id))

        asset = self.server.state.database.get_asset(asset_id)
        if not asset:
            self._json_error("asset_not_found", "Asset not found", category="not_found", phase="request")
            return

        try:
            payload = self._read_json_body()
        except ValueError as exc:
            self._json_error("invalid_json", str(exc), category="validation", phase="request")
            return

        auth_profile_id = payload.get("auth_profile_id")
        if auth_profile_id is not None:
            profile = self.server.state.database.get_auth_profile(int(auth_profile_id))
            if not profile:
                self._json_error("auth_profile_not_found", "Auth profile not found", category="not_found", phase="request")
                return
            if str(asset.get("verification_status") or "") != "verified":
                self._json_error(
                    "verification_required",
                    "Only verified assets may attach an auth profile.",
                    category="gating",
                    phase="request",
                )
                return
            if not bool((profile.get("storage") or {}).get("ready", True)):
                self._json_error(
                    "auth_profile_not_ready",
                    (
                        "This auth profile cannot be attached until secret storage is configured "
                        "and any legacy plaintext secrets are migrated."
                    ),
                    category="gating",
                    phase="request",
                    retryable=True,
                )
                return
        self.server.state.database.assign_auth_profile_to_asset(asset_id, int(auth_profile_id) if auth_profile_id else None)
        detail = self.server.state.database.get_asset_detail(asset_id)
        if not detail:
            self._json_error("asset_not_found", "Asset not found", category="not_found", phase="request")
            return
        self._json_response(self._asset_payload(detail))

    def _asset_detail(self, raw_path: str) -> None:
        asset_id = self._parse_asset_id(raw_path)
        if asset_id is None:
            self._json_error("invalid_asset_id", "Invalid asset id", category="validation", phase="request")
            return
        asset = self.server.state.database.get_asset_detail(asset_id)
        if not asset:
            self._json_error("asset_not_found", "Asset not found", category="not_found", phase="request")
            return
        # Buyer-trial F-02 fix: cross-tenant asset probe must 404.
        user = self._current_user or {}
        if not self.server.state.database.user_can_access_asset(
            asset_id, user.get("user_id"), user.get("role")
        ):
            self._json_error("asset_not_found", "Asset not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        self._json_response(self._asset_payload(asset))

    def _asset_verification_detail(self, raw_path: str) -> None:
        asset_id = self._parse_asset_id(raw_path, suffix="verification")
        if asset_id is None:
            self._json_error("invalid_asset_id", "Invalid asset id", category="validation", phase="request")
            return
        asset = self.server.state.database.get_asset_detail(asset_id)
        if not asset:
            self._json_error("asset_not_found", "Asset not found", category="not_found", phase="request")
            return
        # Buyer-trial F-02: cross-tenant verification probe must 404, just
        # like the sibling /api/assets/<id> route.
        user = self._current_user or {}
        if not self.server.state.database.user_can_access_asset(
                asset_id, user.get("user_id"), user.get("role")):
            self._json_error("asset_not_found", "Asset not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        payload = self._asset_payload(asset)
        self._json_response(
            {
                "asset": payload["asset"],
                "verification": payload["verification"],
                "scan_policies": payload["scan_policies"],
            }
        )

    def _run_asset_verification(self, raw_path: str) -> None:
        user = self._require_permission("asset.manage")
        if not user:
            return
        asset_id = self._parse_asset_id(raw_path, suffix="verify")
        if asset_id is None:
            self._json_error("invalid_asset_id", "Invalid asset id", category="validation", phase="request")
            return
        self._audit("asset.verify_attempt", "asset", str(asset_id))

        asset = self.server.state.database.get_asset(asset_id)
        if not asset:
            self._json_error("asset_not_found", "Asset not found", category="not_found", phase="request")
            return
        # Buyer-trial F-02: cross-tenant verification mutation must 404.
        if not self.server.state.database.user_can_access_asset(
                asset_id, user.get("user_id"), user.get("role")):
            self._json_error("asset_not_found", "Asset not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return

        try:
            payload = self._read_json_body()
        except ValueError as exc:
            self._json_error("invalid_json", str(exc), category="validation", phase="request")
            return

        method = str(payload.get("method") or AUTO_METHOD).strip().lower() or AUTO_METHOD
        try:
            result = self.server.state.verifier.verify(asset, method=method)
        except ValueError as exc:
            self._json_error("invalid_verification_method", str(exc), category="validation", phase="request")
            return

        updated_asset = self.server.state.database.update_asset_verification(
            asset_id,
            status=result["status"],
            method=result["method"],
            checked_at=result["checked_at"],
            error=result["error"],
        )
        detail = self.server.state.database.get_asset_detail(asset_id) if updated_asset else None
        if not detail:
            self._json_error("asset_not_found", "Asset not found", category="not_found", phase="request")
            return

        response_payload = self._asset_payload(detail)
        response_payload["verification"]["last_check"] = result
        self._json_response(response_payload)

    def _require_admin(self) -> dict[str, Any] | None:
        user = self._require_auth()
        if not user:
            self._log_auth_denied("admin", reason="unauthenticated")
            return None
        # super_admin is a strict superset of admin (platform operator).
        if user.get("role") not in ("admin", "super_admin"):
            self._log_auth_denied("admin", reason="insufficient_role", user=user)
            self._json_error("forbidden", "Admin access required.", category="auth", phase="request", status=HTTPStatus.FORBIDDEN)
            return None
        return user

    def _require_super_admin(self) -> dict[str, Any] | None:
        """Platform-operator gate. Used by genuinely global / cross-tenant
        operations (demo seed/unseed, system diagnostics, etc.). Per-tenant
        admins are explicitly rejected so they cannot read or destroy
        another customer's data.
        """
        user = self._require_auth()
        if not user:
            self._log_auth_denied("super_admin", reason="unauthenticated")
            return None
        if user.get("role") != "super_admin":
            self._log_auth_denied("super_admin", reason="insufficient_role", user=user)
            self._json_error("forbidden", "Platform-operator access required.",
                             category="auth", phase="request",
                             status=HTTPStatus.FORBIDDEN)
            return None
        return user

    _GROUP_AGGREGATE_PRIORITY = ["failed", "partial_complete", "completed_with_partial_artifacts", "completed_with_skips", "completed", "running", "queued"]

    def _scan_group_payload(self, group_id: str) -> dict[str, Any]:
        db = self.server.state.database
        members = db.list_scans_by_group(group_id)
        member_views: list[dict[str, Any]] = []
        statuses = {"completed": 0, "partial_complete": 0, "skipped": 0, "failed": 0, "running": 0, "queued": 0}
        scanner_outcomes: list[dict[str, Any]] = []
        for scan in members:
            status = str(scan.get("status") or "queued")
            statuses[status] = statuses.get(status, 0) + 1
            scanner_outcomes.append({
                "scan_id": scan.get("id"),
                "scanner": scan.get("scanner"),
                "mode": scan.get("mode"),
                "status": status,
                "partial_error_count": scan.get("partial_error_count") or 0,
                "error_summary": scan.get("error_summary") or "",
                "error": scan.get("error") or "",
                "completed_at": scan.get("completed_at"),
            })
            member_views.append({
                "id": scan.get("id"),
                "scanner": scan.get("scanner"),
                "mode": scan.get("mode"),
                "status": status,
                "partial_error_count": scan.get("partial_error_count") or 0,
                "error_summary": scan.get("error_summary") or "",
                "error": scan.get("error") or "",
                "asset_id": scan.get("asset_id"),
                "asset_name": scan.get("asset_name"),
                "requested_at": scan.get("requested_at"),
                "completed_at": scan.get("completed_at"),
            })
        # Determine aggregate state.
        aggregate = "completed"
        if statuses.get("running", 0) or statuses.get("queued", 0):
            aggregate = "running"
        elif statuses.get("failed", 0) and statuses.get("failed", 0) == len(members):
            aggregate = "failed"
        elif statuses.get("failed", 0):
            aggregate = "partial_complete"
        elif statuses.get("partial_complete", 0):
            aggregate = "completed_with_partial_artifacts"
        elif statuses.get("skipped", 0):
            aggregate = "completed_with_skips"
        return {
            "scan_group_id": group_id,
            "aggregate_state": aggregate,
            "status_counts": statuses,
            "scanner_outcomes": scanner_outcomes,
            "members": member_views,
        }

    _SYSTEM_HEALTH_BINARIES = ("hexdump", "openssl", "dig", "nslookup")

    def _system_health_payload(self) -> dict[str, Any]:
        import shutil
        db = self.server.state.database
        manager = self.server.state.scan_manager
        scanners_meta = manager.list_scanners()
        runtime_stats = db.get_scanner_runtime_stats()
        scanner_view: list[dict[str, Any]] = []
        for meta in scanners_meta:
            sid = meta.get("id")
            stats = runtime_stats.get(sid, {})
            scanner_view.append({
                "id": sid,
                "available": meta.get("available"),
                "installed_path": meta.get("installed_path"),
                "missing_dependencies": meta.get("missing_dependencies", []),
                "last_success": stats.get("last_success"),
                "last_failure": stats.get("last_failure"),
                "last_run_at": stats.get("last_run_at"),
                "avg_duration_ms": stats.get("avg_duration_ms"),
                "total_runs": stats.get("total_runs", 0),
                "completed": stats.get("completed", 0),
                "partial": stats.get("partial", 0),
                "failed": stats.get("failed", 0),
                "skipped": stats.get("skipped", 0),
            })
        deps = []
        for name in self._SYSTEM_HEALTH_BINARIES:
            path = shutil.which(name)
            deps.append({"name": name, "available": path is not None, "path": path or ""})
        nuclei_templates = None
        if hasattr(manager, "nuclei_template_diagnostics"):
            try:
                nuclei_templates = manager.nuclei_template_diagnostics()
            except Exception:
                nuclei_templates = None
        return {
            "generated_at": utc_now(),
            "scanners": scanner_view,
            "job_queue": db.get_job_queue_health(),
            "binary_dependencies": deps,
            "nuclei_templates": nuclei_templates,
        }

    def _scanner_diagnostics_payload(self) -> dict[str, Any]:
        db = self.server.state.database
        manager = self.server.state.scan_manager
        scanners_meta = manager.list_scanners()
        runtime_stats = db.get_scanner_runtime_stats()
        out: list[dict[str, Any]] = []
        for meta in scanners_meta:
            sid = meta.get("id")
            stats = runtime_stats.get(sid, {})
            entry = {
                "id": sid,
                "available": meta.get("available"),
                "path_hint": meta.get("path_hint"),
                "installed_path": meta.get("installed_path"),
                "missing_dependencies": meta.get("missing_dependencies", []),
                "supported_modes": meta.get("supported_modes", []),
                "stats": {
                    "total_runs": stats.get("total_runs", 0),
                    "completed": stats.get("completed", 0),
                    "partial": stats.get("partial", 0),
                    "skipped": stats.get("skipped", 0),
                    "failed": stats.get("failed", 0),
                    "avg_duration_ms": stats.get("avg_duration_ms"),
                    "last_failure": stats.get("last_failure"),
                    "last_partial": stats.get("last_partial"),
                    "last_run_at": stats.get("last_run_at"),
                },
            }
            if sid == "nuclei":
                entry["templates"] = manager.nuclei_template_diagnostics() if hasattr(manager, "nuclei_template_diagnostics") else None
            out.append(entry)
        return {"scanners": out, "generated_at": utc_now()}

    def _cancel_scan_route(self, path: str) -> None:
        # Permission: anyone who can create scans can cancel one (their own
        # team's). Admins always can. We deliberately don't gate behind
        # job.manage so an analyst can stop a scan they kicked off.
        user = self._require_permission("scan.create")
        if not user:
            return
        try:
            scan_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_scan_id", "Invalid scan id",
                             category="validation", phase="request")
            return
        db = self.server.state.database
        scan = db.get_scan(scan_id)
        if not scan:
            self._json_error("scan_not_found", "Scan not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        # Buyer-trial F-02: cross-tenant cancel must 404 — without this
        # any scan.create holder could stop another tenant's scans.
        if not db.user_can_access_asset(int(scan["asset_id"]),
                                        user.get("user_id") or user.get("id"),
                                        user.get("role")):
            self._json_error("scan_not_found", "Scan not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        result = self.server.state.scan_manager.request_cancel(scan_id)
        self._audit("scan.cancel", "scan", str(scan_id), metadata={
            "in_process": result.get("in_process"),
            "killed_processes": result.get("killed"),
            "prior_status": scan.get("status"),
            "outcome_status": result.get("status"),
        })
        if not result.get("cancelled"):
            self._json_response({
                "ok": False,
                "reason": result.get("reason", "not_cancellable"),
                "status": result.get("status"),
            }, HTTPStatus.CONFLICT)
            return
        self._json_response({"ok": True, **result})

    def _delete_scan_route(self, path: str) -> None:
        """Permanently delete a scan and all its child rows. Restricted to
        platform-operator (super_admin) — no per-tenant admin can wipe
        scan history because scans are audit records. The customer-portal
        "hide" feature lives in the browser; this endpoint is the only
        actual destructive path. Requires `confirm: true` in the body so
        a stray POST can't nuke a scan."""
        user = self._require_super_admin()
        if not user:
            return
        try:
            scan_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_scan_id", "Invalid scan id",
                             category="validation", phase="request")
            return
        try:
            payload = self._read_json_body()
        except ValueError as exc:
            self._json_error("invalid_json", str(exc),
                             category="validation", phase="request")
            return
        if not bool(payload.get("confirm")):
            self._json_error("confirmation_required",
                             "Set confirm:true in the request body to delete this scan.",
                             category="validation", phase="request")
            return
        db = self.server.state.database
        scan = db.get_scan(scan_id)
        if not scan:
            self._json_error("scan_not_found", "Scan not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        # Refuse to delete in-flight scans — the worker is still writing
        # findings/artifacts and would crash on a vanished scan_id. The
        # operator must cancel first, wait for the row to settle, then
        # retry the delete.
        in_flight = {"running", "queued", "requested", "cancelling"}
        if (scan.get("status") or "").lower() in in_flight:
            self._json_error(
                "scan_in_flight",
                "Cancel this scan and wait for it to settle before deleting.",
                category="conflict", phase="request",
                status=HTTPStatus.CONFLICT,
                details={"current_status": scan.get("status")},
            )
            return
        counts = db.delete_scan(scan_id)
        self._audit("scan.delete", "scan", str(scan_id), metadata={
            "asset_id": scan.get("asset_id"),
            "scanner": scan.get("scanner"),
            "prior_status": scan.get("status"),
            "deleted": counts,
        })
        self._json_response({"ok": True, "deleted": counts})

    def _retry_scan(self, path: str) -> None:
        if not self._require_permission("scan.create"):
            return
        try:
            scan_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_scan_id", "Invalid scan id", category="validation", phase="request")
            return
        db = self.server.state.database
        original = db.get_scan(scan_id)
        if not original:
            self._json_error("scan_not_found", "Scan not found", category="not_found", phase="request")
            return
        # Buyer-trial F-02: cross-tenant retry must 404.
        _u = self._current_user or {}
        if not db.user_can_access_asset(int(original["asset_id"]),
                                        _u.get("user_id") or _u.get("id"),
                                        _u.get("role")):
            self._json_error("scan_not_found", "Scan not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        asset = db.get_asset(int(original["asset_id"]))
        if not asset:
            self._json_error("asset_not_found", "Asset not found", category="not_found", phase="request")
            return
        if not self.server.state.config.is_host_allowed(asset.get("host")):
            self._json_error("host_not_allowlisted", f"{asset.get('host')} is no longer in the allowlist.", category="gating", phase="request")
            return
        request_context = self._scan_request_context({
            "scan_reason": f"Retry of scan #{scan_id}",
        })
        scanner_id = original["scanner"]
        mode = original.get("mode", "quick")
        # Retry preserves group membership so the parallel-run UI keeps grouping it.
        scan, validation_error = self.server.state.scan_manager.submit_scan(
            asset,
            scanner_id,
            mode,
            request_context=request_context,
            scan_group_id=original.get("scan_group_id"),
        )
        if validation_error:
            self._json_response({"ok": False, "error": validation_error}, response_status_for_error(validation_error))
            return
        self._audit("scan.retry", "scan", str(scan_id), metadata={"retry_scan_id": scan["id"], "scanner": scanner_id})
        self._json_response({"ok": True, "scan": scan, "retry_of": scan_id}, HTTPStatus.CREATED)

    def _retry_scan_group_affected(self, path: str) -> None:
        if not self._require_permission("scan.create"):
            return
        try:
            group_id = path.split("/")[3]
        except IndexError:
            self._json_error("invalid_group_id", "Invalid scan group id", category="validation", phase="request")
            return
        db = self.server.state.database
        members = db.list_scans_by_group(group_id)
        if not members:
            self._json_error("group_not_found", "Scan group not found", category="not_found", phase="request")
            return
        # Buyer-trial F-02: caller must own every member asset, otherwise
        # group-retry would let foreign tenants requeue our scans (or be
        # used as a probe). Uniform 404 to avoid a group-id oracle.
        _u = self._current_user or {}
        _uid = _u.get("user_id") or _u.get("id")
        _role = _u.get("role")
        _asset_ids = {int(m["asset_id"]) for m in members if m.get("asset_id")}
        if any(not db.user_can_access_asset(_aid, _uid, _role) for _aid in _asset_ids):
            self._json_error("group_not_found", "Scan group not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        affected_statuses = {"failed", "skipped", "partial_complete"}
        retried: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        request_context = self._scan_request_context({
            "scan_reason": f"Retry affected scanners in group {group_id}",
        })
        for member in members:
            if str(member.get("status")) not in affected_statuses:
                continue
            asset = db.get_asset(int(member["asset_id"]))
            if not asset:
                errors.append({"scanner": member.get("scanner"), "code": "asset_not_found", "message": "Asset removed"})
                continue
            if not self.server.state.config.is_host_allowed(asset.get("host")):
                errors.append({"scanner": member.get("scanner"), "code": "host_not_allowlisted", "message": "Host no longer allowlisted"})
                continue
            scan, validation_error = self.server.state.scan_manager.submit_scan(
                asset,
                member["scanner"],
                member.get("mode", "quick"),
                request_context=request_context,
                scan_group_id=group_id,
            )
            if validation_error:
                errors.append({"scanner": member.get("scanner"), **validation_error})
                continue
            retried.append(scan)
        self._audit("scan.retry_group", "scan_group", group_id, metadata={"retried_count": len(retried)})
        self._json_response({"ok": True, "scan_group_id": group_id, "scans": retried, "errors": errors}, HTTPStatus.CREATED)

    # ----- Pre-flight: detect WAF/CDN blocking before queueing a scan -----

    def _looks_waf_blocked(self, status: int, headers) -> dict | None:
        return evaluate_waf_block(status, headers)

    def _preflight_scanner_access(self, asset: dict, secret: str | None) -> dict | None:
        """Quick HEAD against the asset's base URL (with the bypass header
        attached, when available) so we can detect WAF/CDN gating before
        spending a scan slot. Returns evidence dict on suspected block, or
        None when the request looks clear OR when we can't tell (we never
        block scans on inconclusive checks)."""
        base = (asset.get("base_url") or "").strip()
        if not base or not base.lower().startswith(("http://", "https://")):
            return None
        headers = {
            "User-Agent": "SiteWatch-Preflight/1.0 (+https://scanforgex.com)",
            "Accept": "*/*",
        }
        if secret:
            headers["X-SiteWatch-Auth"] = secret
        # HEAD first (cheap); some origins disallow HEAD, so fall back to GET.
        for method in ("HEAD", "GET"):
            try:
                req = urllib.request.Request(base, method=method, headers=headers)
                with urllib.request.urlopen(req, timeout=6) as resp:
                    ev = self._looks_waf_blocked(resp.status, resp.headers)
                    if ev:
                        return ev
                    return None
            except urllib.error.HTTPError as exc:
                ev = self._looks_waf_blocked(exc.code, exc.headers)
                if ev:
                    return ev
                # Some sites 405 HEAD; retry with GET.
                if exc.code == 405 and method == "HEAD":
                    continue
                return None
            except Exception:
                # DNS failures, TLS errors, timeouts: don't block — let the
                # actual scanner produce its own diagnostic.
                return None
        return None

    def _queue_scan(self) -> None:
        if not self._require_permission("scan.create"):
            return
        # Anti-abuse: cap scan-queueing rate per user. Per-asset cooldown
        # in scan_manager already prevents hammering one asset, but a
        # caller could rotate asset_ids to flood the global queue and
        # starve other tenants. 20 queued scans/min/user is well above
        # any legitimate use.
        if not self._throttle_authed("scan.queue", max_hits=20, window_seconds=60):
            return
        try:
            payload = self._read_json_body()
        except ValueError as exc:
            self._json_error("invalid_json", str(exc), category="validation", phase="request")
            return
        self._audit("scan.create_attempt", "asset", str(payload.get("asset_id", "")), {"scanner": str(payload.get("scanner", ""))[:60], "mode": str(payload.get("mode", ""))[:30]})
        asset_id = payload.get("asset_id")
        if asset_id is None:
            self._json_error("missing_asset_id", "asset_id is required", category="validation", phase="request")
            return

        asset = self.server.state.database.get_asset(int(asset_id))
        if not asset:
            self._json_error("asset_not_found", "Asset not found", category="not_found", phase="request")
            return
        # Buyer-trial F-02: cross-tenant scan queueing must 404. Without
        # this check any user with scan.create can submit jobs against
        # foreign assets (which also exfils host info via the result).
        _u = self._current_user or {}
        if not self.server.state.database.user_can_access_asset(
                int(asset_id), _u.get("user_id") or _u.get("id"), _u.get("role")):
            self._json_error("asset_not_found", "Asset not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return

        if not self.server.state.config.is_host_allowed(asset.get("host")):
            self._json_error(
                "host_not_allowlisted",
                f"{asset.get('host')} is no longer in the allowlist.",
                category="gating",
                phase="request",
            )
            return

        # Pre-flight: if the asset is verified and the user is asking for a
        # quick/full mode (i.e. an active assessment), check whether the
        # origin's WAF/CDN is blocking us before we burn a scan slot. If so,
        # surface a professional advisory pointing them at the Scan Access
        # panel rather than letting the scan run and "fail". The caller can
        # opt out by setting `acknowledge_waf_block: true` (used by the
        # frontend's "Continue anyway" button after the user reads the
        # advisory).
        ack_waf_block = bool(payload.get("acknowledge_waf_block"))
        verification_status = (asset.get("verification_status") or "").lower()
        requested_mode = str(payload.get("mode") or "").lower()
        active_modes = {"quick", "full"}
        scanner_hint = payload.get("scanner")
        scanner_is_http = True
        if isinstance(scanner_hint, str) and scanner_hint.strip().lower() == "zap-report":
            scanner_is_http = False
        if (not ack_waf_block
                and verification_status == "verified"
                and (requested_mode in active_modes or requested_mode == "")
                and scanner_is_http):
            owner_id = (
                asset.get("owner_user_id")
                or (self._current_user or {}).get("user_id")
                or (self._current_user or {}).get("id")
            )
            try:
                secret = (self.server.state.database
                          .get_or_create_scan_bypass_secret(int(owner_id))
                          if owner_id else None)
            except Exception:
                secret = None
            evidence = self._preflight_scanner_access(asset, secret)
            if evidence:
                msg = ("Your site is protected by a WAF or CDN that is "
                       "currently blocking our scanner. To produce an "
                       "accurate assessment we need authorized access — "
                       "please add the ScanForgeX header rule to your WAF "
                       "(it takes about 60 seconds), then run the scan again.")
                err = {
                    "code": "scanner_access_required",
                    "message": msg,
                    "category": "gating",
                    "phase": "preflight",
                    "retryable": True,
                    "details": {
                        "header_name": "X-SiteWatch-Auth",
                        "evidence": evidence,
                        "next_action": "open_scan_access",
                    },
                }
                self._audit("scan.preflight_waf_blocked", "asset",
                            str(asset.get("id") or ""), {"evidence": evidence})
                self._json_response(
                    {"ok": False, "error": err},
                    response_status_for_error(err),
                )
                return

        scanner_field = payload.get("scanner")
        # Fan-out: scanner can be "all" (every available scanner), a list of
        # scanner ids, or a single id (legacy single-job submission).
        scanner_ids: list[str]
        if isinstance(scanner_field, list):
            scanner_ids = [str(item) for item in scanner_field if str(item).strip()]
        elif isinstance(scanner_field, str) and scanner_field.strip().lower() == "all":
            scanner_ids = [
                s["id"] for s in self.server.state.scan_manager.list_scanners()
                if s.get("available") and s.get("id") != "zap-report"
            ]
        else:
            scanner_ids = [str(scanner_field or "builtin-passive")]

        if not scanner_ids:
            self._json_error("unknown_scanner", "No scanner could be resolved.", category="validation", phase="request")
            return

        is_fanout = len(scanner_ids) > 1
        request_context = self._scan_request_context(payload)
        # Multi-scanner submissions share a scan_group_id so the UI can show
        # a single grouped "parallel scan" card and the report can list
        # per-scanner coverage honestly.
        scan_group_id = uuid.uuid4().hex if is_fanout else None
        results: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []

        for scanner_id in scanner_ids:
            mode = self.server.state.scan_manager.normalize_mode(scanner_id, payload.get("mode"))
            scanner = self.server.state.scan_manager.get_scanner(scanner_id)
            if not scanner:
                errors.append({"scanner": scanner_id, "code": "unknown_scanner", "message": f"Unknown scanner '{scanner_id}'."})
                continue
            if not scanner["available"]:
                errors.append({
                    "scanner": scanner_id,
                    "code": "scanner_unavailable",
                    "message": f"Scanner '{scanner_id}' is unavailable. Expected binary: {scanner['path_hint'] or scanner_id}",
                })
                continue
            if mode not in scanner.get("supported_modes", ["quick"]):
                errors.append({
                    "scanner": scanner_id,
                    "code": "unsupported_mode",
                    "message": f"Scanner '{scanner_id}' does not support mode '{mode}'.",
                })
                continue
            scan, validation_error = self.server.state.scan_manager.submit_scan(
                asset,
                scanner_id,
                mode,
                request_context=request_context,
                scan_group_id=scan_group_id,
            )
            if validation_error:
                errors.append({"scanner": scanner_id, **validation_error})
                continue
            if scan is None:
                errors.append({
                    "scanner": scanner_id,
                    "code": "scan_queue_failed",
                    "message": "Unable to queue the scan right now.",
                })
                continue
            results.append(scan)

        if not is_fanout:
            # Preserve legacy single-scanner contract for older clients.
            if results:
                self._json_response(results[0], HTTPStatus.CREATED)
                return
            err = errors[0] if errors else {"code": "scan_queue_failed", "message": "Unable to queue the scan."}
            self._json_response(
                {"ok": False, "error": {k: v for k, v in err.items() if k != "scanner"}},
                response_status_for_error(err),
            )
            return

        if not results:
            self._json_response(
                {"ok": False, "error": {"code": "scan_queue_failed", "message": "No scanners could be queued."}, "errors": errors},
                HTTPStatus.BAD_REQUEST,
            )
            return

        self._json_response({"ok": True, "scans": results, "errors": errors}, HTTPStatus.CREATED)

    def _queue_test_target_scan(self) -> None:
        if not self._require_permission("scan.create"):
            return
        self._audit("scan.test_target_attempt", "asset", "")
        try:
            payload = self._read_json_body()
        except ValueError as exc:
            self._json_error("invalid_json", str(exc), category="validation", phase="request")
            return

        scanner_id = str(payload.get("scanner") or "")
        if not scanner_id:
            self._json_error("missing_scanner", "scanner is required", category="validation", phase="request")
            return
        mode = self.server.state.scan_manager.normalize_mode(scanner_id, payload.get("mode"))

        test_target = self._test_target_payload()
        if not test_target["allowlisted"]:
            self._json_error(
                "host_not_allowlisted",
                (
                    f"{test_target['host']} is not allowlisted. "
                    "Add it to config.json before using the safe test target endpoint."
                ),
                category="gating",
                phase="request",
            )
            return

        scanner = self.server.state.scan_manager.get_scanner(scanner_id)
        if not scanner:
            self._json_error("unknown_scanner", f"Unknown scanner '{scanner_id}'.", category="validation", phase="request")
            return
        if not scanner["available"]:
            self._json_error(
                "scanner_unavailable",
                f"Scanner '{scanner_id}' is unavailable.",
                category="validation",
                phase="request",
            )
            return

        asset = self._ensure_test_target_asset()
        if mode not in scanner.get("supported_modes", ["quick"]):
            self._json_error(
                "unsupported_mode",
                f"Scanner '{scanner_id}' does not support mode '{mode}'.",
                category="validation",
                phase="request",
            )
            return
        scan, validation_error = self.server.state.scan_manager.submit_scan(
            asset,
            scanner_id,
            mode,
            request_context=self._scan_request_context(payload),
        )
        if validation_error:
            self._json_response({"ok": False, "error": validation_error}, response_status_for_error(validation_error))
            return

        if scan is None:
            self._json_error(
                "scan_queue_failed",
                "Unable to queue the scan right now.",
                category="scanner",
                phase="submission",
            )
            return
        self._json_response({"asset": asset, "scan": scan}, HTTPStatus.CREATED)

    def _import_zap_report(self) -> None:
        if not self._require_permission("scan.create"):
            return
        self._audit("scan.zap_import_attempt", "scan", "")
        try:
            payload = self._read_json_body()
        except ValueError as exc:
            self._json_error("invalid_json", str(exc), category="validation", phase="request")
            return
        asset_id = payload.get("asset_id")
        report_json = str(payload.get("report_json", ""))

        if asset_id is None or not report_json.strip():
            self._json_error(
                "missing_import_fields",
                "asset_id and report_json are required",
                category="validation",
                phase="request",
            )
            return

        asset = self.server.state.database.get_asset(int(asset_id))
        if not asset:
            self._json_error("asset_not_found", "Asset not found", category="not_found", phase="request")
            return
        if not self.server.state.config.is_host_allowed(asset.get("host")):
            self._json_error(
                "host_not_allowlisted",
                f"{asset.get('host')} is no longer in the allowlist.",
                category="gating",
                phase="request",
            )
            return

        try:
            findings = parse_zap_report(report_json)
        except ZapReportError as exc:
            self._json_error("invalid_zap_report", str(exc), category="validation", phase="parse")
            return

        request_context = self._scan_request_context(payload)
        scan = self.server.state.database.create_scan(
            asset["id"],
            scanner="zap-report",
            target=str(asset.get("base_url") or ""),
            mode="quick",
            user_id=request_context["user_id"],
            requester_ip=request_context["requester_ip"],
            requester_user_agent=request_context["requester_user_agent"],
            scan_reason=request_context["scan_reason"] or "Imported a ZAP JSON security assessment.",
            auth_profile_id=int(asset["auth_profile_id"]) if asset.get("auth_profile_id") else None,
            max_runtime_seconds=10,
        )
        self.server.state.scan_manager.import_findings(
            scan["id"],
            asset["id"],
            findings,
            artifacts=[
                ScanArtifact(
                    scanner="zap-report",
                    artifact_type="raw-results",
                    label="zap-import-json",
                    content_type="application/json",
                    body=report_json,
                )
            ],
        )
        detail = self.server.state.database.get_scan_detail(scan["id"])
        self._json_response(detail or scan, HTTPStatus.CREATED)

    def _save_report_branding(self, path: str) -> None:
        if not self._require_permission("report.view"):
            return
        try:
            scan_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_scan_id", "Invalid scan id", category="validation", phase="request")
            return
        self._audit("branding.scan_override.update", "scan", str(scan_id))
        try:
            payload = self._read_json_body()
        except ValueError as exc:
            self._json_error("invalid_json", str(exc), category="validation", phase="request")
            return
        company_name = str(payload.get("company_name", "")).strip()[:200]
        report_title = str(payload.get("report_title", "")).strip()[:200]
        client_name = str(payload.get("client_name", "")).strip()[:200]
        result = self.server.state.database.save_report_branding(
            scan_id, company_name, report_title, client_name
        )
        self._json_response(result)

    # ----- White-label branding (workspace + per-client) -------------------

    _MAX_LOGO_BYTES = 512 * 1024  # 512 KB cap on the data URL string itself.
    _COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")

    def _validate_branding_payload(self, payload: dict[str, Any]) -> dict[str, str] | None:
        company_name = str(payload.get("company_name", "")).strip()[:200]
        footer_text = str(payload.get("footer_text", "")).strip()[:500]
        primary_color = str(payload.get("primary_color", "")).strip()
        accent_color = str(payload.get("accent_color", "")).strip()
        logo_data_url = str(payload.get("logo_data_url", "")).strip()
        if primary_color and not self._COLOR_RE.match(primary_color):
            self._json_error("invalid_color", "primary_color must be a #RRGGBB hex",
                             category="validation", phase="request")
            return None
        if accent_color and not self._COLOR_RE.match(accent_color):
            self._json_error("invalid_color", "accent_color must be a #RRGGBB hex",
                             category="validation", phase="request")
            return None
        if logo_data_url:
            if len(logo_data_url) > self._MAX_LOGO_BYTES:
                self._json_error("logo_too_large",
                                 f"Logo must be under {self._MAX_LOGO_BYTES // 1024} KB",
                                 category="validation", phase="request")
                return None
            if not logo_data_url.startswith("data:image/"):
                self._json_error("invalid_logo",
                                 "logo_data_url must be a data:image/* URL",
                                 category="validation", phase="request")
                return None
        return {
            "company_name": company_name,
            "logo_data_url": logo_data_url,
            "primary_color": primary_color,
            "accent_color": accent_color,
            "footer_text": footer_text,
        }

    def _save_workspace_branding(self) -> None:
        user = self._require_permission("client.manage")
        if not user:
            return
        try:
            payload = self._read_json_body()
        except ValueError as exc:
            self._json_error("invalid_json", str(exc), category="validation", phase="request")
            return
        fields = self._validate_branding_payload(payload)
        if fields is None:
            return
        result = self.server.state.database.save_workspace_branding(**fields)
        self.server.state.database.log_audit(
            "branding.workspace.update", "workspace", "1",
            actor_user_id=user.get("user_id"), actor_name=user.get("email", ""),
            metadata={"company_name": fields["company_name"]},
        )
        self._json_response({"branding": result})

    def _save_client_branding_route(self, path: str) -> None:
        user = self._require_permission("client.manage")
        if not user:
            return
        try:
            client_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_client_id", "Invalid client id",
                             category="validation", phase="request")
            return
        client = self.server.state.database.get_client(client_id)
        if not client:
            self._json_error("client_not_found", "Client not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        try:
            payload = self._read_json_body()
        except ValueError as exc:
            self._json_error("invalid_json", str(exc), category="validation", phase="request")
            return
        fields = self._validate_branding_payload(payload)
        if fields is None:
            return
        result = self.server.state.database.save_client_branding(client_id, **fields)
        self.server.state.database.log_audit(
            "branding.client.update", "client", str(client_id),
            actor_user_id=user.get("user_id"), actor_name=user.get("email", ""),
            metadata={"company_name": fields["company_name"]},
        )
        self._json_response({"branding": result})

    def _create_schedule(self) -> None:
        if not self._require_permission("schedule.manage"):
            return
        try:
            payload = self._read_json_body()
        except ValueError as exc:
            self._json_error("invalid_json", str(exc), category="validation", phase="request")
            return
        asset_id = payload.get("asset_id")
        if not asset_id:
            self._json_error("missing_asset_id", "asset_id is required", category="validation", phase="request")
            return
        asset = self.server.state.database.get_asset(int(asset_id))
        if not asset:
            self._json_error("asset_not_found", "Asset not found", category="not_found", phase="request")
            return
        scanner = str(payload.get("scanner", "builtin-passive")).strip() or "builtin-passive"
        mode = str(payload.get("mode", "quick")).strip() or "quick"
        frequency = str(payload.get("frequency", "weekly")).strip() or "weekly"
        if frequency not in ("daily", "weekly", "biweekly", "monthly"):
            self._json_error("invalid_frequency", "frequency must be daily, weekly, biweekly, or monthly", category="validation", phase="request")
            return
        result = self.server.state.database.create_schedule(int(asset_id), scanner, mode, frequency)
        self._audit("schedule.create", "schedule", str(result.get("id", "")), {"asset_id": int(asset_id), "scanner": scanner, "frequency": frequency})
        self._json_response(result, HTTPStatus.CREATED)

    def _toggle_schedule(self, path: str) -> None:
        if not self._require_permission("schedule.manage"):
            return
        try:
            schedule_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_id", "Invalid schedule id", category="validation", phase="request")
            return
        schedule = self.server.state.database.get_schedule(schedule_id)
        if not schedule:
            self._json_error("not_found", "Schedule not found", category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)
            return
        new_enabled = 0 if schedule.get("enabled") else 1
        result = self.server.state.database.update_schedule(schedule_id, enabled=new_enabled)
        self._audit("schedule.toggle", "schedule", str(schedule_id), {"enabled": bool(new_enabled)})
        self._json_response(result or {})

    def _delete_schedule(self, path: str) -> None:
        if not self._require_permission("schedule.manage"):
            return
        try:
            schedule_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_id", "Invalid schedule id", category="validation", phase="request")
            return
        deleted = self.server.state.database.delete_schedule(schedule_id)
        if not deleted:
            self._json_error("not_found", "Schedule not found", category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)
            return
        self._audit("schedule.delete", "schedule", str(schedule_id))
        self._json_response({"ok": True, "deleted": schedule_id})

    def _dismiss_alert(self, path: str) -> None:
        if not self._require_permission("alert.manage"):
            return
        try:
            alert_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_id", "Invalid alert id", category="validation", phase="request")
            return
        self._audit("alert.dismiss", "alert", str(alert_id))
        self.server.state.database.dismiss_alert(alert_id)
        self._json_response({"ok": True})

    def _mark_alert_read(self, path: str) -> None:
        if not self._require_permission("alert.manage"):
            return
        try:
            alert_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_id", "Invalid alert id", category="validation", phase="request")
            return
        self._audit("alert.read", "alert", str(alert_id))
        self.server.state.database.mark_alert_read(alert_id)
        self._json_response({"ok": True})

    def _update_finding_status(self, path: str) -> None:
        if not self._require_permission("finding.status"):
            return
        try:
            finding_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_id", "Invalid finding id", category="validation", phase="request")
            return
        # Buyer-trial F-02: cross-tenant status mutation must 404.
        if not self._load_authorized_finding(finding_id):
            return
        body = self._read_json_body()
        if not body or "status" not in body:
            self._json_error("missing_status", "status is required", category="validation", phase="request")
            return
        new_status = str(body["status"]).strip()
        # Step 8 — only user-settable statuses are accepted here. `verified`
        # and `regressed` are automation-only outcomes from the fix-
        # verification loop; rejecting them at the API edge keeps the rule
        # consistent with the DB-layer guard.
        valid = self.server.state.database.USER_SETTABLE_REMEDIATION_STATUSES
        if new_status not in valid:
            self._json_error(
                "invalid_status",
                f"status must be one of: {', '.join(sorted(valid))}",
                category="validation", phase="request",
            )
            return
        changed_by = self._actor_name() or str(body.get("changed_by", "local-operator")).strip() or "local-operator"
        note = str(body.get("note", "")).strip()
        result = self.server.state.database.update_finding_status(finding_id, new_status, changed_by, note)
        if result == "note_required":
            label = "justification note" if new_status == "false_positive" else "note"
            self._json_error("note_required", f"A {label} is required when moving to '{new_status}'", category="validation", phase="request")
            return
        if not result:
            self._json_error("not_found", "Finding not found", status=HTTPStatus.NOT_FOUND)
            return
        self._audit("finding.status_change", "finding", str(finding_id), {"new_status": new_status, "note": note})
        try:
            from sitewatch import notifier
            alert_type_map = {"fixed": "finding_fixed", "verified": "finding_verified"}
            if new_status in alert_type_map:
                alert_id = self.server.state.database.create_alert(
                    alert_type=alert_type_map[new_status],
                    severity=result.get("severity", "info"),
                    title=f"Finding {new_status}: {result.get('title', '')}",
                    message=f"Finding #{finding_id} moved to {new_status} by {changed_by}",
                    scan_id=result.get("scan_id"),
                    asset_id=result.get("asset_id"),
                    metadata={"finding_id": finding_id, "new_status": new_status, "changed_by": changed_by, "actor_name": self._actor_name(), "assignee_name": result.get("assignee_name", ""), "assignee_email": result.get("assignee_email", "")},
                )
                if alert_id:
                    notifier.dispatch_alert_async(self.server.state.database, alert_id)
        except Exception:
            pass
        self._json_response({"ok": True, "finding": result})

    def _update_finding_assignee(self, path: str) -> None:
        if not self._require_permission("finding.assign"):
            return
        try:
            finding_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_id", "Invalid finding id", category="validation", phase="request")
            return
        # Buyer-trial F-02: cross-tenant assignee mutation must 404.
        if not self._load_authorized_finding(finding_id):
            return
        body = self._read_json_body()
        if body is None:
            self._json_error("missing_body", "Request body is required", category="validation", phase="request")
            return
        assignee_user_id = body.get("assignee_user_id")
        if assignee_user_id is not None:
            try:
                assignee_user_id = int(assignee_user_id)
            except (ValueError, TypeError):
                self._json_error("invalid_user_id", "Invalid user id", category="validation", phase="request")
                return
            target_user = self.server.state.database.get_user(assignee_user_id)
            if not target_user:
                self._json_error("user_not_found", "Target user not found", category="validation", phase="request")
                return
        assignee = str(body.get("assignee", "")).strip()
        assignee_name = str(body.get("assignee_name", "")).strip() or assignee
        assignee_email = str(body.get("assignee_email", "")).strip()
        if assignee_email and not _is_valid_email(assignee_email):
            self._json_error("invalid_email", "Invalid email format", category="validation", phase="request")
            return
        owner_source = str(body.get("owner_source", "manual")).strip()
        result = self.server.state.database.update_finding_assignee(
            finding_id,
            assignee=assignee,
            assignee_name=assignee_name,
            assignee_email=assignee_email,
            owner_source=owner_source,
            assignee_user_id=assignee_user_id,
        )
        if not result:
            self._json_error("not_found", "Finding not found", status=HTTPStatus.NOT_FOUND)
            return
        self._audit("finding.assign", "finding", str(finding_id), {"assignee_name": assignee_name, "assignee_user_id": assignee_user_id})
        try:
            if assignee_name or assignee_email:
                from sitewatch import notifier
                alert_id = self.server.state.database.create_alert(
                    alert_type="finding_assigned",
                    severity=result.get("severity", "info"),
                    title=f"Finding assigned: {result.get('title', '')}",
                    message=f"Finding #{finding_id} assigned to {assignee_name or assignee_email}",
                    scan_id=result.get("scan_id"),
                    asset_id=result.get("asset_id"),
                    metadata={"finding_id": finding_id, "assignee_name": assignee_name, "assignee_email": assignee_email, "assignee_user_id": assignee_user_id},
                )
                if alert_id:
                    notifier.dispatch_alert_async(self.server.state.database, alert_id)
        except Exception:
            pass
        self._json_response({"ok": True, "finding": result})

    def _add_finding_comment(self, path: str) -> None:
        if not self._require_permission("finding.comment"):
            return
        try:
            finding_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_id", "Invalid finding id", category="validation", phase="request")
            return
        # Buyer-trial F-02: cross-tenant comment must 404.
        if not self._load_authorized_finding(finding_id):
            return
        self._audit("finding.comment", "finding", str(finding_id))
        body = self._read_json_body()
        if not body or not str(body.get("text", "")).strip():
            self._json_error("missing_text", "text is required", category="validation", phase="request")
            return
        author = self._actor_name() or str(body.get("author", "local-operator")).strip() or "local-operator"
        result = self.server.state.database.add_finding_comment(finding_id, author, str(body["text"]))
        if not result:
            self._json_error("not_found", "Finding not found", status=HTTPStatus.NOT_FOUND)
            return
        self._json_response({"ok": True, "comment": result}, status=HTTPStatus.CREATED)

    def _queue_verify_scan(self, path: str) -> None:
        if not self._require_permission("finding.verify"):
            return
        try:
            finding_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_id", "Invalid finding id", category="validation", phase="request")
            return
        # Buyer-trial F-02: gated load (handles missing AND cross-tenant).
        finding = self._load_authorized_finding(finding_id)
        if not finding:
            return
        rem_status = finding.get("remediation_status") or "open"
        if rem_status not in ("fixed", "verified"):
            self._json_error("invalid_status", "Verification scan requires finding status 'fixed' or 'verified'", category="validation", phase="request")
            return
        asset_id = finding["asset_id"]
        scanner = finding.get("scanner") or "builtin-passive"
        asset = self.server.state.database.get_asset_detail(asset_id)
        if not asset:
            self._json_error("asset_not_found", "Associated asset not found", status=HTTPStatus.NOT_FOUND)
            return
        host = asset.get("host") or asset.get("root_hostname") or ""
        if not self.server.state.config.is_host_allowed(host):
            self._json_error("not_allowed", f"Host {host} is not in the allowlist", category="authorization", phase="request")
            return
        scan_reason = f"verification re-scan for finding #{finding_id}: {finding.get('title', '')}"
        try:
            scan = self.server.state.scan_manager.submit_scan(
                asset=asset,
                scanner_id=scanner,
                mode="quick",
                requester_ip="",
                requester_user_agent="SiteWatch verification",
                scan_reason=scan_reason,
            )
            self._json_response({"ok": True, "scan": scan}, status=HTTPStatus.CREATED)
        except Exception as exc:
            self._json_error("scan_error", str(exc), category="scan", phase="enqueue")

    def _create_finding_ticket(self, path: str) -> None:
        if not self._require_permission("finding.ticket"):
            return
        try:
            finding_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_id", "Invalid finding id", category="validation", phase="request")
            return
        self._audit("finding.ticket_create_attempt", "finding", str(finding_id))
        # Buyer-trial F-02: gated load (handles missing AND cross-tenant).
        finding = self._load_authorized_finding(finding_id)
        if not finding:
            return
        body = self._read_json_body()
        provider = str(body.get("provider", "")).strip() if body else ""
        if provider not in ("jira", "github", "linear"):
            self._json_error("invalid_provider", "provider must be 'jira', 'github', or 'linear'", category="validation", phase="request")
            return
        existing_ticket = finding.get("ticket_id") or ""
        force_new = body.get("force_new", False) if body else False
        if existing_ticket and not force_new:
            self._json_error(
                "ticket_exists",
                f"Finding already has a linked ticket ({finding.get('ticket_provider', '')}: {existing_ticket}). Pass force_new=true to create another.",
                category="validation", phase="request",
            )
            return

        int_config = self.server.state.database._get_integration_config_raw(provider)
        if not int_config or not int_config.get("config"):
            self._json_error("not_configured", f"{provider} integration is not configured", category="integration", phase="request")
            return
        config = int_config["config"]
        token = config.get("api_token") or config.get("token") or ""
        if not token:
            self._json_error("no_token", f"No API token configured for {provider}", category="integration", phase="request")
            return

        asset = self.server.state.database.get_asset_detail(finding["asset_id"])
        asset_url = asset.get("base_url", "") if asset else ""
        sev = finding.get("severity", "unknown")
        sev_impact = {
            "critical": "Immediate risk — requires urgent remediation",
            "high": "High priority — could weaken access controls or expose data",
            "medium": "Moderate risk — reduces overall security posture",
            "low": "Low impact — minor configuration or informational issue",
            "info": "Informational observation — no direct risk",
        }
        business_impact = sev_impact.get(sev, "Security finding requiring review")
        risk_priority = f"{sev.capitalize()} Priority"

        ticket_body_lines = [
            f"**Severity:** {finding.get('severity', 'unknown')}",
            f"**Risk Priority:** {risk_priority}",
            f"**Business Impact:** {business_impact}",
            f"**Asset:** {asset_url}",
            f"**URL:** {finding.get('url', '')}",
            "",
            f"**Description:** {finding.get('description', '')}",
            "",
            f"**Evidence:**\n```\n{finding.get('evidence', '')}\n```",
            "",
            f"**Recommendation:** {finding.get('recommendation', '')}",
            "",
            f"**Scan ID:** {finding.get('scan_id', '')}",
        ]
        ticket_body = "\n".join(ticket_body_lines)
        ticket_title = f"[{finding.get('severity', '').upper()}] {finding.get('title', 'Security Finding')}"

        import urllib.request
        ticket_id = ""
        ticket_url = ""
        ticket_key = ""
        try:
            if provider == "github":
                repo = config.get("repo", "")
                if not repo:
                    self._json_error("no_repo", "GitHub repo not configured (owner/repo format)", category="integration", phase="request")
                    return
                api_url = f"https://api.github.com/repos/{repo}/issues"
                payload = json.dumps({"title": ticket_title, "body": ticket_body, "labels": ["security", finding.get("severity", "")]}).encode()
                req = urllib.request.Request(api_url, data=payload, method="POST", headers={
                    "Authorization": f"token {token}",
                    "Accept": "application/vnd.github.v3+json",
                    "Content-Type": "application/json",
                })
                with urllib.request.urlopen(req, timeout=15) as resp:
                    result = json.loads(resp.read().decode())
                    ticket_id = str(result.get("number", ""))
                    ticket_key = f"#{ticket_id}"
                    ticket_url = result.get("html_url", "")

            elif provider == "jira":
                base_url = config.get("base_url", "").rstrip("/")
                project_key = config.get("project_key", "")
                email = config.get("email", "")
                if not base_url or not project_key:
                    self._json_error("no_jira_config", "Jira base_url and project_key are required", category="integration", phase="request")
                    return
                api_url = f"{base_url}/rest/api/2/issue"
                import base64
                auth_str = base64.b64encode(f"{email}:{token}".encode()).decode()
                payload = json.dumps({
                    "fields": {
                        "project": {"key": project_key},
                        "summary": ticket_title,
                        "description": ticket_body,
                        "issuetype": {"name": "Bug"},
                        "priority": {"name": "High" if finding.get("severity") in ("critical", "high") else "Medium"},
                        "labels": ["security", finding.get("severity", "")],
                    }
                }).encode()
                req = urllib.request.Request(api_url, data=payload, method="POST", headers={
                    "Authorization": f"Basic {auth_str}",
                    "Content-Type": "application/json",
                })
                with urllib.request.urlopen(req, timeout=15) as resp:
                    result = json.loads(resp.read().decode())
                    ticket_id = result.get("key", "")
                    ticket_key = ticket_id
                    ticket_url = f"{base_url}/browse/{ticket_id}"

            elif provider == "linear":
                team_id = config.get("team_id", "")
                if not team_id:
                    self._json_error("no_linear_config", "Linear team_id is required", category="integration", phase="request")
                    return
                priority_map = {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 0}
                gql_query = json.dumps({
                    "query": """
                        mutation CreateIssue($input: IssueCreateInput!) {
                            issueCreate(input: $input) {
                                success
                                issue { id identifier url title }
                            }
                        }
                    """,
                    "variables": {
                        "input": {
                            "teamId": team_id,
                            "title": ticket_title,
                            "description": ticket_body,
                            "priority": priority_map.get(finding.get("severity", ""), 3),
                            "labelIds": [],
                        }
                    }
                }).encode()
                req = urllib.request.Request(
                    "https://api.linear.app/graphql",
                    data=gql_query, method="POST",
                    headers={
                        "Authorization": token,
                        "Content-Type": "application/json",
                    },
                )
                with urllib.request.urlopen(req, timeout=15) as resp:
                    result = json.loads(resp.read().decode())
                    issue_data = result.get("data", {}).get("issueCreate", {}).get("issue", {})
                    ticket_id = issue_data.get("id", "")
                    ticket_key = issue_data.get("identifier", "")
                    ticket_url = issue_data.get("url", "")

        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode()[:500]
            except Exception:
                pass
            self._json_error("ticket_api_error", f"{provider} API error ({exc.code}): {err_body}", category="integration", phase="create_ticket")
            return
        except Exception as exc:
            self._json_error("ticket_error", f"Failed to create {provider} ticket: {exc}", category="integration", phase="create_ticket")
            return

        updated = self.server.state.database.create_ticket_record(finding_id, provider, ticket_id, ticket_url, ticket_key=ticket_key or ticket_id)
        self.server.state.database.update_finding_assignee(
            finding_id, assignee="", assignee_name=finding.get("assignee_name", ""),
            assignee_email=finding.get("assignee_email", ""), owner_source="ticket",
        )
        self._json_response({"ok": True, "finding": updated, "ticket_id": ticket_id, "ticket_url": ticket_url, "ticket_key": ticket_key}, status=HTTPStatus.CREATED)

    def _refresh_finding_ticket(self, path: str) -> None:
        if not self._require_permission("finding.ticket"):
            return
        try:
            finding_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_id", "Invalid finding id", category="validation", phase="request")
            return
        # Buyer-trial F-02: gated load (handles missing AND cross-tenant).
        finding = self._load_authorized_finding(finding_id)
        if not finding:
            return
        provider = finding.get("ticket_provider", "")
        ticket_id_val = finding.get("ticket_id", "")
        if not provider or not ticket_id_val:
            self._json_error("no_ticket", "No ticket linked to this finding", category="validation", phase="request")
            return
        int_config = self.server.state.database._get_integration_config_raw(provider)
        if not int_config or not int_config.get("config"):
            self._json_error("not_configured", f"{provider} integration is not configured", category="integration", phase="request")
            return
        config = int_config["config"]
        token = config.get("api_token") or config.get("token") or ""
        if not token:
            self._json_error("no_token", f"No API token configured for {provider}", category="integration", phase="request")
            return

        import urllib.request
        ticket_status = ""
        try:
            if provider == "github":
                repo = config.get("repo", "")
                api_url = f"https://api.github.com/repos/{repo}/issues/{ticket_id_val}"
                req = urllib.request.Request(api_url, method="GET", headers={
                    "Authorization": f"token {token}",
                    "Accept": "application/vnd.github.v3+json",
                })
                with urllib.request.urlopen(req, timeout=10) as resp:
                    result = json.loads(resp.read().decode())
                    ticket_status = result.get("state", "")
            elif provider == "jira":
                base_url = config.get("base_url", "").rstrip("/")
                import base64
                email = config.get("email", "")
                auth_str = base64.b64encode(f"{email}:{token}".encode()).decode()
                api_url = f"{base_url}/rest/api/2/issue/{ticket_id_val}"
                req = urllib.request.Request(api_url, method="GET", headers={
                    "Authorization": f"Basic {auth_str}",
                    "Content-Type": "application/json",
                })
                with urllib.request.urlopen(req, timeout=10) as resp:
                    result = json.loads(resp.read().decode())
                    ticket_status = result.get("fields", {}).get("status", {}).get("name", "")
            elif provider == "linear":
                gql_query = json.dumps({
                    "query": "query($id: String!) { issue(id: $id) { state { name } } }",
                    "variables": {"id": ticket_id_val}
                }).encode()
                req = urllib.request.Request(
                    "https://api.linear.app/graphql",
                    data=gql_query, method="POST",
                    headers={"Authorization": token, "Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req, timeout=10) as resp:
                    result = json.loads(resp.read().decode())
                    ticket_status = result.get("data", {}).get("issue", {}).get("state", {}).get("name", "")
        except Exception as exc:
            self._json_error("refresh_error", f"Failed to fetch ticket status: {exc}", category="integration", phase="ticket_refresh")
            return

        updated = self.server.state.database.update_ticket_status(finding_id, ticket_status)
        self._json_response({"ok": True, "finding": updated, "ticket_status": ticket_status})

    def _generate_finding_ai_suggestion(self, path: str) -> None:
        if not self._require_permission("finding.ai"):
            return
        try:
            finding_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_id", "Invalid finding id", category="validation", phase="request")
            return
        try:
            body = self._read_json_body() or {}
        except ValueError as exc:
            self._json_error("invalid_json", str(exc), category="validation", phase="request")
            return
        if not isinstance(body, dict):
            self._json_error("invalid_body", "Request body must be a JSON object", category="validation", phase="request")
            return
        force = bool(body.get("force", False))
        # Buyer-trial F-02: gated load (handles missing AND cross-tenant).
        finding = self._load_authorized_finding(finding_id)
        if not finding:
            return
        if not ai_service.is_configured():
            self._json_error(
                "ai_not_configured",
                "AI integration is not configured on this server.",
                category="integration", phase="request",
                status=HTTPStatus.SERVICE_UNAVAILABLE,
            )
            return
        if bool(finding.get("ai_edited")) and not force:
            self._json_error(
                "manual_lock",
                "This finding has manually edited AI guidance. Pass force=true to overwrite.",
                category="validation", phase="request", status=HTTPStatus.CONFLICT,
            )
            return
        result = ai_service.generate_remediation_suggestion(finding)
        if not result.get("ok"):
            self._json_error(
                "ai_failed",
                result.get("error") or "AI generation failed",
                category="integration", phase="request",
                status=HTTPStatus.BAD_GATEWAY,
            )
            return
        actor = self._actor_name() or "local-operator"
        suggestion_json = ai_service.format_suggestion_for_storage(result["suggestion"])
        updated = self.server.state.database.set_finding_ai_suggestion(
            finding_id,
            suggestion_json=suggestion_json,
            model=result.get("model", ""),
            actor=actor,
            edited=False,
            force=force,
        )
        if updated == "manual_lock":
            self._json_error(
                "manual_lock",
                "This finding has manually edited AI guidance. Pass force=true to overwrite.",
                category="validation", phase="request", status=HTTPStatus.CONFLICT,
            )
            return
        if not updated:
            self._json_error("not_found", "Finding not found", category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)
            return
        self._audit("finding.ai_generate", "finding", str(finding_id), {"model": result.get("model", ""), "force": force})
        self._json_response({
            "ok": True,
            "finding": updated,
            "suggestion": result["suggestion"],
            "model": result.get("model", ""),
        })

    def _save_finding_ai_suggestion(self, path: str) -> None:
        if not self._require_permission("finding.ai"):
            return
        try:
            finding_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_id", "Invalid finding id", category="validation", phase="request")
            return
        try:
            body = self._read_json_body()
        except ValueError as exc:
            self._json_error("invalid_json", str(exc), category="validation", phase="request")
            return
        if not body:
            self._json_error("missing_body", "Request body is required", category="validation", phase="request")
            return
        if not isinstance(body, dict):
            self._json_error("invalid_body", "Request body must be a JSON object", category="validation", phase="request")
            return
        # Buyer-trial F-02: gated load (handles missing AND cross-tenant).
        finding = self._load_authorized_finding(finding_id)
        if not finding:
            return
        # Accept either {suggestion: {...}} or top-level fields.
        sug_in = body.get("suggestion") if isinstance(body.get("suggestion"), dict) else body
        suggestion = {
            "what_this_means": str(sug_in.get("what_this_means", "")),
            "how_to_fix": str(sug_in.get("how_to_fix", "")),
            "example": str(sug_in.get("example", "")),
        }
        if not (suggestion["what_this_means"].strip() or suggestion["how_to_fix"].strip() or suggestion["example"].strip()):
            self._json_error("empty_suggestion", "Suggestion cannot be empty", category="validation", phase="request")
            return
        actor = self._actor_name() or "local-operator"
        suggestion_json = ai_service.format_suggestion_for_storage(suggestion)
        existing_model = finding.get("ai_model", "") or ""
        updated = self.server.state.database.set_finding_ai_suggestion(
            finding_id,
            suggestion_json=suggestion_json,
            model=existing_model,
            actor=actor,
            edited=True,
            force=True,
        )
        if not updated or updated == "manual_lock":
            self._json_error("not_found", "Finding not found", category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)
            return
        self._audit("finding.ai_edit", "finding", str(finding_id), {})
        self._json_response({"ok": True, "finding": updated})

    # =====================================================================
    # Report sharing (authenticated CRUD on report_shares)
    # =====================================================================

    def _create_report_share(self, path: str) -> None:
        if not self._require_permission("report.share"):
            return
        try:
            scan_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_scan_id", "Invalid scan id", category="validation", phase="request")
            return
        try:
            body = self._read_json_body() or {}
        except ValueError as exc:
            self._json_error("invalid_json", str(exc), category="validation", phase="request")
            return
        if not isinstance(body, dict):
            self._json_error("invalid_body", "Request body must be a JSON object", category="validation", phase="request")
            return

        scan = self.server.state.database.get_scan_detail(scan_id)
        if not scan:
            self._json_error("scan_not_found", "Scan not found", category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)
            return
        # Buyer-trial F-02: cross-tenant share creation must 404 instead
        # of letting an analyst mint a share token for someone else's scan.
        if not self._scan_export_authorized(scan):
            return

        # Optional expiration: hours-from-now or ISO timestamp.
        expires_at: str | None = None
        ttl_hours = body.get("ttl_hours")
        if ttl_hours is not None:
            try:
                hours = int(ttl_hours)
                if hours <= 0 or hours > 24 * 365:
                    raise ValueError("ttl out of range")
                from datetime import datetime as _dt, timedelta as _td, timezone as _tz
                expires_at = (_dt.now(_tz.utc) + _td(hours=hours)).isoformat()
            except (TypeError, ValueError):
                self._json_error("invalid_ttl", "ttl_hours must be a positive integer (max 8760)", category="validation", phase="request")
                return
        elif body.get("expires_at"):
            expires_at = str(body.get("expires_at"))

        password = str(body.get("password", "") or "")
        if password and len(password) < 4:
            self._json_error("weak_password", "Share password must be at least 4 characters", category="validation", phase="request")
            return

        user = self._current_user or {}
        share = self.server.state.database.create_report_share(
            scan_id,
            expires_at=expires_at,
            password=password,
            created_by_user_id=user.get("user_id"),
            created_by_name=user.get("name", ""),
        )
        if not share:
            self._json_error("scan_not_found", "Scan not found", category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)
            return
        self._audit("report.share_create", "scan", str(scan_id), {
            "share_id": share["id"],
            "expires_at": expires_at,
            "password_protected": bool(password),
        })
        share_url = self._build_share_url(share["token"])
        self._json_response({"ok": True, "share": share, "share_url": share_url}, HTTPStatus.CREATED)

    def _list_report_shares(self, path: str) -> None:
        if not self._require_permission("report.share"):
            return
        try:
            scan_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_scan_id", "Invalid scan id", category="validation", phase="request")
            return
        # Buyer-trial F-02: cross-tenant share enumeration must 404.
        scan = self.server.state.database.get_scan_detail(scan_id)
        if not scan or not self._scan_export_authorized(scan):
            if scan is None:
                self._json_error("scan_not_found", "Scan not found",
                                 category="not_found", phase="request",
                                 status=HTTPStatus.NOT_FOUND)
            return
        shares = self.server.state.database.list_report_shares(scan_id)
        for s in shares:
            s["status"] = self.server.state.database.share_status(s)
            s["share_url"] = self._build_share_url(s["token"])
        self._json_response({"shares": shares})

    def _revoke_report_share(self, path: str) -> None:
        if not self._require_permission("report.share"):
            return
        # Path: /api/scans/<scan_id>/shares/<share_id>/revoke
        parts = path.split("/")
        try:
            scan_id = int(parts[3])
            share_id = int(parts[5])
        except (ValueError, IndexError):
            self._json_error("invalid_id", "Invalid id", category="validation", phase="request")
            return
        # Buyer-trial F-02: cross-tenant share revocation must 404 AND the
        # share_id must actually belong to this scan (else an analyst could
        # combine an authorized scan_id with a guessed share_id from another
        # tenant).
        scan = self.server.state.database.get_scan_detail(scan_id)
        if not scan or not self._scan_export_authorized(scan):
            if scan is None:
                self._json_error("scan_not_found", "Scan not found",
                                 category="not_found", phase="request",
                                 status=HTTPStatus.NOT_FOUND)
            return
        scoped_shares = self.server.state.database.list_report_shares(scan_id)
        if not any(int(s.get("id", 0)) == share_id for s in scoped_shares):
            self._json_error("not_found", "Share not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        ok = self.server.state.database.revoke_report_share(share_id)
        if not ok:
            self._json_error("not_found", "Share not found", category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)
            return
        self._audit("report.share_revoke", "scan", str(scan_id), {"share_id": share_id})
        self._json_response({"ok": True})

    def _build_share_url(self, token: str) -> str:
        host = self.headers.get("Host", "")
        proto_hdr = self.headers.get("X-Forwarded-Proto", "")
        proto = proto_hdr or ("https" if self.headers.get("X-Forwarded-Ssl", "").lower() == "on" else "http")
        if host:
            return f"{proto}://{host}/share/{token}"
        return f"/share/{token}"

    # ----- Generic share endpoints (scope: scan | asset | client) ----------

    _VALID_SHARE_SCOPES = ("scan", "asset", "client")

    def _resolve_expires_at(self, body: dict[str, Any]) -> str | None | tuple[None, str]:
        """Compute ISO expires_at from the request body.

        Accepts ttl_hours (number, 0/blank = no expiry) OR explicit expires_at.
        Returns ISO timestamp, None for no expiry, or (None, error_msg) tuple.
        """
        if "expires_at" in body and body["expires_at"]:
            raw = str(body["expires_at"]).strip()
            try:
                dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            except ValueError:
                return (None, "expires_at must be ISO-8601")
            if dt <= datetime.now(timezone.utc):
                return (None, "expires_at must be in the future")
            return dt.isoformat()
        ttl = body.get("ttl_hours")
        if ttl in (None, "", 0, "0"):
            return None
        try:
            hours = float(ttl)
        except (TypeError, ValueError):
            return (None, "ttl_hours must be numeric")
        if hours <= 0 or hours > 24 * 365:
            return (None, "ttl_hours must be between 0 and 8760")
        exp = datetime.now(timezone.utc) + timedelta(hours=hours)
        return exp.isoformat()

    def _create_share_generic(self) -> None:
        if not self._require_permission("report.share"):
            return
        try:
            body = self._read_json_body() or {}
        except ValueError as exc:
            self._json_error("invalid_json", str(exc), category="validation", phase="request")
            return
        scope_type = str(body.get("scope_type", "")).strip()
        if scope_type not in self._VALID_SHARE_SCOPES:
            self._json_error("invalid_scope", "scope_type must be one of scan|asset|client",
                             category="validation", phase="request")
            return
        try:
            scope_id = int(body.get("scope_id"))
        except (TypeError, ValueError):
            self._json_error("invalid_scope_id", "scope_id is required",
                             category="validation", phase="request")
            return
        # Buyer-trial F-02: cross-tenant share creation must 404.
        if not self._share_scope_authorized(scope_type, scope_id):
            return
        exp = self._resolve_expires_at(body)
        if isinstance(exp, tuple):
            self._json_error("invalid_expiration", exp[1],
                             category="validation", phase="request")
            return
        password = str(body.get("password", "") or "")
        if password and len(password) < 4:
            self._json_error("password_too_short", "Password must be at least 4 characters",
                             category="validation", phase="request")
            return
        label = str(body.get("label", "") or "")
        user = self._current_user or {}
        share = self.server.state.database.create_share(
            scope_type=scope_type, scope_id=scope_id,
            expires_at=exp, password=password, label=label,
            created_by_user_id=user.get("user_id"),
            created_by_name=user.get("email", ""),
        )
        if not share:
            self._json_error("scope_not_found", "Share target does not exist",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        share["status"] = self.server.state.database.share_status(share)
        share["share_url"] = self._build_share_url(share["token"])
        self._audit("share.create", scope_type, str(scope_id), {
            "share_id": share["id"],
            "expires_at": share.get("expires_at"),
            "password_required": bool(share.get("password_required")),
        })
        self._json_response({"ok": True, "share": share, "share_url": share["share_url"]},
                            HTTPStatus.CREATED)

    def _list_shares_generic(self, query: str) -> None:
        if not self._require_permission("report.share"):
            return
        params = parse_qs(query or "")
        scope_type = (params.get("scope_type", [""])[0] or "").strip() or None
        scope_id_raw = (params.get("scope_id", [""])[0] or "").strip()
        scope_id = None
        if scope_id_raw:
            try:
                scope_id = int(scope_id_raw)
            except ValueError:
                self._json_error("invalid_scope_id", "scope_id must be numeric",
                                 category="validation", phase="request")
                return
        if scope_type and scope_type not in self._VALID_SHARE_SCOPES:
            self._json_error("invalid_scope", "scope_type must be one of scan|asset|client",
                             category="validation", phase="request")
            return
        # Buyer-trial F-02: a non-operator must not enumerate every share
        # on the platform. When a scope is supplied, gate by ownership;
        # otherwise restrict the open-ended listing to platform-operators
        # (super_admin only — per-tenant admins must NOT see other
        # customers' shares).
        user = self._current_user or {}
        if (user.get("role") or "") != "super_admin":
            if scope_type and scope_id is not None:
                if not self._share_scope_authorized(scope_type, scope_id):
                    return
            else:
                self._json_error("forbidden", "scope_type and scope_id are required",
                                 category="authorization", phase="request",
                                 status=HTTPStatus.FORBIDDEN)
                return
        shares = self.server.state.database.list_shares(scope_type=scope_type, scope_id=scope_id)
        for s in shares:
            s["status"] = self.server.state.database.share_status(s)
            s["share_url"] = self._build_share_url(s["token"])
        self._json_response({"shares": shares})

    def _revoke_share_generic(self, path: str) -> None:
        if not self._require_permission("report.share"):
            return
        try:
            share_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_share_id", "Invalid share id",
                             category="validation", phase="request")
            return
        # Buyer-trial F-02: cross-tenant revocation must 404. Look up the
        # share row to recover its scope, then run the same scope check.
        share_rows = self.server.state.database.list_shares()
        share = next((s for s in share_rows if int(s.get("id", 0)) == share_id), None)
        if not share:
            self._json_error("share_not_found", "Share not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        if not self._share_scope_authorized(str(share.get("scope_type") or "scan"),
                                            int(share.get("scope_id") or 0)):
            return
        ok = self.server.state.database.revoke_report_share(share_id)
        if not ok:
            self._json_error("share_not_found", "Share not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        self._audit("share.revoke", "share", str(share_id), {})
        self._json_response({"ok": True})

    def _share_access_log(self, path: str) -> None:
        if not self._require_permission("report.share"):
            return
        try:
            share_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_share_id", "Invalid share id",
                             category="validation", phase="request")
            return
        # Buyer-trial F-02: cross-tenant access-log enumeration must 404.
        # Resolve the share -> scope -> asset, then run the same scope check.
        share_rows = self.server.state.database.list_shares()
        share = next((s for s in share_rows if int(s.get("id", 0)) == share_id), None)
        if not share:
            self._json_error("share_not_found", "Share not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        if not self._share_scope_authorized(str(share.get("scope_type") or "scan"),
                                            int(share.get("scope_id") or 0)):
            return
        events = self.server.state.database.list_share_access(share_id, limit=100)
        self._json_response({"events": events})

    # ----- Onboarding: one-click demo workspace seed -----------------------

    def _seed_demo_workspace(self) -> None:
        """Create a verified demo asset + completed scan with sample findings.

        Idempotent: if a demo asset already exists, returns it unchanged. Only
        admins can trigger this so it can't be abused by lower-priv accounts.
        Buyer-trial F-02: tightened to platform-operator only. The seed
        reads/writes globally (unscoped list_assets / delete) so even a
        per-tenant admin must not be able to observe or destroy another
        customer's demo data.
        """
        if not self._require_super_admin():
            return
        db = self.server.state.database
        existing = next((a for a in db.list_assets()
                         if (a.get("name") or "").startswith("Demo · ")
                         or (a.get("base_url") or "") == "https://example.com"
                         or (a.get("host") or "") == "example.com"), None)
        if existing:
            scans = db.list_scans(int(existing["id"])) or []
            self._json_response({"ok": True, "asset": existing,
                                 "scan_id": (scans[0]["id"] if scans else None),
                                 "already_seeded": True})
            return

        user = self._current_user or {}
        # Buyer-trial F-02: stamp the seeding admin's id as the demo asset
        # owner so it doesn't become a NULL-owner cross-tenant island.
        asset = db.create_asset(
            "Demo · example.com",
            "https://example.com",
            "example.com",
            "Sample data seeded by SiteWatch onboarding (example.com is IANA-reserved).",
            asset_type="website",
            environment="production",
            verification_status="verified",
            verification_method="demo seed",
            verified_at=utc_now(),
            owner_user_id=int(user.get("user_id")) if user.get("user_id") else None,
        )

        scan = db.create_scan(
            asset_id=int(asset["id"]),
            scanner="builtin-passive",
            target="https://example.com",
            mode="passive",
            user_id=str(user.get("user_id") or "demo-seed"),
            scan_reason="Demo data seeded for onboarding walkthrough.",
        )
        scan_id = int(scan["id"])
        db.mark_scan_running(scan_id) if hasattr(db, "mark_scan_running") else None
        sample_findings = [
            {"rule_id": "demo-missing-hsts", "title": "Missing Strict-Transport-Security header",
             "severity": "medium", "url": "https://example.com/",
             "description": "The response did not include an HSTS header, allowing protocol downgrade attacks on first visit.",
             "evidence": "GET / → no Strict-Transport-Security in response headers",
             "recommendation": "Set Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
             "category": "transport", "source": "demo", "scanner": "builtin-passive",
             "fingerprint": "demo-hsts-1"},
            {"rule_id": "demo-cookie-flags", "title": "Session cookie missing Secure flag",
             "severity": "high", "url": "https://example.com/login",
             "description": "A session cookie was issued without the Secure attribute and could leak over plaintext channels.",
             "evidence": "Set-Cookie: sid=abc; Path=/; HttpOnly  (Secure missing)",
             "recommendation": "Add Secure (and SameSite=Lax|Strict) to all auth cookies.",
             "category": "session", "source": "demo", "scanner": "builtin-passive",
             "fingerprint": "demo-cookie-1"},
            {"rule_id": "demo-server-banner", "title": "Server software version disclosed",
             "severity": "low", "url": "https://example.com/",
             "description": "The Server header reveals the exact version of the web server, which aids targeted exploits.",
             "evidence": "Server: nginx/1.18.0",
             "recommendation": "Strip or generalize the Server response header.",
             "category": "info-disclosure", "source": "demo", "scanner": "builtin-passive",
             "fingerprint": "demo-server-1"},
            {"rule_id": "demo-csp-missing", "title": "No Content-Security-Policy",
             "severity": "medium", "url": "https://example.com/",
             "description": "No CSP header was present. A baseline policy would mitigate XSS and data-exfil risks.",
             "evidence": "GET / → no Content-Security-Policy header",
             "recommendation": "Deploy a starter CSP (default-src 'self'; …) and tighten over time.",
             "category": "headers", "source": "demo", "scanner": "builtin-passive",
             "fingerprint": "demo-csp-1"},
        ]
        db.add_findings(scan_id, int(asset["id"]), sample_findings)
        db.mark_scan_completed(scan_id)
        self._audit("demo.seed", "asset", str(asset["id"]),
                    {"scan_id": scan_id, "findings": len(sample_findings)})
        self._json_response({"ok": True, "asset": asset, "scan_id": scan_id})

    def _unseed_demo_workspace(self) -> None:
        """Cascade-delete the seeded demo asset(s) plus any example.com
        sample data left behind from earlier sessions.  Admin-only.
        Buyer-trial F-02: tightened to platform-operator only — the
        underlying delete_demo_workspace() is unscoped, so a per-tenant
        admin must not be able to destroy another customer's demo data.
        """
        if not self._require_super_admin():
            return
        db = self.server.state.database
        counts = db.delete_demo_workspace()
        self._audit("demo.unseed", "asset", "*", counts)
        self._json_response({"ok": True, "removed": counts})

    # =====================================================================
    # Public share surface (no login required)
    # =====================================================================

    def _throttle_ip(self, bucket: str, max_hits: int, window_seconds: float) -> bool:
        """Pure-IP rate limit for unauthenticated public endpoints
        (login, forgot-password, reset-password). Returns True when the
        request should proceed; emits a 429 and returns False when
        throttled. Keyed strictly on the socket peer because the caller
        has no session yet — see _client_ip for the X-Forwarded-For
        rationale.
        """
        ip = self._client_ip()
        if not _rate_limit_check(bucket, f"ip:{ip}", max_hits=max_hits, window_seconds=window_seconds):
            self._json_error(
                "rate_limited",
                f"Too many {bucket} requests; slow down and retry shortly.",
                category="rate_limit", phase="request",
                status=HTTPStatus.TOO_MANY_REQUESTS,
            )
            return False
        return True

    def _throttle_authed(self, bucket: str, max_hits: int, window_seconds: float) -> bool:
        """Per-user (falls back to IP) rate limit for authenticated write
        endpoints. Returns True when the request should proceed; emits a
        429 + audit log and returns False when throttled.

        Keyed on user_id so a single attacker can't multiply throughput
        by rotating IPs (and so a NAT'd organization isn't punished for
        one bad actor). Falls back to IP for the rare unauthenticated
        path that calls this.
        """
        user = self._current_user or {}
        uid = user.get("id")
        key_ip = f"u:{uid}" if uid else f"ip:{self._client_ip()}"
        if not _rate_limit_check(bucket, key_ip, max_hits=max_hits, window_seconds=window_seconds):
            self._audit("rate_limit.exceeded", "endpoint", bucket,
                        {"max_hits": max_hits, "window_seconds": window_seconds})
            self._json_error(
                "rate_limited",
                f"Too many {bucket} requests; slow down and retry shortly.",
                category="rate_limit", phase="request",
                status=HTTPStatus.TOO_MANY_REQUESTS,
            )
            return False
        return True

    def _client_ip(self) -> str:
        # SECURITY: rate limiting on the public share surface keys on the real
        # socket peer ONLY. X-Forwarded-For is client-controllable and an
        # attacker can rotate spoofed values to defeat throttles; we therefore
        # never feed it into the rate-limit bucket. This may aggregate distinct
        # clients sitting behind a single trusted reverse proxy under one
        # bucket — that is the safe trade-off for brute-force protection given
        # we have no configured trusted-proxy allowlist.
        return self.client_address[0] if self.client_address else ""

    def _share_unlock_cookie_name(self, token: str) -> str:
        # Use only token chars that are safe for cookie names
        safe = re.sub(r"[^A-Za-z0-9_-]", "", token)[:48]
        return f"{SHARE_UNLOCK_COOKIE_PREFIX}{safe}"

    def _share_unlock_secret(self) -> bytes:
        sec = _SHARE_SECRET_HOLDER.get("secret")
        if not sec:
            sec = secrets.token_bytes(32)
            _SHARE_SECRET_HOLDER["secret"] = sec
        return sec

    def _make_share_unlock_token(self, token: str) -> str:
        exp = int(time.time()) + SHARE_UNLOCK_TTL_SECONDS
        msg = f"{token}|{exp}".encode()
        sig = hmac.new(self._share_unlock_secret(), msg, hashlib.sha256).hexdigest()
        return f"{exp}.{sig}"

    def _check_share_unlock_cookie(self, token: str) -> bool:
        cookie_header = self.headers.get("Cookie", "")
        name = self._share_unlock_cookie_name(token)
        value = ""
        for part in cookie_header.split(";"):
            part = part.strip()
            if part.startswith(f"{name}="):
                value = part[len(name) + 1:]
                break
        if not value or "." not in value:
            return False
        exp_s, sig = value.split(".", 1)
        try:
            exp = int(exp_s)
        except ValueError:
            return False
        if exp < int(time.time()):
            return False
        msg = f"{token}|{exp}".encode()
        expected = hmac.new(self._share_unlock_secret(), msg, hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, expected)

    def _resolve_active_share(self, token: str) -> dict[str, Any] | None:
        share = self.server.state.database.get_report_share_by_token(token)
        if not share:
            return None
        if self.server.state.database.share_status(share) != "active":
            return None
        return share

    def _share_not_found(self) -> None:
        # Always return 404 for any invalid / expired / revoked / mismatched token
        # so we don't leak existence.
        self._json_error("not_found", "Not found", category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)

    def _handle_share_get(self, parsed: Any) -> None:
        # /share/<token>             -> serve share viewer HTML
        # /share/<token>/data        -> JSON client-view payload
        # /share/<token>/report.pdf  -> PDF client-mode export
        ip = self._client_ip()
        if not _rate_limit_check("share_get", ip, max_hits=120, window_seconds=60):
            self._send_simple_response(HTTPStatus.TOO_MANY_REQUESTS, "Too many requests")
            return
        parts = parsed.path.split("/")
        # parts: ['', 'share', '<token>', maybe 'data' or 'report.pdf']
        if len(parts) < 3 or not parts[2]:
            self._send_simple_response(HTTPStatus.NOT_FOUND, "Not found")
            return
        token = parts[2]
        # Token shape sanity check before any DB hit (prevent path tricks).
        if not re.match(r"^[A-Za-z0-9_-]{16,128}$", token):
            self._send_simple_response(HTTPStatus.NOT_FOUND, "Not found")
            return
        sub = parts[3] if len(parts) >= 4 else ""

        if sub == "":
            # Serve viewer HTML (token validation happens via JS calling /data).
            # For trust shares we serve a different (lighter, client-safe) viewer.
            preview = self._resolve_active_share(token)
            if preview and str(preview.get("scope_type")) == "trust_asset":
                self._serve_share_viewer(filename="trust_share.html")
            else:
                self._serve_share_viewer()
            return

        share = self._resolve_active_share(token)
        if not share:
            self._share_not_found()
            return
        if share.get("password_required") and not self._check_share_unlock_cookie(token):
            self._json_error(
                "password_required",
                "Password required",
                category="auth", phase="request", status=HTTPStatus.UNAUTHORIZED,
            )
            return

        scope_type = str(share.get("scope_type") or "scan")
        scope_id = int(share.get("scope_id") or share.get("scan_id") or 0)
        ip = self._client_ip()
        ua = self.headers.get("User-Agent", "")[:256]
        db = self.server.state.database

        # /share/<token>/data — scope-specific summary payload.
        if sub == "data":
            if scope_type == "scan":
                scan = db.get_scan_detail(scope_id)
                if not scan:
                    self._share_not_found()
                    return
                db.record_share_access(int(share["id"]), ip)
                db.log_share_access(int(share["id"]), ip=ip, user_agent=ua, outcome="view")
                payload = self._client_view_payload(scan, share=share)
                payload["scope_type"] = "scan"
                self._json_response(payload)
                return
            if scope_type == "asset":
                payload = self._share_asset_index(scope_id)
                if payload is None:
                    self._share_not_found()
                    return
                db.record_share_access(int(share["id"]), ip)
                db.log_share_access(int(share["id"]), ip=ip, user_agent=ua, outcome="view")
                self._json_response(payload)
                return
            if scope_type == "client":
                payload = self._share_client_index(scope_id)
                if payload is None:
                    self._share_not_found()
                    return
                db.record_share_access(int(share["id"]), ip)
                db.log_share_access(int(share["id"]), ip=ip, user_agent=ua, outcome="view")
                self._json_response(payload)
                return
            if scope_type == "trust_asset":
                # Step 10 — client-safe Security Proof snapshot.
                from sitewatch import trust as _trust
                snap = _trust.compute_snapshot(db, scope_id)
                if snap is None:
                    self._share_not_found()
                    return
                db.record_share_access(int(share["id"]), ip)
                db.log_share_access(int(share["id"]), ip=ip, user_agent=ua,
                                    outcome="view:trust")
                snap["scope_type"] = "trust_asset"
                self._json_response(snap)
                return
            self._share_not_found()
            return

        # /share/<token>/report.pdf — only valid for scan-scope (legacy convenience).
        if sub == "report.pdf" and scope_type == "scan":
            scan = db.get_scan_detail(scope_id)
            if not scan:
                self._share_not_found()
                return
            self._serve_share_pdf(share, scan, ip, ua)
            return

        # /share/<token>/scan/<id>/data and /report.pdf — nested access for
        # asset- and client-scoped tokens. Strict scope ownership check.
        if len(parts) >= 6 and parts[3] == "scan":
            try:
                nested_scan_id = int(parts[4])
            except ValueError:
                self._share_not_found()
                return
            if not self._scan_in_share_scope(nested_scan_id, scope_type, scope_id):
                self._share_not_found()
                return
            scan = db.get_scan_detail(nested_scan_id)
            if not scan:
                self._share_not_found()
                return
            tail = parts[5]
            if tail == "data":
                db.record_share_access(int(share["id"]), ip)
                db.log_share_access(int(share["id"]), ip=ip, user_agent=ua,
                                    outcome=f"view:scan:{nested_scan_id}")
                payload = self._client_view_payload(scan, share=share)
                payload["scope_type"] = scope_type
                self._json_response(payload)
                return
            if tail == "report.pdf":
                self._serve_share_pdf(share, scan, ip, ua)
                return

        self._send_simple_response(HTTPStatus.NOT_FOUND, "Not found")

    def _serve_share_pdf(self, share: dict[str, Any], scan: dict[str, Any], ip: str, ua: str) -> None:
        db = self.server.state.database
        detail = self._scan_detail_payload(scan)
        try:
            from sitewatch.pdf_report import generate_pdf
            pdf_bytes = generate_pdf(detail, client_mode=True)
        except Exception as exc:
            self.server.state.logger.error("[HTTP_ERROR] Share PDF generation failed: %s", exc, exc_info=True)
            self._json_error("pdf_generation_failed", "PDF generation failed",
                             category="internal", phase="export",
                             status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return
        db.record_share_access(int(share["id"]), ip)
        db.log_share_access(int(share["id"]), ip=ip, user_agent=ua,
                            outcome=f"download:scan:{scan['id']}")
        self._file_response(pdf_bytes, content_type="application/pdf",
                            filename=f"sitewatch-report-{scan['id']}.pdf")

    def _scan_in_share_scope(self, scan_id: int, scope_type: str, scope_id: int) -> bool:
        """Strict server-side scope check for nested scan access."""
        db = self.server.state.database
        if scope_type == "scan":
            return scan_id == scope_id
        if scope_type == "asset":
            scan = db.get_scan(scan_id)
            return bool(scan and int(scan.get("asset_id") or 0) == scope_id)
        if scope_type == "client":
            scan = db.get_scan(scan_id)
            if not scan:
                return False
            asset = db.get_asset(int(scan.get("asset_id") or 0))
            return bool(asset and int(asset.get("client_id") or 0) == scope_id)
        return False

    def _share_asset_index(self, asset_id: int) -> dict[str, Any] | None:
        db = self.server.state.database
        asset = db.get_asset(asset_id)
        if not asset:
            return None
        scans = db.list_scans(asset_id) or []
        return {
            "scope_type": "asset",
            "asset": {"id": asset["id"], "name": asset.get("name"), "base_url": asset.get("base_url")},
            "scans": self._summarize_scans_for_share(scans),
        }

    def _share_client_index(self, client_id: int) -> dict[str, Any] | None:
        db = self.server.state.database
        client = db.get_client(client_id)
        if not client:
            return None
        assets = db.list_assets_for_client(client_id) or []
        scans_by_asset = []
        for a in assets:
            scans = db.list_scans(int(a["id"])) or []
            scans_by_asset.append({
                "asset": {"id": a["id"], "name": a.get("name"), "base_url": a.get("base_url")},
                "scans": self._summarize_scans_for_share(scans),
            })
        return {
            "scope_type": "client",
            "client": {"id": client["id"], "name": client.get("name")},
            "assets": scans_by_asset,
        }

    @staticmethod
    def _summarize_scans_for_share(scans: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for s in scans:
            if str(s.get("status")) != "completed":
                continue
            out.append({
                "id": s["id"],
                "scanner": s.get("scanner"),
                "mode": s.get("mode"),
                "completed_at": s.get("completed_at"),
                "target": s.get("target"),
            })
        return out

    def _handle_share_post(self, parsed: Any) -> None:
        # /share/<token>/unlock -> verify password, set short-lived cookie
        ip = self._client_ip()
        if not _rate_limit_check("share_post", ip, max_hits=20, window_seconds=60):
            self._send_simple_response(HTTPStatus.TOO_MANY_REQUESTS, "Too many requests")
            return
        parts = parsed.path.split("/")
        if len(parts) < 4 or parts[3] != "unlock":
            self._send_simple_response(HTTPStatus.NOT_FOUND, "Not found")
            return
        token = parts[2]
        if not re.match(r"^[A-Za-z0-9_-]{16,128}$", token):
            self._share_not_found()
            return
        # Stricter rate limit on unlock attempts to slow brute force.
        if not _rate_limit_check(f"share_unlock:{token}", ip, max_hits=8, window_seconds=60):
            self._send_simple_response(HTTPStatus.TOO_MANY_REQUESTS, "Too many attempts. Try again shortly.")
            return
        share = self._resolve_active_share(token)
        if not share:
            self._share_not_found()
            return
        try:
            body = self._read_json_body() or {}
        except ValueError:
            body = {}
        password = str(body.get("password", "") or "")
        if not share.get("password_required"):
            self._json_response({"ok": True})
            return
        if not self.server.state.database.verify_share_password(token, password):
            self._json_error("invalid_password", "Invalid password", category="auth", phase="request", status=HTTPStatus.UNAUTHORIZED)
            return
        cookie_value = self._make_share_unlock_token(token)
        cookie_name = self._share_unlock_cookie_name(token)
        cookie = (
            f"{cookie_name}={cookie_value}; Path=/share/{token}; HttpOnly; SameSite=Lax; "
            f"Max-Age={SHARE_UNLOCK_TTL_SECONDS}"
        )
        self._json_response_with_cookie({"ok": True}, cookie)

    # ===================== CLIENT PORTAL =====================

    def _serve_client_portal(self) -> None:
        state = self.server.state
        target = (state.static_dir / "client.html").resolve()
        try:
            target.relative_to(state.static_dir.resolve())
        except ValueError:
            self._send_simple_response(HTTPStatus.NOT_FOUND, "Not found")
            return
        if not target.exists() or not target.is_file():
            self._send_simple_response(HTTPStatus.NOT_FOUND, "Client portal unavailable")
            return
        body = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _client_portal_origin(self) -> str:
        host = self.headers.get("Host", "")
        proto = self.headers.get("X-Forwarded-Proto", "http")
        if host:
            return f"{proto}://{host}"
        return ""

    def _client_auth_request(self) -> None:
        # Magic-link request: rate-limited, neutral response, single-use token.
        sock_ip = ""
        try:
            sock_ip = self.client_address[0]
        except Exception:
            sock_ip = ""
        if not _rate_limit_check("client_login", sock_ip, max_hits=10, window_seconds=300):
            self._json_error(
                "rate_limited", "Too many requests; try again later.",
                category="rate_limit", phase="request", status=HTTPStatus.TOO_MANY_REQUESTS,
            )
            return
        try:
            body = self._read_json_body() or {}
        except ValueError as exc:
            self._json_error("invalid_body", str(exc), category="validation", phase="request")
            return
        email = str(body.get("email") or "").strip().lower()
        if not email or "@" not in email:
            # Always neutral response so attackers cannot enumerate emails.
            self._json_response({"ok": True, "message": "If that email is registered, a login link has been issued."})
            return
        db = self.server.state.database
        member = db.get_client_member_by_email(email)
        link = ""
        if member and not member.get("revoked"):
            token = db.issue_client_login_token(int(member["id"]), ttl_minutes=30)
            origin = self._client_portal_origin()
            link = f"{origin}/client/auth/verify?token={token}" if origin else f"/client/auth/verify?token={token}"
            self._audit_client(
                "client.login.request", "client_member", str(member["id"]),
                metadata={"client_id": int(member.get("client_id") or 0), "email": email},
            )
        # In dev / on a server without email integration, expose the link in the response
        # so the operator can deliver it manually. In a real deployment this would only
        # be sent via email and the response would always be empty.
        resp: dict[str, Any] = {"ok": True, "message": "If that email is registered, a login link has been issued."}
        if link:
            resp["dev_link"] = link
        self._json_response(resp)

    def _client_auth_verify(self, parsed: Any) -> None:
        qs = parse_qs(parsed.query)
        token = (qs.get("token", [""])[0] or "").strip()
        if not token:
            self._send_simple_response(HTTPStatus.BAD_REQUEST, "Missing token")
            return
        db = self.server.state.database
        member = db.consume_client_invite_token(token)
        if not member:
            # Redirect back to portal with error flag
            self.send_response(HTTPStatus.SEE_OTHER)
            self.send_header("Location", "/client?err=invalid_or_expired")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        sid = db.create_client_session(int(member["id"]), int(member["client_id"]), ttl_hours=72)
        self._audit_client(
            "client.login.success", "client_member", str(member["id"]),
            metadata={"client_id": int(member["client_id"]), "email": member.get("email", "")},
        )
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", "/client")
        self.send_header(
            "Set-Cookie",
            f"{CLIENT_SESSION_COOKIE_NAME}={sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age={72*3600}",
        )
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _client_auth_logout(self) -> None:
        cookie_header = self.headers.get("Cookie", "")
        token = ""
        for part in cookie_header.split(";"):
            part = part.strip()
            if part.startswith(f"{CLIENT_SESSION_COOKIE_NAME}="):
                token = part[len(CLIENT_SESSION_COOKIE_NAME) + 1:]
                break
        if token:
            self.server.state.database.delete_client_session(token)
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header(
            "Set-Cookie",
            f"{CLIENT_SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
        )
        body = json.dumps({"ok": True}).encode("utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle_client_api_get(self, parsed: Any) -> None:
        path = parsed.path
        # /api/client/auth/me — public-ish: returns 401 if no session, else profile
        if path == "/api/client/me":
            session = self._extract_client_session()
            if not session:
                self._json_error("unauthorized", "Client authentication required",
                                 category="auth", phase="request", status=HTTPStatus.UNAUTHORIZED)
                return
            self._json_response({
                "email": session.get("email"),
                "client_id": int(session.get("client_id") or 0),
                "client_name": session.get("client_name") or "",
                "role": session.get("role") or "client_viewer",
            })
            return

        session = self._require_client()
        if not session:
            return
        client_id = int(session["client_id"])
        db = self.server.state.database

        if path == "/api/client/branding":
            # Effective branding for this client: per-client over workspace default.
            ws = db.get_workspace_branding()
            cb = db.get_client_branding(client_id)
            def _pick(*c):
                for v in c:
                    if v: return str(v)
                return ""
            self._json_response({"branding": {
                "company_name": _pick(cb.get("company_name"), ws.get("company_name"), session.get("client_name")),
                "logo_data_url": _pick(cb.get("logo_data_url"), ws.get("logo_data_url")),
                "primary_color": _pick(cb.get("primary_color"), ws.get("primary_color")),
                "accent_color": _pick(cb.get("accent_color"), ws.get("accent_color")),
                "footer_text": _pick(cb.get("footer_text"), ws.get("footer_text")),
            }})
            return

        if path == "/api/client/assets":
            assets = db.list_assets_for_client(client_id)
            # Strip noisy internal columns.
            slim = []
            for a in assets:
                slim.append({
                    "id": a.get("id"),
                    "name": a.get("name") or "",
                    "base_url": a.get("base_url") or "",
                    "verification_status": a.get("verification_status") or "",
                    "created_at": a.get("created_at"),
                })
            self._json_response({"assets": slim})
            return

        if path == "/api/client/scans":
            scans = db.list_scans_for_client(client_id, limit=50)
            slim = []
            for s in scans:
                slim.append({
                    "id": s.get("id"),
                    "asset_id": s.get("asset_id"),
                    "asset_name": s.get("asset_name") or "",
                    "scanner": s.get("scanner") or "",
                    "mode": s.get("mode") or "",
                    "status": s.get("status") or "",
                    "completed_at": s.get("completed_at"),
                    "requested_at": s.get("requested_at"),
                })
            self._json_response({"scans": slim})
            return

        if path.startswith("/api/client/scans/"):
            tail = path[len("/api/client/scans/"):]
            if tail.endswith("/report.pdf"):
                try:
                    scan_id = int(tail.split("/")[0])
                except (ValueError, IndexError):
                    self._json_error("invalid_scan_id", "Invalid scan id", category="validation", phase="request")
                    return
                if not db.scan_belongs_to_client(scan_id, client_id):
                    self._json_error("scan_not_found", "Scan not found",
                                     category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)
                    return
                scan = db.get_scan_detail(scan_id)
                if not scan:
                    self._json_error("scan_not_found", "Scan not found",
                                     category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)
                    return
                detail = self._scan_detail_payload(scan)
                try:
                    from sitewatch.pdf_report import generate_pdf
                    pdf_bytes = generate_pdf(detail, client_mode=True)
                except Exception as exc:
                    self.server.state.logger.error("[HTTP_ERROR] Client PDF failed scan_id=%s: %s", scan_id, exc, exc_info=True)
                    self._json_error("pdf_generation_failed", "PDF generation failed",
                                     category="internal", phase="export",
                                     status=HTTPStatus.INTERNAL_SERVER_ERROR)
                    return
                self._audit_client("client.report.download", "scan", str(scan_id),
                                   metadata={"client_id": client_id, "format": "pdf"})
                self._file_response(pdf_bytes, content_type="application/pdf",
                                    filename=f"report-{scan_id}.pdf")
                return
            try:
                scan_id = int(tail)
            except ValueError:
                self._json_error("invalid_scan_id", "Invalid scan id", category="validation", phase="request")
                return
            if not db.scan_belongs_to_client(scan_id, client_id):
                self._json_error("scan_not_found", "Scan not found",
                                 category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)
                return
            scan = db.get_scan_detail(scan_id)
            if not scan:
                self._json_error("scan_not_found", "Scan not found",
                                 category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)
                return
            payload = self._client_view_payload(scan)
            self._audit_client("client.scan.view", "scan", str(scan_id),
                               metadata={"client_id": client_id})
            self._json_response(payload)
            return

        self._json_error("not_found", "Not found",
                         category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)

    # ----- Internal admin: client tenant management -----

    def _create_client_tenant(self) -> None:
        user = self._require_permission("client.manage")
        if not user:
            return
        try:
            body = self._read_json_body() or {}
        except ValueError as exc:
            self._json_error("invalid_body", str(exc), category="validation", phase="request")
            return
        name = str(body.get("name") or "").strip()
        if not name:
            self._json_error("invalid_name", "Client name is required",
                             category="validation", phase="request")
            return
        client = self.server.state.database.create_client(name, owner_user_id=int(user["user_id"]))
        self._audit("client.create", "client", str(client.get("id") or ""),
                    metadata={"name": name})
        self._json_response({"client": client}, status=HTTPStatus.CREATED)

    def _invite_client_member(self, raw_path: str) -> None:
        user = self._require_permission("client.manage")
        if not user:
            return
        # /api/clients/<id>/invite
        try:
            client_id = int(raw_path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_client_id", "Invalid client id",
                             category="validation", phase="request")
            return
        if not self.server.state.database.get_client(client_id):
            self._json_error("client_not_found", "Client not found",
                             category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)
            return
        try:
            body = self._read_json_body() or {}
        except ValueError as exc:
            self._json_error("invalid_body", str(exc), category="validation", phase="request")
            return
        email = str(body.get("email") or "").strip().lower()
        if not email or "@" not in email:
            self._json_error("invalid_email", "Valid email required",
                             category="validation", phase="request")
            return
        member, token = self.server.state.database.invite_client_member(client_id, email)
        origin = self._client_portal_origin()
        link = f"{origin}/client/auth/verify?token={token}" if origin else f"/client/auth/verify?token={token}"
        self._audit("client.invite", "client_member", str(member.get("id") or ""),
                    metadata={"client_id": client_id, "email": email})
        self._json_response({"member": member, "invite_link": link}, status=HTTPStatus.CREATED)

    def _revoke_client_member_route(self, raw_path: str) -> None:
        user = self._require_permission("client.manage")
        if not user:
            return
        # /api/clients/<id>/members/<member_id>/revoke
        parts = raw_path.split("/")
        try:
            client_id = int(parts[3])
            member_id = int(parts[5])
        except (ValueError, IndexError):
            self._json_error("invalid_id", "Invalid id", category="validation", phase="request")
            return
        member = self.server.state.database.get_client_member(member_id)
        if not member or int(member.get("client_id") or 0) != client_id:
            self._json_error("member_not_found", "Member not found",
                             category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)
            return
        ok = self.server.state.database.revoke_client_member(member_id)
        self._audit("client.member.revoke", "client_member", str(member_id),
                    metadata={"client_id": client_id})
        self._json_response({"ok": bool(ok)})

    def _cancel_job_route(self, raw_path: str) -> None:
        user = self._require_permission("job.manage")
        if not user:
            return
        try:
            job_id = int(raw_path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_job_id", "Invalid job id",
                             category="validation", phase="request")
            return
        ok = self.server.state.database.cancel_job(job_id)
        if not ok:
            self._json_error("job_not_cancellable",
                             "Only queued jobs can be cancelled",
                             category="validation", phase="request")
            return
        self._audit("job.cancel", "job", str(job_id))
        self._json_response({"ok": True})

    def _retry_job_route(self, raw_path: str) -> None:
        user = self._require_permission("job.manage")
        if not user:
            return
        try:
            job_id = int(raw_path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_job_id", "Invalid job id",
                             category="validation", phase="request")
            return
        ok = self.server.state.database.retry_job(job_id)
        if not ok:
            self._json_error("job_not_retryable",
                             "Only failed or cancelled jobs can be retried",
                             category="validation", phase="request")
            return
        self._audit("job.retry", "job", str(job_id))
        # Wake any idle workers so the requeued job runs immediately.
        jq = getattr(self.server.state, "job_queue", None)
        if jq is not None:
            try:
                jq._wakeup.set()
            except Exception:
                pass
        self._json_response({"ok": True})

    def _assign_asset_to_client_route(self, raw_path: str) -> None:
        user = self._require_permission("client.manage")
        if not user:
            return
        # /api/assets/<id>/assign-client
        try:
            asset_id = int(raw_path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_asset_id", "Invalid asset id",
                             category="validation", phase="request")
            return
        try:
            body = self._read_json_body() or {}
        except ValueError as exc:
            self._json_error("invalid_body", str(exc), category="validation", phase="request")
            return
        raw_cid = body.get("client_id")
        client_id: int | None
        if raw_cid in (None, "", 0, "0"):
            client_id = None
        else:
            try:
                client_id = int(raw_cid)
            except (TypeError, ValueError):
                self._json_error("invalid_client_id", "Invalid client id",
                                 category="validation", phase="request")
                return
            if not self.server.state.database.get_client(client_id):
                self._json_error("client_not_found", "Client not found",
                                 category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)
                return
        ok = self.server.state.database.assign_asset_to_client(asset_id, client_id)
        if not ok:
            self._json_error("asset_not_found", "Asset not found",
                             category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)
            return
        self._audit("asset.assign_client", "asset", str(asset_id),
                    metadata={"client_id": client_id})
        self._json_response({"ok": True, "asset_id": asset_id, "client_id": client_id})

    # ===================== END CLIENT PORTAL =====================

    def _serve_share_viewer(self, filename: str = "share.html") -> None:
        state = self.server.state
        # Hard-coded list to prevent any path-traversal via filename injection.
        allowed = {"share.html", "trust_share.html"}
        if filename not in allowed:
            filename = "share.html"
        target = (state.static_dir / filename).resolve()
        if not target.exists() or not target.is_file():
            self._send_simple_response(HTTPStatus.NOT_FOUND, "Share viewer unavailable")
            return
        body = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        # No caching: shared links may be revoked at any time
        self.send_header("Cache-Control", "no-store")
        # Basic clickjacking + sniff protection on the public surface
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _send_simple_response(self, status: HTTPStatus, message: str) -> None:
        body = message.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # ----- Client-view (executive) payload transformation -----

    def _client_view_payload(self, scan: dict[str, Any], share: dict[str, Any] | None = None) -> dict[str, Any]:
        detail = self._scan_detail_payload(scan)
        report = detail.get("report") or {}
        summary = report.get("summary") or {}
        comparison = report.get("comparison") or {}
        sev_counts_raw = summary.get("severity_counts") or {}
        sev_counts = {
            "critical": int(sev_counts_raw.get("critical", 0) or 0),
            "high": int(sev_counts_raw.get("high", 0) or 0),
            "medium": int(sev_counts_raw.get("medium", 0) or 0),
            "low": int(sev_counts_raw.get("low", 0) or 0),
            "info": int(sev_counts_raw.get("info", 0) or 0),
        }
        risk_rating = self.server.state.database.compute_risk_rating(sev_counts)

        branding = detail.get("branding") or {}
        target = scan.get("target") or (report.get("metadata") or {}).get("target") or ""
        completed_at = scan.get("completed_at") or (report.get("metadata") or {}).get("completed_at")

        # Build simplified findings — strip evidence, internal IDs, technical fields.
        client_findings: list[dict[str, Any]] = []
        for f in (report.get("findings") or []):
            if str(f.get("status") or "") == "false_positive":
                continue
            ai = ai_service.parse_stored_suggestion(f.get("ai_suggestion") or "") if hasattr(ai_service, "parse_stored_suggestion") else None
            client_findings.append({
                "title": str(f.get("title") or ""),
                "severity": str(f.get("severity") or "info"),
                "url": str(f.get("url") or ""),
                "summary": _short_text(str(f.get("description") or "")),
                "business_impact": _business_impact_for(str(f.get("severity") or "info")),
                "remediation_status": str(f.get("remediation_status") or "open"),
                "ai_suggestion": ai,
                "ai_edited": bool(f.get("ai_edited")),
            })

        # Sort: critical -> high -> medium -> low -> info
        sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        client_findings.sort(key=lambda x: sev_rank.get(x["severity"], 5))

        # "What changed since last scan" — concise version
        change_summary: dict[str, Any] = {}
        if comparison.get("status") == "comparable":
            insights = comparison.get("change_insights") or {}
            change_summary = {
                "available": True,
                "new_count": int(comparison.get("new_count", 0) or 0),
                "resolved_count": int(comparison.get("resolved_count", 0) or 0),
                "recurring_count": int(comparison.get("recurring_count", 0) or 0),
                "risk_trend": str(insights.get("risk_trend") or "stable"),
                "risk_trend_label": str(insights.get("risk_trend_label") or ""),
                "bullets": [str(b) for b in (insights.get("bullets") or [])][:5],
            }
        else:
            change_summary = {"available": False}

        meta = {
            "scan_id": int(scan.get("id") or 0),
            "target": target,
            "completed_at": completed_at,
            "company_name": branding.get("company_name") or "SiteWatch",
            "report_title": branding.get("report_title") or "Security Assessment Report",
            "client_name": branding.get("client_name") or "",
        }
        share_meta = None
        if share:
            share_meta = {
                "expires_at": share.get("expires_at"),
                "password_protected": bool(share.get("password_required")),
            }
        what_this_means = _risk_summary_text(risk_rating, sev_counts)
        next_steps = _next_steps_for(risk_rating, sev_counts)

        # Phase 6 — client-safe Assessment Coverage Note. The detail
        # payload already carries the operator-grade summary; we
        # redact it here so customers never see internal status codes
        # or operator messages, only the coverage signal.
        assessment_access_client = self._client_safe_assessment_access(
            detail.get("assessment_access") or {}
        )

        return {
            "meta": meta,
            "share": share_meta,
            "risk_rating": risk_rating,
            "severity_counts": sev_counts,
            "totals": {
                "total_findings": len(client_findings),
                "confirmed": int(summary.get("confirmed_count", 0) or 0),
            },
            "what_this_means": what_this_means,
            "recommended_next_steps": next_steps,
            "change_summary": change_summary,
            "findings": client_findings,
            "assessment_access": assessment_access_client,
        }

    def _save_integration(self) -> None:
        if not self._require_permission("integration.manage"):
            return
        body = self._read_json_body()
        if not body:
            self._json_error("missing_body", "Request body is required", category="validation", phase="request")
            return
        provider = str(body.get("provider", "")).strip()
        if provider not in ("jira", "github"):
            self._json_error("invalid_provider", "provider must be 'jira' or 'github'", category="validation", phase="request")
            return
        config_data: dict[str, Any] = {}
        if provider == "github":
            config_data["token"] = str(body.get("token", "")).strip()
            config_data["repo"] = str(body.get("repo", "")).strip()
            if not config_data["token"]:
                self._json_error("missing_token", "GitHub token is required", category="validation", phase="request")
                return
        elif provider == "jira":
            config_data["api_token"] = str(body.get("api_token", "")).strip()
            config_data["base_url"] = str(body.get("base_url", "")).strip()
            config_data["project_key"] = str(body.get("project_key", "")).strip()
            config_data["email"] = str(body.get("email", "")).strip()
            if not config_data["api_token"]:
                self._json_error("missing_token", "Jira API token is required", category="validation", phase="request")
                return
            if config_data["base_url"]:
                from urllib.parse import urlparse as _urlparse
                parsed_base = _urlparse(config_data["base_url"])
                if parsed_base.scheme not in ("https",):
                    self._json_error("invalid_url", "Jira base URL must use HTTPS", category="validation", phase="request")
                    return
                if not parsed_base.hostname or not parsed_base.hostname.endswith(".atlassian.net"):
                    self._json_error("invalid_url", "Jira base URL must be an *.atlassian.net domain", category="validation", phase="request")
                    return
        enabled = bool(body.get("enabled", True))
        result = self.server.state.database.save_integration_config(provider, config_data, enabled)
        self._json_response({"ok": True, "integration": result})

    def _save_notification_channel(self) -> None:
        if not self._require_permission("channel.manage"):
            return
        body = self._read_json_body()
        if not body:
            self._json_error("missing_body", "Request body is required", category="validation", phase="request")
            return
        ch_type = str(body.get("channel_type", "")).strip()
        if ch_type not in self.server.state.database.VALID_CHANNEL_TYPES:
            self._json_error("invalid_type", "channel_type must be 'slack', 'teams', or 'webhook'", category="validation", phase="request")
            return
        name = str(body.get("name", "")).strip()
        if not name:
            self._json_error("missing_name", "Channel name is required", category="validation", phase="request")
            return

        channel_id = None
        try:
            if body.get("channel_id"):
                channel_id = int(body["channel_id"])
        except (ValueError, TypeError):
            self._json_error("invalid_id", "Invalid channel_id", category="validation", phase="request")
            return

        existing_config: dict[str, Any] = {}
        if channel_id:
            existing = self.server.state.database.get_notification_channel_raw(channel_id)
            if not existing:
                self._json_error("not_found", "Channel not found", status=HTTPStatus.NOT_FOUND)
                return
            existing_config = existing.get("config", {})

        config: dict[str, Any] = {}
        if ch_type in ("slack", "teams"):
            wh_url = str(body.get("webhook_url", "")).strip()
            if not wh_url and channel_id:
                wh_url = existing_config.get("webhook_url", "")
            if not wh_url:
                self._json_error("missing_url", "Webhook URL is required", category="validation", phase="request")
                return
            if not wh_url.startswith("https://"):
                self._json_error("invalid_url", "Webhook URL must use HTTPS", category="validation", phase="request")
                return
            config["webhook_url"] = wh_url
        elif ch_type == "webhook":
            url = str(body.get("url", "")).strip()
            if not url and channel_id:
                url = existing_config.get("url", "")
            if not url:
                self._json_error("missing_url", "Webhook URL is required", category="validation", phase="request")
                return
            if not url.startswith("https://"):
                self._json_error("invalid_url", "URL must use HTTPS", category="validation", phase="request")
                return
            config["url"] = url
            raw_headers = body.get("headers")
            if isinstance(raw_headers, dict):
                config["headers"] = {str(k): str(v) for k, v in raw_headers.items()}
            elif channel_id and existing_config.get("headers"):
                config["headers"] = existing_config["headers"]
            secret = str(body.get("secret", "")).strip()
            if secret:
                config["secret"] = secret
            elif channel_id and existing_config.get("secret"):
                config["secret"] = existing_config["secret"]

        alert_rules: dict[str, Any] = {}
        if body.get("alert_types"):
            if isinstance(body["alert_types"], list):
                alert_rules["alert_types"] = [str(t) for t in body["alert_types"]]
        if body.get("min_severity"):
            alert_rules["min_severity"] = str(body["min_severity"])

        enabled = bool(body.get("enabled", True))

        result = self.server.state.database.save_notification_channel(
            ch_type, name, config, alert_rules, enabled, channel_id
        )
        self._json_response({"ok": True, "channel": result})

    def _test_notification_channel(self, path: str) -> None:
        if not self._require_permission("channel.manage"):
            return
        try:
            channel_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_id", "Invalid channel id", category="validation", phase="request")
            return
        self._audit("channel.test", "channel", str(channel_id))
        from sitewatch.notifier import send_test_message
        success, message = send_test_message(self.server.state.database, channel_id)
        self._json_response({"ok": success, "message": message})

    def _delete_notification_channel(self, path: str) -> None:
        if not self._require_permission("channel.manage"):
            return
        try:
            channel_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_id", "Invalid channel id", category="validation", phase="request")
            return
        self._audit("channel.delete", "channel", str(channel_id))
        deleted = self.server.state.database.delete_notification_channel(channel_id)
        if not deleted:
            self._json_error("not_found", "Channel not found", status=HTTPStatus.NOT_FOUND)
            return
        self._json_response({"ok": True})

    def _test_target_payload(self) -> dict[str, Any]:
        parsed = urlparse(self.server.state.config.test_target_url)
        host = parsed.hostname or ""
        asset = self.server.state.database.get_asset_by_base_url(self.server.state.config.test_target_url)
        if asset:
            asset = self.server.state.database.get_asset_detail(int(asset["id"])) or asset
        return {
            "name": "Safe Validation Target",
            "base_url": self.server.state.config.test_target_url,
            "host": host,
            "allowlisted": self.server.state.config.is_host_allowed(host),
            "asset": asset,
        }

    def _ensure_test_target_asset(self) -> dict[str, Any]:
        base_url = self.server.state.config.test_target_url
        existing = self.server.state.database.get_asset_by_base_url(base_url)
        if existing:
            if str(existing.get("verification_status") or "") != "verified":
                self.server.state.database.update_asset_verification(
                    int(existing["id"]),
                    status="verified",
                    method="system-test-target",
                    checked_at=utc_now(),
                    error="",
                )
            return self.server.state.database.get_asset(int(existing["id"])) or existing

        parsed = urlparse(base_url)
        # Buyer-trial F-02: stamp the bootstrap admin as owner so the
        # validation target isn't a NULL-owner cross-tenant island. The
        # endpoints that rely on this asset (system test-scan) are admin-
        # only, so admin ownership is the right semantic.
        admin_owner = next(
            (int(u["id"]) for u in self.server.state.database.list_users()
             if (u.get("role") or "") == "admin"),
            None,
        )
        asset = self.server.state.database.create_asset(
            name="Safe Validation Target",
            base_url=base_url,
            host=parsed.hostname or "",
            root_hostname=parsed.hostname or "",
            allow_subdomains=False,
            asset_type="website",
            environment="validation",
            authorization_note="Reserved validation target for SiteWatch live scanner checks.",
            verification_token=generate_verification_token(),
            verification_status="verified",
            verification_method="system-test-target",
            verification_checked_at=utc_now(),
            verified_at=utc_now(),
            owner_user_id=admin_owner,
        )
        return asset

    def _asset_payload(self, asset: dict[str, Any]) -> dict[str, Any]:
        auth_profile = asset.get("auth_profile")
        if not auth_profile and asset.get("auth_profile_id"):
            auth_profile = self.server.state.database.get_auth_profile(int(asset["auth_profile_id"]))
        verification = {
            "status": str(asset.get("verification_status") or "unverified"),
            "status_label": verification_status_label(asset.get("verification_status")),
            "method": str(asset.get("verification_method") or ""),
            "checked_at": asset.get("verification_checked_at"),
            "error": str(asset.get("verification_error") or ""),
            "instructions": self.server.state.verifier.build_instructions(asset),
            "supported_methods": [AUTO_METHOD, *VERIFICATION_METHODS],
        }
        return {
            "asset": asset,
            "auth_profile": auth_profile,
            "scope": {
                "root_hostname": str(asset.get("root_hostname") or asset.get("host") or ""),
                "allow_subdomains": bool(asset.get("allow_subdomains")),
                "label": scope_label(
                    str(asset.get("root_hostname") or asset.get("host") or ""),
                    allow_subdomains=bool(asset.get("allow_subdomains")),
                ),
            },
            "verification": verification,
            "scan_policies": {
                name: {
                    "require_verified": self.server.state.config.scan_policies.get(name).require_verified,
                    "max_runtime_seconds": self.server.state.config.scan_policies.get(name).max_runtime_seconds,
                }
                for name in ("passive", "quick", "full")
            },
            "allowed_scan_modes": [
                name
                for name in ("passive", "quick", "full")
                if not self.server.state.config.scan_policies.get(name).require_verified
                or str(asset.get("verification_status") or "unverified") == "verified"
            ],
            "recent_scans": asset.get("recent_scans", []),
            "comparison": asset.get("comparison", {}),
        }

    def _scan_request_context(self, payload: dict[str, Any]) -> dict[str, str]:
        forwarded_for = str(self.headers.get("X-Forwarded-For") or "").strip()
        requester_ip = forwarded_for.split(",")[0].strip() if forwarded_for else str(self.client_address[0] or "")
        user_id = self._actor_id()
        return {
            "user_id": user_id,
            "requester_ip": requester_ip,
            "requester_user_agent": str(self.headers.get("User-Agent") or "").strip(),
            "scan_reason": str(payload.get("scan_reason") or "").strip() or "Requested from the SiteWatch interface.",
        }

    def _read_json_body(self) -> dict[str, Any]:
        content_length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(content_length)
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError("Request body must be valid JSON.") from exc

    def _export_scan_json(self, raw_path: str) -> None:
        scan_id = self._parse_scan_export_id(raw_path, "export.json")
        if scan_id is None:
            self._json_error("invalid_scan_id", "Invalid scan id", category="validation", phase="request")
            return
        scan = self.server.state.database.get_scan_detail(scan_id)
        if not scan:
            self._json_error("scan_not_found", "Scan not found", category="not_found", phase="request")
            return
        # Buyer-trial F-02 / F-06 fix: deny cross-tenant export with 404.
        if not self._scan_export_authorized(scan):
            return
        export_payload = self._scan_report_export(scan)
        self._file_response(
            json.dumps(with_contract_version(export_payload), indent=2).encode("utf-8"),
            content_type="application/json; charset=utf-8",
            filename=f"sitewatch-scan-{scan_id}.json",
        )

    def _export_scan_pdf(self, raw_path: str) -> None:
        parsed = urlparse(raw_path)
        scan_id = self._parse_scan_export_id(parsed.path, "report.pdf")
        if scan_id is None:
            self._json_error("invalid_scan_id", "Invalid scan id", category="validation", phase="request")
            return
        scan = self.server.state.database.get_scan_detail(scan_id)
        if not scan:
            self._json_error("scan_not_found", "Scan not found", category="not_found", phase="request")
            return
        if not self._scan_export_authorized(scan):
            return
        detail = self._scan_detail_payload(scan)
        qs = parse_qs(parsed.query)
        client_mode = qs.get("client", [""])[0].lower() in ("1", "true", "yes")
        try:
            from sitewatch.pdf_report import generate_pdf
            pdf_bytes = generate_pdf(detail, client_mode=client_mode)
        except Exception as exc:
            self.server.state.logger.error("[HTTP_ERROR] PDF generation failed scan_id=%s: %s", scan_id, exc, exc_info=True)
            self._json_error("pdf_generation_failed", f"PDF generation failed: {exc}", category="internal", phase="export", status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return
        self._file_response(pdf_bytes, content_type="application/pdf", filename=f"sitewatch-report-{scan_id}.pdf")

    def _export_scan_report(self, raw_path: str) -> None:
        scan_id = self._parse_scan_export_id(raw_path, "report.txt")
        if scan_id is None:
            self._json_error("invalid_scan_id", "Invalid scan id", category="validation", phase="request")
            return
        scan = self.server.state.database.get_scan_detail(scan_id)
        if not scan:
            self._json_error("scan_not_found", "Scan not found", category="not_found", phase="request")
            return
        if not self._scan_export_authorized(scan):
            return
        report = self._scan_report_export(scan)
        summary = report["summary"]
        comparison = report["comparison"]
        metadata = report["metadata"]
        scan_policy = metadata.get("scan_policy") or self.server.state.scan_manager.scan_policy(
            str(scan.get("scanner") or ""),
            str(scan.get("mode") or "quick"),
        )
        remediation = report["remediation"]
        lines = [
            f"SiteWatch Remediation Report #{scan['id']}",
            f"Asset: {metadata['asset']['name']} ({metadata['asset']['base_url']})",
            f"Verified Asset: {metadata['asset']['verification_status']}",
            f"Verification method: {metadata['asset']['verification_method'] or 'n/a'}",
            f"Authorized Scan: {metadata['scanner']} ({metadata['mode']})",
            f"Policy: {scan_policy['name']}",
            f"Status: {metadata['status']}",
            f"Recorded contract: {metadata.get('recorded_contract_version') or 'legacy_scan'}",
            f"Requested: {metadata['requested_at']}",
            f"Started: {metadata.get('started_at') or 'n/a'}",
            f"Completed: {metadata.get('completed_at') or 'n/a'}",
            f"Max runtime: {metadata.get('max_runtime_seconds', 0)} seconds",
            f"Target: {metadata.get('target') or 'n/a'}",
            f"User: {metadata['requester']['user_id']}",
            f"Requester IP: {metadata['requester']['requester_ip'] or 'n/a'}",
            f"Reason: {metadata.get('scan_reason') or 'n/a'}",
            f"Auth profile: {(metadata.get('auth_profile') or {}).get('name') or 'none'}",
            "",
            "Severity summary:",
            (
                f"  critical={summary['severity_counts']['critical']} "
                f"high={summary['severity_counts']['high']} "
                f"medium={summary['severity_counts']['medium']} "
                f"low={summary['severity_counts']['low']} "
                f"info={summary['severity_counts']['info']}"
            ),
            f"Confirmed findings: {summary['confirmed_count']}",
            f"Informational findings: {summary['informational_count']}",
            f"Tool errors: {summary['tool_error_count']}",
            f"Raw artifacts: {summary.get('raw_artifact_count', 0)}",
            "",
        ]
        if report["tool_errors"]:
            lines.append("Tool errors:")
            for item in report["tool_errors"]:
                lines.append(f"  - {item['label']}: {item['body'][:180]}")
            lines.append("")
        if comparison.get("status") == "comparable" and comparison.get("previous_scan"):
            lines.extend(
                [
                    f"Compared to previous scan #{comparison['previous_scan']['id']}:",
                    f"  New findings: {comparison['new_count']}",
                    f"  Resolved findings: {comparison['resolved_count']}",
                    "",
                ]
            )
        elif comparison.get("status") in {"baseline_required", "legacy_scan"}:
            lines.extend(
                [
                    f"Comparison status: {comparison.get('status')}",
                    f"Reason: {comparison.get('reason') or 'n/a'}",
                    "",
                ]
            )
        lines.append("Confirmed findings:")
        if not report["findings"]:
            lines.append("  No normalized findings stored.")
        else:
            for finding in report["findings"]:
                lines.extend(
                    [
                        f"  - [{finding['severity']}] {finding['title']}",
                        f"    URL: {finding['url']}",
                        f"    Description: {finding['description']}",
                    ]
                )
        lines.extend(["", "Remediation:", remediation["text"]])
        self._file_response(
            "\n".join(lines).encode("utf-8"),
            content_type="text/plain; charset=utf-8",
            filename=f"sitewatch-scan-{scan_id}.txt",
        )

    def _scan_export_authorized(self, scan: dict[str, Any]) -> bool:
        """Buyer-trial F-02 / F-06 helper: deny cross-tenant exports.

        Returns True when the current user owns the scan's parent asset
        (or is admin); otherwise emits a 404 (mirroring the detail route's
        non-disclosure pattern) and returns False so the caller can bail
        out cleanly.
        """
        user = self._current_user or {}
        db = self.server.state.database
        if db.user_can_access_asset(int(scan["asset_id"]),
                                    user.get("user_id"), user.get("role")):
            return True
        self._json_error("scan_not_found", "Scan not found",
                         category="not_found", phase="request",
                         status=HTTPStatus.NOT_FOUND)
        return False

    def _finding_authorized(self, finding: dict[str, Any]) -> bool:
        """Buyer-trial F-02 helper: cross-tenant finding probe must 404."""
        user = self._current_user or {}
        db = self.server.state.database
        if db.user_can_access_asset(int(finding["asset_id"]),
                                    user.get("user_id"), user.get("role")):
            return True
        self._json_error("not_found", "Finding not found",
                         category="not_found", phase="request",
                         status=HTTPStatus.NOT_FOUND)
        return False

    def _require_asset_id_for_non_admin(self, asset_id: int | None) -> bool:
        """Buyer-trial F-02 workspace-aggregate gate.

        Trust/attack-chain/fix-plan/threat/exec-summary/protection
        endpoints accept an optional ``asset_id``. When omitted they
        synthesize over all findings — which leaks cross-tenant data
        for non-operator callers. Require ``asset_id`` for everyone
        except the platform-operator (super_admin); per-tenant admins
        also need an explicit asset scope, otherwise the DB-layer
        tenant filter is bypassed by the workspace aggregator.
        Emits a 400 and returns False on denial so callers can ``return``.
        """
        user = self._current_user or {}
        if (user.get("role") or "") == "super_admin":
            return True
        if asset_id is None:
            self._json_error("asset_required",
                             "asset_id is required for this endpoint",
                             category="validation", phase="request",
                             status=HTTPStatus.BAD_REQUEST)
            return False
        return True

    def _share_scope_authorized(self, scope_type: str, scope_id: int) -> bool:
        """Buyer-trial F-02 share-surface gatekeeper.

        Returns True when the current user owns the underlying asset
        (super_admin / platform operators always pass; per-tenant admins
        do NOT — they must own the asset). Resolves scan/trust_asset →
        asset_id, treats asset directly, and short-circuits unknown
        scopes / cross-tenant client scopes to a uniform 404. The caller
        MUST bail out without further work when this returns False.
        """
        user = self._current_user or {}
        role = user.get("role")
        uid = user.get("user_id")
        db = self.server.state.database
        if (role or "") == "super_admin":
            return True
        asset_id: int | None = None
        if scope_type == "scan":
            scan = db.get_scan_detail(int(scope_id))
            if scan:
                asset_id = int(scan.get("asset_id") or 0) or None
        elif scope_type in ("asset", "trust_asset"):
            # trust_asset.scope_id is the asset id directly (see
            # _trust_create_share), not a scan id.
            if db.get_asset(int(scope_id)):
                asset_id = int(scope_id)
        elif scope_type == "client":
            # Client-scope shares cross asset boundaries; require the
            # caller to own at least one asset in that client. Since the
            # buyer trial focused on per-asset isolation, conservatively
            # restrict client-scope shares to admins only.
            self._json_error("not_found", "Share target not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return False
        if asset_id is None or not db.user_can_access_asset(asset_id, uid, role):
            self._json_error("not_found", "Share target not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return False
        return True

    def _load_authorized_finding(self, finding_id: int) -> dict[str, Any] | None:
        """Buyer-trial F-02 single-finding gatekeeper.

        Used by every endpoint that mutates or reads a specific finding by
        id (history, status, assignee, comments, verify-scan, ticket,
        ticket-refresh, ai-suggest, ai-edit). Returns the finding dict on
        success or None after emitting a uniform 404 (so cross-tenant
        callers can't distinguish "missing" from "forbidden" — closes the
        IDOR class flagged by the architect review).
        """
        db = self.server.state.database
        finding = db.get_finding_by_id(int(finding_id))
        if not finding:
            self._json_error("not_found", "Finding not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return None
        user = self._current_user or {}
        if not db.user_can_access_asset(int(finding["asset_id"]),
                                        user.get("user_id"), user.get("role")):
            self._json_error("not_found", "Finding not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return None
        return finding

    def _scan_detail_payload(self, scan: dict[str, Any]) -> dict[str, Any]:
        payload = dict(scan)
        scan_policy = self.server.state.scan_manager.scan_policy(
            str(payload.get("scanner") or ""),
            str(payload.get("mode") or "quick"),
        )
        payload["scan_policy"] = scan_policy
        payload["report"] = self._scan_report_export(payload)
        # Effective branding cascades: per-scan → per-client → workspace.
        # Used by the share viewer, the client portal, and PDF rendering.
        payload["branding"] = self.server.state.database.resolve_branding_for_scan(
            int(payload["id"])
        )
        # Phase 6 — embed an Assessment Access summary so the scan
        # detail / report views can surface a Coverage Limited
        # callout *separately from findings*. Failure here must never
        # break scan detail rendering.
        try:
            payload["assessment_access"] = self._assessment_access_summary_for_asset(
                int(payload["asset_id"])
            )
        except Exception:  # noqa: BLE001
            payload["assessment_access"] = {
                "state": "unknown",
                "label": "Assessment Access: Not tested",
                "coverage_limited": False,
                "provider": "",
                "last_passed_at": None,
                "last_failed_at": None,
                "latest_status": None,
                "latest_message": "",
            }
        return payload

    # ── Phase 6: Assessment Access summary block ─────────────────────────
    # The scan-detail payload, the client-view payload, and the share
    # data payload all surface a small structured block describing
    # whether scanner traffic was authorized for this asset. This is
    # *not* a finding and *not* a risk score — it is a status indicator.
    _ASSESSMENT_TRUST_STATES = {
        "verified":   "Assessment Access: Verified",
        "warning":    "Assessment Access: Warning",
        "restricted": "Assessment Access: Restricted",
        "not_tested": "Assessment Access: Not tested",
        "unknown":    "Assessment Access: Not tested",
    }

    def _assessment_access_summary_for_asset(self, asset_id: int) -> dict[str, Any]:
        db = self.server.state.database
        latest = db.get_latest_assessment_access_test(int(asset_id))
        protection = db.detect_protection_signals(int(asset_id))
        # Walk back through recent tests to find the most-recent pass
        # and the most-recent fail. We only need a small window — the
        # operator surfaces only show timestamps, not a full timeline.
        history = db.list_assessment_access_tests(int(asset_id), limit=20) or []
        last_passed_at = None
        last_failed_at = None
        for row in history:
            st = str(row.get("status") or "")
            ts = row.get("checked_at")
            if st == "passed" and last_passed_at is None:
                last_passed_at = ts
            elif st in ("likely_blocked_by_waf", "likely_rate_limited",
                        "challenge_detected") and last_failed_at is None:
                last_failed_at = ts
            if last_passed_at and last_failed_at:
                break
        latest_status = str((latest or {}).get("status") or "") or None
        protected = bool((protection or {}).get("protected"))
        # Map to a single trust state. Ordered by *worst-case wins*.
        if latest_status in ("likely_blocked_by_waf", "likely_rate_limited",
                             "challenge_detected"):
            state = "restricted"
            coverage_limited = True
        elif latest_status == "passed":
            state = "verified"
            coverage_limited = False
        elif latest_status in ("timed_out", "unknown_response",
                               "access_not_configured"):
            state = "warning"
            coverage_limited = protected
        elif protected:
            # No test on record but the asset clearly sits behind
            # something — operator should be warned.
            state = "warning"
            coverage_limited = True
        else:
            state = "not_tested"
            coverage_limited = False
        return {
            "state": state,
            "label": self._ASSESSMENT_TRUST_STATES.get(state, "Assessment Access: Not tested"),
            "coverage_limited": coverage_limited,
            "provider": str((protection or {}).get("provider") or ""),
            "protected": protected,
            "last_passed_at": last_passed_at,
            "last_failed_at": last_failed_at,
            "latest_status": latest_status,
            "latest_message": str((latest or {}).get("message") or ""),
        }

    def _client_safe_assessment_access(self, summary: dict[str, Any]) -> dict[str, Any]:
        """Return a redacted version of the Assessment Access block
        suitable for client-facing share payloads. Strips operator
        messages and only exposes whether coverage may be limited."""
        if not summary:
            return {"coverage_limited": False, "state": "unknown", "label": ""}
        state = str(summary.get("state") or "unknown")
        return {
            "coverage_limited": bool(summary.get("coverage_limited")),
            "state": state,
            "label": str(summary.get("label") or ""),
            # The customer-facing wording is intentionally generic and
            # avoids any offensive language ("blocked", "bypass", etc).
            "note": (
                "Assessment traffic appears restricted by protective "
                "controls. Some automated checks may have been incomplete. "
                "Results should be interpreted with that limitation in mind."
            ) if summary.get("coverage_limited") else "",
        }

    def _scan_report_export(self, scan: dict[str, Any]) -> dict[str, Any]:
        report = dict(scan["report"])
        report["metadata"] = dict(report["metadata"])
        report["metadata"]["scan_policy"] = self.server.state.scan_manager.scan_policy(
            str(scan.get("scanner") or ""),
            str(scan.get("mode") or "quick"),
        )
        return report

    # ---- Step 9: Active Defense / Protection write handlers ----

    def _protection_create_block(self) -> None:
        if not self._require_permission("user.manage"):
            return
        body = self._read_json_body() or {}
        ip = str(body.get("ip", "")).strip()
        reason = str(body.get("reason", "manual")).strip() or "manual"
        try:
            ttl = int(body.get("ttl_seconds", 3600))
        except (ValueError, TypeError):
            ttl = 3600
        if not ip:
            self._json_error("missing_ip", "ip is required",
                             category="validation", phase="request")
            return
        engine = self.server.state.active_defense
        block = engine.block_ip(ip=ip, reason=reason, ttl_seconds=ttl,
                                source="manual")
        try:
            self.server.state.database.log_audit(
                "protection.block", "ip", ip,
                actor_user_id=self._current_user["id"],
                actor_name=self._current_user.get("name"),
                metadata={"reason": reason, "ttl_seconds": ttl},
            )
        except Exception:
            pass
        self._json_response({"ok": True, "block": block})

    def _protection_unblock(self, path: str) -> None:
        if not self._require_permission("user.manage"):
            return
        # /api/protection/blocks/<id>/unblock
        try:
            block_id = int(path.split("/")[-2])
        except (ValueError, IndexError):
            self._json_error("invalid_id", "Invalid block id",
                             category="validation", phase="request")
            return
        engine = self.server.state.active_defense
        removed = engine.unblock_by_id(block_id)
        if not removed:
            self._json_error("block_not_found", "Block not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        try:
            self.server.state.database.log_audit(
                "protection.unblock", "ip_block", str(block_id),
                actor_user_id=self._current_user["id"],
                actor_name=self._current_user.get("name"),
            )
        except Exception:
            pass
        self._json_response({"ok": True})

    def _protection_update_asset(self, path: str) -> None:
        if not self._require_permission("asset.manage"):
            return
        # /api/assets/<id>/protection
        try:
            asset_id = int(path.split("/")[-2])
        except (ValueError, IndexError):
            self._json_error("invalid_asset_id", "Invalid asset id",
                             category="validation", phase="request")
            return
        body = self._read_json_body() or {}
        # Each field is optional; pass-through to the helper which only
        # updates what was provided.
        updates: dict[str, Any] = {}
        if "protection_enabled" in body:
            updates["protection_enabled"] = bool(body["protection_enabled"])
        if "threat_blocking_active" in body:
            updates["threat_blocking_active"] = bool(body["threat_blocking_active"])
        if "protection_provider" in body:
            updates["protection_provider"] = str(body["protection_provider"] or "")
        if not updates:
            self._json_error("no_changes", "No protection fields supplied",
                             category="validation", phase="request")
            return
        ok = self.server.state.database.update_asset_protection(asset_id, **updates)
        if not ok:
            self._json_error("asset_not_found", "Asset not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        try:
            self.server.state.database.log_audit(
                "asset.protection.update", "asset", str(asset_id),
                actor_user_id=self._current_user["id"],
                actor_name=self._current_user.get("name"),
                metadata=updates,
            )
        except Exception:
            pass
        self._json_response({"ok": True, "asset_id": asset_id, "updates": updates})

    # -------- Step 10: Trust scorecard write handlers --------

    def _trust_capture_snapshot(self) -> None:
        """Persist the current scorecard so future runs can compute trends.
        Admin-only because this writes to the audit-relevant trust history."""
        if not self._require_permission("user.manage"):
            return
        # Anti-abuse: trust_snapshots is append-only history; a daily cron
        # adds ~1 row/asset/day. Cap interactive captures to 10/min/user
        # to prevent table-flood that would distort trend computations.
        if not self._throttle_authed("trust.snapshot.capture", max_hits=10, window_seconds=60):
            return
        body = self._read_json_body() or {}
        asset_id: int | None
        if body.get("asset_id") in (None, "", "all"):
            asset_id = None
        else:
            try:
                asset_id = int(body["asset_id"])
            except (ValueError, TypeError):
                self._json_error("invalid_asset_id", "Invalid asset id",
                                 category="validation", phase="request")
                return
        from sitewatch import trust as _trust
        # Same hardening as the GET trust endpoints — when a specific
        # asset_id is supplied, verify it exists before persisting a
        # snapshot row. Without this, capture against an unknown id
        # silently writes a Workspace-fallback snapshot tagged with the
        # bogus asset_id, polluting trust_snapshots history.
        if asset_id is not None and not self.server.state.database.get_asset(asset_id):
            self._json_error("not_found", "Asset not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        try:
            result = _trust.capture_snapshot(self.server.state.database, asset_id)
        except Exception as exc:
            self.server.state.logger.error("[TRUST] capture failed: %s", exc, exc_info=True)
            self._json_error("capture_failed", "Failed to capture snapshot",
                             category="internal", phase="request",
                             status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return
        try:
            self.server.state.database.log_audit(
                "trust.snapshot.capture",
                "asset" if asset_id else "workspace",
                str(asset_id or ""),
                actor_user_id=self._current_user["id"],
                actor_name=self._current_user.get("name"),
                metadata={"snapshot_id": result["id"]},
            )
        except Exception:
            pass
        self._json_response({"ok": True, **result})

    def _trust_create_share(self) -> None:
        """Issues a public share token for one asset's trust snapshot. Reuses
        the existing share infrastructure (scope_type='trust_asset')."""
        if not self._require_permission("report.share"):
            return
        # Anti-abuse: each share creates a public URL stored forever
        # unless explicitly revoked. Cap to 10/min/user — a human shares
        # a handful of links per session, never dozens per minute.
        if not self._throttle_authed("trust.share.create", max_hits=10, window_seconds=60):
            return
        try:
            body = self._read_json_body() or {}
        except ValueError as exc:
            self._json_error("invalid_json", str(exc), category="validation", phase="request")
            return
        try:
            asset_id = int(body.get("asset_id"))
        except (TypeError, ValueError):
            self._json_error("invalid_asset_id", "asset_id is required",
                             category="validation", phase="request")
            return
        # Buyer-trial F-02: cross-tenant trust-share creation must 404.
        if not self._share_scope_authorized("trust_asset", asset_id):
            return
        exp = self._resolve_expires_at(body)
        if isinstance(exp, tuple):
            self._json_error("invalid_expiration", exp[1],
                             category="validation", phase="request")
            return
        password = str(body.get("password", "") or "")
        if password and len(password) < 4:
            self._json_error("password_too_short", "Password must be at least 4 characters",
                             category="validation", phase="request")
            return
        label = str(body.get("label", "") or "")
        user = self._current_user or {}
        share = self.server.state.database.create_share(
            scope_type="trust_asset", scope_id=asset_id,
            expires_at=exp, password=password, label=label,
            created_by_user_id=user.get("user_id") or user.get("id"),
            created_by_name=user.get("email", ""),
        )
        if not share:
            self._json_error("scope_not_found", "Asset does not exist",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        share["status"] = self.server.state.database.share_status(share)
        share["share_url"] = self._build_share_url(share["token"])
        try:
            self.server.state.database.log_audit(
                "trust.share.create", "asset", str(asset_id),
                actor_user_id=user.get("id"),
                actor_name=user.get("name"),
                metadata={"share_id": share["id"], "expires_at": share.get("expires_at")},
            )
        except Exception:
            pass
        self._json_response({"ok": True, "share": share, "share_url": share["share_url"]},
                            HTTPStatus.CREATED)

    def _auth_login(self) -> None:
        body = self._read_json_body()
        email = str(body.get("email", "")).strip()
        password = str(body.get("password", ""))
        if not email or not password:
            self._json_error("missing_credentials", "Email and password are required", category="validation", phase="request")
            return
        user = self.server.state.database.authenticate_user(email, password)
        if not user:
            # Step 9 — feed the failure into the active-defense engine so a
            # burst of bad creds escalates to an automatic block.
            engine = getattr(self.server.state, "active_defense", None)
            if engine is not None:
                engine.record_failed_login(self._client_ip())
            self._json_error("invalid_credentials", "Invalid email or password", category="auth", phase="request", status=HTTPStatus.UNAUTHORIZED)
            return
        token = self.server.state.database.create_session(user["id"])
        self.server.state.database.log_audit(
            "user.login", "user", str(user["id"]),
            actor_user_id=user["id"], actor_name=user["name"],
        )
        self._json_response_with_cookie(
            {"ok": True, "user": user},
            f"{SESSION_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={72*3600}",
        )

    def _auth_register(self) -> None:
        body = self._read_json_body()
        name = str(body.get("name", "")).strip()
        email = str(body.get("email", "")).strip()
        password = str(body.get("password", ""))
        if not name or not email or not password:
            self._json_error("missing_fields", "Name, email, and password are required", category="validation", phase="request")
            return
        if not _is_valid_email(email):
            self._json_error("invalid_email", "Invalid email format", category="validation", phase="request")
            return
        if len(password) < 6:
            self._json_error("weak_password", "Password must be at least 6 characters", category="validation", phase="request")
            return
        # Buyer-trial F-03 fix: self-service registration must NOT mint admins.
        # We default to "analyst" so a new tenant can complete onboarding
        # (register an asset, run scans, manage their own findings) without
        # inheriting the admin-only surfaces — user.manage, integration.manage,
        # job.manage, scanner-diagnostics, system-health — which were the
        # actual cross-tenant blast-radius the buyer trial flagged. The
        # bootstrap safety-net in create_user() still promotes the very first
        # user to admin so a fresh install isn't left without an operator.
        user = self.server.state.database.create_user(name, email, password, role="analyst")
        if not user:
            self._json_error("email_taken", "An account with this email already exists", category="validation", phase="request", status=HTTPStatus.CONFLICT)
            return
        token = self.server.state.database.create_session(user["id"])
        self.server.state.database.log_audit(
            "user.register", "user", str(user["id"]),
            actor_user_id=user["id"], actor_name=user["name"],
        )
        self._json_response_with_cookie(
            {"ok": True, "user": user},
            f"{SESSION_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={72*3600}",
            status=HTTPStatus.CREATED,
        )

    # ---- Onboarding state endpoints ----

    def _onboarding_advance(self) -> None:
        user = self._current_user
        if not user:
            self._log_auth_denied("", reason="unauthenticated")
            self._json_error("unauthorized", "Authentication required",
                             category="auth", phase="request", status=HTTPStatus.UNAUTHORIZED)
            return
        body = self._read_json_body() or {}
        try:
            step = int(body.get("step"))
        except (TypeError, ValueError):
            self._json_error("invalid_step", "step must be an integer 0..6",
                             category="validation", phase="request")
            return
        self._audit("user.onboarding_advance", "user", str(user["user_id"]), {"step": step})
        updated = self.server.state.database.set_user_onboarding_step(user["user_id"], step)
        if not updated:
            self._json_error("invalid_step", "step must be an integer 0..6",
                             category="validation", phase="request")
            return
        self._json_response({
            "ok": True,
            "step": int(updated.get("onboarding_step") or 0),
            "complete": bool(updated.get("onboarding_complete") or False),
        })

    def _onboarding_skip(self) -> None:
        user = self._current_user
        if not user:
            self._log_auth_denied("", reason="unauthenticated")
            self._json_error("unauthorized", "Authentication required",
                             category="auth", phase="request", status=HTTPStatus.UNAUTHORIZED)
            return
        updated = self.server.state.database.complete_user_onboarding(user["user_id"])
        self.server.state.database.log_audit(
            "user.onboarding_skipped", "user", str(user["user_id"]),
            actor_user_id=user["user_id"], actor_name=user.get("name", ""),
        )
        self._json_response({
            "ok": True,
            "step": int((updated or {}).get("onboarding_step") or 6),
            "complete": True,
        })

    def _auth_forgot_password(self) -> None:
        """Issue a one-time reset link and email it via Resend.

        Hardening choices:
          * Always returns 200 with the same payload regardless of
            whether the email exists, so this endpoint can't be used
            as an account-enumeration oracle.
          * IP-throttled (5 requests / minute / IP) so an attacker
            can't burn through every email in a leaked list.
          * Token TTL is 30 minutes; only the SHA-256 hash is stored.
          * Logs every request to the audit log with the originating
            IP so we can investigate brute-force attempts.
          * The reset link always points at the production domain
            (https://scanforgex.com) per operator preference, even
            when the request hits the .replit.app preview — emails
            should never lead users back to a non-canonical host.
        """
        if not self._throttle_ip("auth.forgot", max_hits=5, window_seconds=60):
            return
        try:
            body = self._read_json_body() or {}
        except ValueError as exc:
            self._json_error("invalid_json", str(exc),
                             category="validation", phase="request")
            return
        email = str(body.get("email", "")).strip().lower()
        # Generic success payload — never branches on existence.
        generic_ok = {
            "ok": True,
            "message": ("If an account exists for that email, "
                        "a reset link has been sent."),
        }
        if not email or not _is_valid_email(email):
            self._json_response(generic_ok)
            return
        db = self.server.state.database
        try:
            user = db.get_user_by_email(email)
        except Exception:
            user = None
        if not user:
            # Still return success — no enumeration.
            try:
                db.log_audit(
                    "user.password_reset_requested", "user", "0",
                    actor_user_id=None, actor_name=email,
                    metadata={"result": "no_match", "ip": self._client_ip()},
                )
            except Exception:
                pass
            self._json_response(generic_ok)
            return
        # Skip suspended accounts silently — same generic response so
        # an attacker can't tell whether an email is "active" vs
        # "suspended" vs "missing".
        if not int(user.get("is_active", 1) or 0):
            self._json_response(generic_ok)
            return
        try:
            from sitewatch.email import send_email, email_enabled
            token = db.create_password_reset_token(
                int(user["id"]), request_ip=self._client_ip(),
            )
            reset_url = (
                "https://scanforgex.com/#reset_token="
                + quote(token, safe="")
            )
            display_name = (user.get("name") or "there").strip() or "there"
            subject = "Reset your SiteWatch password"
            text = (
                f"Hi {display_name},\n\n"
                f"We received a request to reset your SiteWatch password.\n"
                f"Click the link below within the next 30 minutes to choose "
                f"a new one:\n\n"
                f"{reset_url}\n\n"
                f"If you didn't request this, you can ignore this email — "
                f"your password will stay the same.\n\n"
                f"— SiteWatch"
            )
            html = (
                f"<div style=\"font-family:-apple-system,Segoe UI,Helvetica,"
                f"Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px;"
                f"color:#1a1a1a;line-height:1.55\">"
                f"<h2 style=\"margin:0 0 12px;color:#0b3d91\">"
                f"Reset your SiteWatch password</h2>"
                f"<p>Hi {display_name},</p>"
                f"<p>We received a request to reset your SiteWatch password. "
                f"Click the button below within the next <strong>30 minutes"
                f"</strong> to choose a new one.</p>"
                f"<p style=\"margin:24px 0\">"
                f"<a href=\"{reset_url}\" style=\"display:inline-block;"
                f"background:#0b3d91;color:#fff;text-decoration:none;"
                f"padding:10px 20px;border-radius:6px;font-weight:600\">"
                f"Reset password</a></p>"
                f"<p style=\"font-size:13px;color:#555\">"
                f"Or paste this link into your browser:<br>"
                f"<span style=\"word-break:break-all\">{reset_url}</span></p>"
                f"<hr style=\"border:none;border-top:1px solid #e5e7eb;"
                f"margin:24px 0\">"
                f"<p style=\"font-size:12px;color:#777\">"
                f"If you didn't request this, you can safely ignore this "
                f"email — your password will stay the same.</p>"
                f"</div>"
            )
            sent = False
            if email_enabled():
                # Transactional headers improve deliverability for
                # password-reset mail. ``Auto-Submitted: auto-generated``
                # tells receiving MTAs this is system-originated 1:1
                # mail (RFC 3834), which dampens spam-classifier weight
                # on the "no prior conversation" signal. A unique
                # ``X-Entity-Ref-ID`` lets Gmail group repeated reset
                # mails to the same recipient instead of marking dup
                # subjects as bulk. ``X-Auto-Response-Suppress`` stops
                # corporate auto-responders from bouncing back into our
                # send queue.
                import secrets as _secrets
                entity_ref = (
                    f"sitewatch-pwreset-{int(user['id'])}-"
                    f"{_secrets.token_hex(8)}"
                )
                sent = send_email(
                    to=user["email"], subject=subject, html=html, text=text,
                    headers={
                        "Auto-Submitted": "auto-generated",
                        "X-Entity-Ref-ID": entity_ref,
                        "X-Auto-Response-Suppress": "All",
                    },
                )
            else:
                _logger = logging.getLogger("sitewatch.server")
                _logger.warning(
                    "[PASSWORD_RESET] RESEND_API_KEY not set — link "
                    "for %s would have been: %s",
                    user["email"], reset_url,
                )
            try:
                db.log_audit(
                    "user.password_reset_requested", "user", str(user["id"]),
                    actor_user_id=int(user["id"]), actor_name=user.get("name", ""),
                    metadata={
                        "result": "email_sent" if sent else "email_skipped",
                        "ip": self._client_ip(),
                    },
                )
            except Exception:
                pass
        except Exception as exc:
            # Don't leak internal errors to the client; still return
            # the generic success so behavior is uniform.
            logging.getLogger("sitewatch.server").exception(
                "password_reset_request failed for %s: %s", email, exc,
            )
        self._json_response(generic_ok)

    def _auth_reset_password(self) -> None:
        """Burn a reset token and set a new password.

        Token is consumed atomically inside the DB layer so two
        concurrent submissions can't both succeed. On success we also
        invalidate every existing session for this user — if the
        password was reset because the account was compromised, any
        attacker-held session cookie is dead the moment the legitimate
        owner finishes the flow.
        """
        if not self._throttle_ip("auth.reset", max_hits=10, window_seconds=60):
            return
        try:
            body = self._read_json_body() or {}
        except ValueError as exc:
            self._json_error("invalid_json", str(exc),
                             category="validation", phase="request")
            return
        token = str(body.get("token", "")).strip()
        new_pw = str(body.get("new_password", "")).strip()
        if not token or not new_pw:
            self._json_error("missing_fields",
                             "token and new_password are required",
                             category="validation", phase="request")
            return
        if len(new_pw) < 8:
            self._json_error("weak_password",
                             "New password must be at least 8 characters.",
                             category="validation", phase="request")
            return
        db = self.server.state.database
        user = db.consume_password_reset_token(token)
        if not user:
            self._json_error("token_invalid",
                             "This reset link is invalid or has expired. "
                             "Request a new one and try again.",
                             category="auth", phase="request",
                             status=HTTPStatus.UNAUTHORIZED)
            return
        if not db.set_user_password(int(user["id"]), new_pw):
            self._json_error("reset_failed",
                             "Could not update password. Please try again.",
                             category="server", phase="execution",
                             status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return
        # Kill every existing session for this user — defense in depth
        # against the compromised-account scenario.
        try:
            db.delete_sessions_for_user(int(user["id"]))
        except Exception:
            pass
        try:
            db.log_audit(
                "user.password_reset_completed", "user", str(user["id"]),
                actor_user_id=int(user["id"]), actor_name=user.get("name", ""),
                metadata={"ip": self._client_ip()},
            )
        except Exception:
            pass
        self._json_response({
            "ok": True,
            "message": "Password updated. You can now sign in with your new password.",
        })

    def _auth_logout(self) -> None:
        cookie_header = self.headers.get("Cookie", "")
        token = ""
        for part in cookie_header.split(";"):
            part = part.strip()
            if part.startswith(f"{SESSION_COOKIE_NAME}="):
                token = part[len(SESSION_COOKIE_NAME) + 1:]
                break
        if token:
            self.server.state.database.delete_session(token)
        self._json_response_with_cookie(
            {"ok": True},
            f"{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
        )

    def _create_user(self) -> None:
        if not self._require_permission("user.manage"):
            return
        body = self._read_json_body()
        name = str(body.get("name", "")).strip()
        email = str(body.get("email", "")).strip()
        password = str(body.get("password", "")).strip()
        role = str(body.get("role", "viewer")).strip()
        if not name or not email or not password:
            self._json_error("missing_fields", "Name, email, and password are required", category="validation", phase="request")
            return
        if not _is_valid_email(email):
            self._json_error("invalid_email", "Invalid email format", category="validation", phase="request")
            return
        if role not in self.server.state.database.VALID_ROLES:
            self._json_error("invalid_role", f"Role must be one of: {', '.join(self.server.state.database.VALID_ROLES)}", category="validation", phase="request")
            return
        # Same privilege guard as _update_user: only super_admin may
        # mint another super_admin.
        caller_role = (self._current_user or {}).get("role")
        if role == "super_admin" and caller_role != "super_admin":
            self._log_auth_denied("users.create",
                                  reason="super_admin_required",
                                  user=self._current_user)
            self._json_error("forbidden",
                             "Only a super_admin can create a super_admin account.",
                             category="auth", phase="request",
                             status=HTTPStatus.FORBIDDEN)
            return
        user = self.server.state.database.create_user(name, email, password, role=role)
        if not user:
            self._json_error("email_taken", "An account with this email already exists", category="validation", phase="request", status=HTTPStatus.CONFLICT)
            return
        self._audit("user.create", "user", str(user["id"]), {"name": name, "email": email, "role": role})
        self._json_response({"ok": True, "user": user}, HTTPStatus.CREATED)

    def _auth_change_password(self) -> None:
        """Self-service password change for the currently signed-in user.

        Requires authentication only — NOT user.manage — so every account
        can rotate its own password without operator help. The caller
        must supply the current password to prove possession of the
        session, defending against trivial cookie-theft escalation.
        """
        user = self._require_auth()
        if not user:
            return
        body = self._read_json_body()
        current = (body.get("current_password") or "").strip()
        new_pw = (body.get("new_password") or "").strip()
        if not current or not new_pw:
            self._json_error("missing_fields",
                             "current_password and new_password are required",
                             category="validation", phase="request",
                             status=HTTPStatus.BAD_REQUEST)
            return
        if len(new_pw) < 8:
            self._json_error("weak_password",
                             "New password must be at least 8 characters.",
                             category="validation", phase="request",
                             status=HTTPStatus.BAD_REQUEST)
            return
        db = self.server.state.database
        full = db.get_user_by_id(user.get("user_id"))
        if not full:
            self._json_error("not_found", "User not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        if not db.authenticate_user(full["email"], current):
            self._log_auth_denied("password.change", reason="bad_current", user=user)
            self._json_error("bad_credentials",
                             "Current password is incorrect.",
                             category="auth", phase="request",
                             status=HTTPStatus.UNAUTHORIZED)
            return
        db.update_user(int(full["id"]), password=new_pw)
        # Invalidate all other sessions for this user so a stolen cookie
        # can't outlive a password rotation. Preserve the caller's own
        # session token to avoid an immediate forced re-login.
        current_token = ""
        cookie_header = self.headers.get("Cookie", "")
        for part in cookie_header.split(";"):
            part = part.strip()
            if part.startswith(f"{SESSION_COOKIE_NAME}="):
                current_token = part[len(SESSION_COOKIE_NAME) + 1:]
                break
        try:
            db.delete_sessions_for_user(int(full["id"]), except_token=current_token or None)
        except Exception:
            pass
        self._audit("user.password_change", "user", str(full["id"]), {})
        self._json_response({"ok": True})

    # ── Per-tenant scan-access bypass secret ─────────────────────────────
    # The tenant pastes this secret into a single Cloudflare/AWS WAF/
    # Nginx rule on their side. Their rule matches the
    # `X-SiteWatch-Auth` request header and skips bot/managed/rate-limit
    # checks for requests carrying it. SiteWatch then attaches the
    # secret to every outbound scan request for that tenant's assets.
    # The endpoints here let the signed-in user fetch and rotate their
    # own secret, plus deliver ready-to-paste rules per WAF vendor.

    _SCAN_ACCESS_HEADER = "X-SiteWatch-Auth"

    def _scan_access_snippets(self, secret: str) -> dict[str, dict[str, str]]:
        """Render copy-paste WAF/CDN snippets pre-filled with the secret.

        One block per common edge product. Each entry is a small dict
        with a human title, where the rule lives in the vendor UI, and
        the literal text to paste. Kept server-side so we can update
        the wording without redeploying the SPA bundle.
        """
        h = self._SCAN_ACCESS_HEADER
        h_lower = h.lower()
        return {
            "cloudflare": {
                "title": "Cloudflare WAF (custom rule)",
                "where": "Cloudflare dashboard → Security → WAF → Custom rules → Create rule (place ABOVE existing block rules)",
                "expression": f'(http.request.headers["{h_lower}"][0] eq "{secret}")',
                "action": "Skip → All remaining custom rules + Rate limiting rules + Managed rules + Super Bot Fight Mode",
            },
            "aws_waf": {
                "title": "AWS WAF (Web ACL rule)",
                "where": "AWS Console → WAF & Shield → Web ACLs → your ACL → Rules → Add rules → Add my own rules",
                "expression": (
                    "Inspect: Single header  |  Header field name: "
                    f"{h}  |  Match type: Exactly matches string  |  String: {secret}\n"
                    "Action: Allow (place above any Block / managed-rule entries)"
                ),
                "action": "Allow (priority lower number than blocking rules)",
            },
            "azure_fd": {
                "title": "Azure Front Door / Application Gateway WAF",
                "where": "Azure portal → Front Door / App Gateway WAF policy → Custom rules → Add custom rule",
                "expression": (
                    f"Match condition: Request header  |  Header name: {h}  |  "
                    f"Operator: Equal  |  Match value: {secret}"
                ),
                "action": "Allow (priority lower number than blocking rules)",
            },
            "nginx": {
                "title": "Nginx (allow Authorized Scanner Access)",
                "where": "Inside your server { } block, before any deny / limit_req directives",
                "expression": (
                    f'if ($http_{h_lower.replace("-", "_")} = "{secret}") {{\n'
                    "    set $sitewatch_authorized 1;\n"
                    "}\n"
                    "# then guard your block rules: skip them when $sitewatch_authorized is set"
                ),
                "action": "Skip deny / rate-limit when authorized scanner traffic is detected",
            },
            "haproxy": {
                "title": "HAProxy (frontend ACL)",
                "where": "Inside the relevant frontend { } block",
                "expression": (
                    f'acl sitewatch_authorized req.hdr({h}) -m str {secret}\n'
                    "http-request allow if sitewatch_authorized"
                ),
                "action": "Allow (place above any deny rules)",
            },
            "fastly": {
                "title": "Fastly (VCL or Custom VCL snippet)",
                "where": "Fastly app → Edit configuration → VCL snippets → Create snippet (type: recv)",
                "expression": (
                    f'if (req.http.{h} == "{secret}") {{\n'
                    "    set req.http.X-SiteWatch-Allowed = \"1\";\n"
                    "    return(lookup);\n"
                    "}\n# then guard your blocking VCL on req.http.X-SiteWatch-Allowed != \"1\""
                ),
                "action": "Skip blocking VCL when the header matches",
            },
            "akamai": {
                "title": "Akamai (Property Manager match + behavior)",
                "where": "Property Manager → your property → Add rule → Criteria: Request Header. Use Akamai's built-in 'Bypass Bot Manager / Rate Controls' behaviours (these names come from Akamai's product UI).",
                "expression": (
                    f"Criteria: Request Header  |  Header: {h}  |  Operator: is one of  |  Value: {secret}\n"
                    "Behaviors (Akamai built-ins): Bypass Bot Manager, Bypass Rate Controls, Bypass Custom Rules"
                ),
                "action": "Allow Authorized Scanner Access on the matching requests",
            },
            "imperva": {
                "title": "Imperva / Incapsula (security exception)",
                "where": "Imperva console → site → Security → Exceptions → Add (place ABOVE blocking rules)",
                "expression": (
                    f"Match: Request Header equals  |  Header: {h}  |  Value: {secret}\n"
                    "Action: Allow (skip Bot Protection + Rate Limiting)"
                ),
                "action": "Allow (skip bot/rate rules when the header matches)",
            },
            "generic": {
                "title": "Generic WAF / CDN guidance",
                "where": "Wherever your edge product evaluates request headers (most have a 'custom rule' or 'security exception' surface)",
                "expression": (
                    f"Inspect: Request header named {h}\n"
                    f"Match: equals (case-sensitive) {secret}\n"
                    "Action: Allow / skip remaining bot, rate-limit, and managed rules.\n"
                    "Ordering: place the rule ABOVE any block / challenge rules so it short-circuits them."
                ),
                "action": "Allow + skip blocking rules when the header matches",
            },
        }

    def _scan_access_get(self) -> None:
        user = self._require_auth()
        if not user:
            return
        uid = int(user.get("user_id") or 0)
        secret = self.server.state.database.get_or_create_scan_bypass_secret(uid)
        if not secret:
            self._json_error("not_found", "User not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        self._json_response({
            "ok": True,
            "header_name": self._SCAN_ACCESS_HEADER,
            "secret": secret,
            "snippets": self._scan_access_snippets(secret),
        })

    def _scan_access_regenerate(self) -> None:
        user = self._require_auth()
        if not user:
            return
        uid = int(user.get("user_id") or 0)
        secret = self.server.state.database.regenerate_scan_bypass_secret(uid)
        if not secret:
            self._json_error("not_found", "User not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        self._audit("scan_access.rotate", "user", str(uid), {})
        self._json_response({
            "ok": True,
            "header_name": self._SCAN_ACCESS_HEADER,
            "secret": secret,
            "snippets": self._scan_access_snippets(secret),
        })

    # ── Assessment Access (Phase 5) ──────────────────────────────────
    # Reuses the per-user X-SiteWatch-Auth secret managed above, but
    # adds an *asset-scoped* surface so operators can:
    #   1. see whether a verified asset looks WAF/CDN protected,
    #   2. issue a single safe probe ("Test Authorized Access") to
    #      confirm the rule they pasted on the customer side actually
    #      lets the scanner traffic through, and
    #   3. see prior probe results.
    # Tenant scoping is enforced via user_can_access_asset just like
    # /api/scans — super_admin gets cross-tenant visibility, every
    # other role is owner-bounded.
    _ASSESSMENT_PROBE_TIMEOUT = 8.0

    def _assessment_access_resolve_asset(self, asset_id: int) -> dict[str, Any] | None:
        """Return the asset row or emit a uniform 404. Owner-scoped for
        non-platform-operator callers. The 404 is uniform on purpose so
        a per-tenant admin probing for asset ids cannot enumerate."""
        user = self._require_auth()
        if not user:
            return None
        db = self.server.state.database
        if not db.user_can_access_asset(int(asset_id), user.get("user_id"), user.get("role")):
            self._json_error("not_found", "Asset not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return None
        asset = db.get_asset(int(asset_id))
        if not asset:
            self._json_error("not_found", "Asset not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return None
        return asset

    @staticmethod
    def _classify_assessment_probe(status: int | None, headers, body_excerpt: str) -> tuple[str, str, str]:
        """Map (status, headers, body) → (status_label, message, provider_hint).

        Mirrors the structured states surfaced in the UI. Pure function
        so it can be unit tested without a live HTTP target."""
        if status is None:
            return ("timed_out",
                    "No response from the asset within the test window.",
                    "")
        try:
            s = int(status)
        except Exception:
            return ("unknown_response", f"Unparseable status: {status!r}", "")
        # Provider hint from response headers (best-effort).
        provider = ""
        try:
            server = (headers.get("Server") or "").lower() if headers else ""
            cf_ray = (headers.get("CF-RAY") or "") if headers else ""
            via = (headers.get("Via") or "").lower() if headers else ""
            x_amz = (headers.get("X-Amz-Cf-Id") or headers.get("X-Amzn-RequestId") or "") if headers else ""
            x_azure = (headers.get("X-Azure-Ref") or "") if headers else ""
            x_iinfo = (headers.get("X-Iinfo") or headers.get("X-CDN") or "") if headers else ""
        except Exception:
            server = ""; cf_ray = ""; via = ""; x_amz = ""; x_azure = ""; x_iinfo = ""
        if cf_ray or "cloudflare" in server:
            provider = "cloudflare"
        elif "cloudfront" in server or "cloudfront" in via or x_amz:
            provider = "cloudfront"
        elif "akamai" in server or "akamai" in via:
            provider = "akamai"
        elif "fastly" in server or "fastly" in via:
            provider = "fastly"
        elif x_azure or "microsoft-azure" in server:
            provider = "azure_fd"
        elif "incapsula" in (x_iinfo or "").lower() or "imperva" in server:
            provider = "imperva"
        # Status classification.
        body_low = (body_excerpt or "").lower()
        if 200 <= s < 400:
            return ("passed",
                    f"Asset responded {s} with the X-SiteWatch-Auth header attached.",
                    provider)
        if s == 429:
            return ("likely_rate_limited",
                    "Asset returned 429 Too Many Requests. Rate-limiting controls may still be active for scanner traffic.",
                    provider)
        if s in (401, 403, 503):
            if any(tok in body_low for tok in ("captcha", "challenge", "checking your browser", "just a moment")):
                return ("challenge_detected",
                        f"Asset returned {s} and the body looks like a JS challenge / interstitial.",
                        provider)
            evidence = evaluate_waf_block(s, headers)
            if evidence or provider:
                return ("likely_blocked_by_waf",
                        f"Asset returned {s}. WAF/CDN signature suggests scanner traffic is still being filtered.",
                        provider)
            return ("likely_blocked_by_waf",
                    f"Asset returned {s}. Authorized scanner traffic may still be restricted.",
                    provider)
        if s in (404, 410):
            return ("access_not_configured",
                    f"Asset returned {s}. The probe URL does not exist; cannot conclude whether scanner traffic is allowlisted.",
                    provider)
        return ("unknown_response",
                f"Asset returned {s}. Unable to classify automatically.",
                provider)

    def _assessment_access_get(self, params: dict[str, list[str]]) -> None:
        asset_id = self._qs_int(params, "asset_id")
        if not asset_id:
            self._json_error("invalid", "asset_id is required",
                             category="validation", phase="request")
            return
        asset = self._assessment_access_resolve_asset(asset_id)
        if not asset:
            return
        user = self._current_user or {}
        uid = int(user.get("user_id") or 0)
        db = self.server.state.database
        secret = db.get_or_create_scan_bypass_secret(uid)
        if not secret:
            self._json_error("not_found", "User not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        latest = db.get_latest_assessment_access_test(int(asset_id))
        signals = db.detect_protection_signals(int(asset_id))
        self._json_response({
            "ok": True,
            "asset": {
                "id": asset["id"], "name": asset.get("name"),
                "base_url": asset.get("base_url"),
                "verification_status": asset.get("verification_status"),
            },
            "header_name": self._SCAN_ACCESS_HEADER,
            "secret": secret,
            "snippets": self._scan_access_snippets(secret),
            "protection": signals,
            "latest_test": latest,
        })

    def _assessment_access_list(self, params: dict[str, list[str]]) -> None:
        asset_id = self._qs_int(params, "asset_id")
        if not asset_id:
            self._json_error("invalid", "asset_id is required",
                             category="validation", phase="request")
            return
        asset = self._assessment_access_resolve_asset(asset_id)
        if not asset:
            return
        limit = self._qs_int(params, "limit") or 25
        rows = self.server.state.database.list_assessment_access_tests(int(asset_id), limit=limit)
        self._json_response({"ok": True, "tests": rows})

    def _assessment_access_test(self) -> None:
        body = self._read_json_body() or {}
        try:
            asset_id = int(body.get("asset_id") or 0)
        except Exception:
            asset_id = 0
        if not asset_id:
            self._json_error("invalid", "asset_id is required",
                             category="validation", phase="request")
            return
        asset = self._assessment_access_resolve_asset(asset_id)
        if not asset:
            return
        # Only verified assets may be probed. The probe is exactly one
        # GET; we still want the asset's owner to have proven control.
        if (asset.get("verification_status") or "") != "verified":
            self._json_error("verification_required",
                             "Asset must be verified before running an Assessment Access test.",
                             category="validation", phase="request",
                             status=HTTPStatus.PRECONDITION_FAILED)
            return
        user = self._current_user or {}
        uid = int(user.get("user_id") or 0)
        db = self.server.state.database
        secret = db.get_or_create_scan_bypass_secret(uid) or ""
        target = (asset.get("base_url") or "").strip()
        if not target:
            self._json_error("invalid", "Asset has no base URL.",
                             category="validation", phase="request")
            return
        # Single safe probe: GET /, scanner UA, X-SiteWatch-Auth header,
        # short timeout, body excerpt only. Never burns a scan slot.
        # Phase 5 hardening: redirects are *not* followed automatically
        # by `urlopen` because we install a no-redirect handler. We do
        # not want the per-tenant secret silently re-sent to a third-
        # party host that the asset's origin chooses to redirect to.
        # We also want a single observable HTTP exchange so the
        # classifier sees the asset's first response, not a downstream
        # one.
        status_code: int | None = None
        headers_obj = None
        body_excerpt = ""
        err_msg = ""

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                # Surface the redirect status to the classifier instead
                # of following it. Returning None makes urlopen raise
                # the original HTTPError (3xx), which is what we want.
                return None

        opener = urllib.request.build_opener(_NoRedirect())
        try:
            req = urllib.request.Request(
                target,
                headers={
                    self._SCAN_ACCESS_HEADER: secret,
                    "User-Agent": "SiteWatch-AssessmentAccess/1.0 (+authorized-access-test)",
                    "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
                },
                method="GET",
            )
            with opener.open(req, timeout=self._ASSESSMENT_PROBE_TIMEOUT) as resp:
                status_code = int(resp.status)
                headers_obj = resp.headers
                body_excerpt = resp.read(2048).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            status_code = int(e.code)
            headers_obj = e.headers
            try:
                body_excerpt = e.read(2048).decode("utf-8", errors="replace")
            except Exception:
                body_excerpt = ""
        except urllib.error.URLError as e:
            err_msg = str(e.reason or e)
        except TimeoutError:
            err_msg = "timeout"
        except Exception as e:  # noqa: BLE001
            err_msg = str(e)

        if status_code is None and err_msg:
            status_label, message, provider = (
                "timed_out" if "time" in err_msg.lower() else "unknown_response",
                f"Probe failed: {err_msg[:200]}",
                "",
            )
        else:
            status_label, message, provider = self._classify_assessment_probe(
                status_code, headers_obj, body_excerpt,
            )
        rec = db.record_assessment_access_test(
            asset_id=int(asset_id), status=status_label, message=message,
            provider_hint=provider, http_status=status_code,
            requested_by=uid,
        )
        # Audit (no secret in payload).
        self._audit("assessment_access.test", "asset", str(asset_id), {
            "status": status_label, "http_status": status_code,
            "provider_hint": provider,
        })
        self._json_response({"ok": True, "test": rec})

    # ── Platform admin (super_admin only) ─────────────────────────────
    # Lets the platform operator (us) onboard, suspend, reactivate and
    # purge whole tenants from the UI instead of having to hand-edit
    # the database. A "tenant" here is a single user row plus every
    # asset they own; suspending flips users.is_active so login is
    # rejected, purging cascade-deletes all of their data.

    def _platform_tenants_list(self) -> None:
        if not self._require_super_admin():
            return
        rows = self.server.state.database.list_tenants_with_stats()
        self._json_response({"ok": True, "tenants": rows})

    def _scans_list_paginated(self, user: dict[str, Any], params: dict[str, list[str]]) -> None:
        """Handler for GET /api/scans/list — see route comment for context."""
        def _q(key: str) -> str | None:
            v = params.get(key)
            if not v:
                return None
            s = str(v[0]).strip()
            return s or None

        def _int_q(key: str) -> int | None:
            v = _q(key)
            if v is None:
                return None
            try:
                return int(v)
            except ValueError:
                return None

        page = _int_q("page") or 1
        page_size = _int_q("page_size") or 50
        sort = _q("sort") or "newest"

        db = self.server.state.database
        owner_user_id: int | None = None
        is_super = (user.get("role") or "") == "super_admin"
        # Only super_admin may filter by tenant email — and only super_admin
        # gets to know whether the email exists. Resolving for non-super_admin
        # would leak account existence (user-enumeration side-channel).
        if is_super:
            owner_email = _q("owner_email")
            if owner_email:
                try:
                    with db._lock, db._connect() as conn:
                        row = conn.execute(
                            "SELECT id FROM users WHERE LOWER(email) = LOWER(?)",
                            (owner_email,),
                        ).fetchone()
                    if row:
                        owner_user_id = int(row["id"])
                    else:
                        self._json_response({"ok": True, "scans": [], "total": 0,
                                             "page": page, "page_size": page_size,
                                             "has_more": False})
                        return
                except Exception:
                    pass
        else:
            # Non-super_admin: ignore owner_email and force own scans.
            owner_user_id = user.get("user_id") or user.get("id")

        # Per-asset access check for non-admins (mirrors /api/scans behavior).
        asset_id = _int_q("asset_id")
        if asset_id is not None and (user.get("role") or "") not in ("admin", "super_admin"):
            if not db.user_can_access_asset(asset_id, user.get("user_id"), user.get("role")):
                self._json_error("not_found", "Asset not found",
                                 category="not_found", phase="request",
                                 status=HTTPStatus.NOT_FOUND)
                return

        result = db.list_scans_paginated(
            viewer_user_id=user.get("user_id") or user.get("id"),
            viewer_role=user.get("role"),
            asset_id=asset_id,
            owner_user_id=owner_user_id,
            client_id=_int_q("client_id"),
            status=_q("status"),
            scanner=_q("scanner"),
            mode=_q("mode"),
            date_from=_q("date_from"),
            date_to=_q("date_to"),
            q=_q("q"),
            sort=sort,
            page=page,
            page_size=page_size,
        )
        self._json_response({"ok": True, **result})

    @staticmethod
    def _qs_str(params: dict[str, list[str]], key: str) -> str | None:
        v = params.get(key)
        if not v:
            return None
        s = str(v[0]).strip()
        return s or None

    @classmethod
    def _qs_int(cls, params: dict[str, list[str]], key: str) -> int | None:
        v = cls._qs_str(params, key)
        if v is None:
            return None
        try:
            return int(v)
        except ValueError:
            return None

    def _assets_list_paginated(
        self, user: dict[str, Any], params: dict[str, list[str]],
    ) -> None:
        """Handler for GET /api/assets/list. Tenant isolation lives in
        list_assets_paginated; here we just translate query params."""
        page = self._qs_int(params, "page") or 1
        page_size = self._qs_int(params, "page_size") or 50
        result = self.server.state.database.list_assets_paginated(
            viewer_user_id=user.get("user_id") or user.get("id"),
            viewer_role=user.get("role"),
            q=self._qs_str(params, "q"),
            verification_status=self._qs_str(params, "verification_status"),
            client_id=self._qs_int(params, "client_id"),
            environment=self._qs_str(params, "environment"),
            page=page,
            page_size=page_size,
        )
        self._json_response({"ok": True, **result})

    def _findings_list_paginated(
        self, user: dict[str, Any], params: dict[str, list[str]],
    ) -> None:
        """Handler for GET /api/findings/list. Per-asset access check for
        non-admins mirrors the existing /api/findings semantics."""
        page = self._qs_int(params, "page") or 1
        page_size = self._qs_int(params, "page_size") or 50
        asset_id = self._qs_int(params, "asset_id")
        db = self.server.state.database
        if asset_id is not None and (user.get("role") or "") not in (
            "admin", "super_admin",
        ):
            if not db.user_can_access_asset(asset_id, user.get("user_id"), user.get("role")):
                self._json_error("not_found", "Asset not found",
                                 category="not_found", phase="request",
                                 status=HTTPStatus.NOT_FOUND)
                return
        result = db.list_findings_paginated(
            viewer_user_id=user.get("user_id") or user.get("id"),
            viewer_role=user.get("role"),
            severity=self._qs_str(params, "severity"),
            remediation_status=self._qs_str(params, "remediation_status"),
            client_id=self._qs_int(params, "client_id"),
            asset_id=asset_id,
            assignee_user_id=self._qs_int(params, "assignee_user_id"),
            scanner=self._qs_str(params, "scanner"),
            q=self._qs_str(params, "q"),
            page=page,
            page_size=page_size,
        )
        self._json_response({"ok": True, **result})

    def _reports_list_paginated(
        self, user: dict[str, Any], params: dict[str, list[str]],
    ) -> None:
        """Handler for GET /api/reports/list. Tenant isolation enforced by
        list_reports_paginated via the owning asset."""
        page = self._qs_int(params, "page") or 1
        page_size = self._qs_int(params, "page_size") or 50
        share_state = self._qs_str(params, "share_state")
        if share_state not in (None, "shared", "unshared"):
            share_state = None
        result = self.server.state.database.list_reports_paginated(
            viewer_user_id=user.get("user_id") or user.get("id"),
            viewer_role=user.get("role"),
            client_id=self._qs_int(params, "client_id"),
            asset_id=self._qs_int(params, "asset_id"),
            share_state=share_state,
            q=self._qs_str(params, "q"),
            page=page,
            page_size=page_size,
        )
        self._json_response({"ok": True, **result})

    def _platform_scans_list(self) -> None:
        """Cross-tenant scan inventory for the super_admin Platform page.
        list_scans() with viewer_role='super_admin' bypasses the tenant
        clause so we get every row. We enrich with the owner's email so
        the operator can see at a glance whose scan it is."""
        user = self._require_super_admin()
        if not user:
            return
        db = self.server.state.database
        scans = db.list_scans(viewer_user_id=user.get("user_id") or user.get("id"),
                              viewer_role="super_admin")
        # Build a {asset_id -> owner_email} map so we don't N+1 the DB.
        owner_by_asset: dict[int, str] = {}
        try:
            with db._lock, db._connect() as conn:
                rows = conn.execute(
                    "SELECT a.id AS aid, u.email AS email "
                    "FROM assets a LEFT JOIN users u ON u.id = a.owner_user_id"
                ).fetchall()
                for r in rows:
                    owner_by_asset[int(r["aid"])] = r["email"] or ""
        except Exception:
            pass
        for s in scans:
            s["owner_email"] = owner_by_asset.get(int(s.get("asset_id") or 0), "")
        # Cap to most-recent 500 so the page stays snappy.
        scans = scans[:500]
        self._json_response({"ok": True, "scans": scans})

    def _platform_health(self) -> None:
        """Aggregated platform-ops payload: cross-tenant counts +
        scanner readiness + job-queue stats. One round-trip so the
        Platform header renders without N follow-up calls."""
        if not self._require_super_admin():
            return
        db = self.server.state.database
        sm = self.server.state.scan_manager
        try:
            scanners = sm.list_scanners() if sm else []
        except Exception:
            scanners = []
        try:
            jobs_by_status = db.count_jobs_by_status()
        except Exception:
            jobs_by_status = {}
        self._json_response({
            "ok": True,
            "totals": db.platform_totals(),
            "scanners": scanners,
            "jobs": jobs_by_status,
        })

    # ---- Phase 7: Platform Monitoring -----------------------------------
    #
    # Cross-tenant security-posture overview for the platform operator.
    # Backed entirely by existing per-asset / per-scan helpers — no new
    # scoring logic, no new scanner code. Purely an aggregation surface
    # that surfaces:
    #   • risk per asset (computed from the most recent scan's findings)
    #   • Assessment Access state per asset (the Phase 6 wiring)
    #   • freshness (last scan time)
    #   • derived buckets: needs_attention / coverage_limited / stale
    # super_admin only — company admins are explicitly rejected by
    # _require_super_admin so this surface never weakens tenant isolation.
    _MONITORING_STALE_DAYS = 14

    def _platform_monitoring(self) -> None:
        if not self._require_super_admin():
            return
        db = self.server.state.database
        try:
            assets = db.list_assets(viewer_role="super_admin") or []
        except Exception:
            assets = []
        asset_ids = [int(a.get("id")) for a in assets if a.get("id") is not None]
        try:
            access_by_asset = db.latest_assessment_access_for_assets(asset_ids)
        except Exception:
            access_by_asset = {}

        # Latest scan id per asset is already on the asset row, but the
        # current list_assets query doesn't return it. We pull the most
        # recent scan id per asset via list_asset_scan_history(limit=1)
        # but only ONCE to gather scan ids — the severity counts then
        # come from the new batch helper, so total queries are O(N+1)
        # not O(2N).
        latest_scan_id_by_asset: dict[int, int] = {}
        for aid in asset_ids:
            try:
                hist = db.list_asset_scan_history(aid, limit=1) or []
                if hist and hist[0].get("id") is not None:
                    latest_scan_id_by_asset[aid] = int(hist[0]["id"])
            except Exception:
                continue
        try:
            sev_by_scan = db.severity_counts_for_scans(
                list(latest_scan_id_by_asset.values()))
        except Exception:
            sev_by_scan = {}

        rows: list[dict[str, Any]] = []
        coverage_limited: list[int] = []
        stale: list[int] = []
        needs_attention: list[int] = []
        risk_buckets = {"critical": 0, "high": 0, "medium": 0, "low": 0, "none": 0}
        coverage_buckets = {"verified": 0, "warning": 0, "restricted": 0, "not_tested": 0}

        now_ts = int(time.time())
        stale_cutoff = now_ts - (self._MONITORING_STALE_DAYS * 86400)

        for a in assets:
            try:
                aid = int(a.get("id"))
            except (TypeError, ValueError):
                continue
            # Latest scan severity counts — pulled from the batch helper
            # we built above. Missing assets / no findings simply zero out.
            latest_scan_id = latest_scan_id_by_asset.get(aid)
            sev_full = sev_by_scan.get(latest_scan_id or -1, {})
            sev_counts = {
                "critical": int(sev_full.get("critical") or 0),
                "high": int(sev_full.get("high") or 0),
                "medium": int(sev_full.get("medium") or 0),
                "low": int(sev_full.get("low") or 0),
            }
            risk = self._monitoring_risk_label(sev_counts)
            risk_buckets[risk] = risk_buckets.get(risk, 0) + 1

            access_row = access_by_asset.get(aid)
            access_state, access_label, coverage_flag = self._monitoring_access_state(
                access_row, a)
            coverage_buckets[access_state] = coverage_buckets.get(access_state, 0) + 1

            requested_at = a.get("latest_scan_requested_at")
            requested_ts = self._monitoring_ts(requested_at)
            is_stale = (requested_ts is None) or (requested_ts < stale_cutoff)

            attention_reasons: list[str] = []
            if risk in ("critical", "high"):
                attention_reasons.append("elevated_risk")
            if coverage_flag:
                attention_reasons.append("coverage_limited")
            if is_stale:
                attention_reasons.append("no_recent_scan")

            row = {
                "asset_id": aid,
                "asset_name": str(a.get("name") or ""),
                "base_url": str(a.get("base_url") or ""),
                "owner_user_id": a.get("owner_user_id"),
                "client_id": a.get("client_id"),
                "verification_status": str(a.get("verification_status") or ""),
                "latest_scan_id": latest_scan_id,
                "latest_scan_status": str(a.get("latest_scan_status") or ""),
                "latest_scan_requested_at": requested_at,
                "severity_counts": sev_counts,
                "risk": risk,
                "assessment_access": {
                    "state": access_state,
                    "label": access_label,
                    "coverage_limited": coverage_flag,
                },
                "stale": is_stale,
                "attention_reasons": attention_reasons,
            }
            rows.append(row)
            if coverage_flag:
                coverage_limited.append(aid)
            if is_stale:
                stale.append(aid)
            if attention_reasons:
                needs_attention.append(aid)

        # Sort: needs-attention first, then by risk weight, then by name
        risk_weight = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}
        rows.sort(key=lambda r: (
            0 if r["attention_reasons"] else 1,
            -risk_weight.get(r["risk"], 0),
            r["asset_name"].lower(),
        ))

        self._json_response({
            "ok": True,
            "generated_at": now_ts,
            "summary": {
                "assets_total": len(rows),
                "needs_attention": len(needs_attention),
                "coverage_limited": len(coverage_limited),
                "stale": len(stale),
                "stale_threshold_days": self._MONITORING_STALE_DAYS,
                "risk_breakdown": risk_buckets,
                "coverage_breakdown": coverage_buckets,
            },
            "assets": rows,
            "buckets": {
                "needs_attention": needs_attention,
                "coverage_limited": coverage_limited,
                "stale": stale,
            },
        })

    def _monitoring_risk_label(self, sev: dict[str, int]) -> str:
        if (sev.get("critical") or 0) > 0:
            return "critical"
        if (sev.get("high") or 0) > 0:
            return "high"
        if (sev.get("medium") or 0) > 0:
            return "medium"
        if (sev.get("low") or 0) > 0:
            return "low"
        return "none"

    def _monitoring_access_state(self, access_row: dict[str, Any] | None,
                                 asset: dict[str, Any]) -> tuple[str, str, bool]:
        """Compress the Phase 6 latest assessment-access row into the
        three states we surface in monitoring: verified / warning /
        restricted / not_tested. Mirrors _assessment_access_summary_for_asset
        but without an extra DB round-trip per asset."""
        latest_status = str((access_row or {}).get("status") or "")
        if latest_status in ("likely_blocked_by_waf", "likely_rate_limited",
                             "challenge_detected"):
            return ("restricted", self._ASSESSMENT_TRUST_STATES.get(
                "restricted", "Coverage Limited"), True)
        if latest_status == "passed":
            return ("verified", self._ASSESSMENT_TRUST_STATES.get(
                "verified", "Authorized Assessment Verified"), False)
        if latest_status in ("timed_out", "unknown_response",
                             "access_not_configured"):
            return ("warning", self._ASSESSMENT_TRUST_STATES.get(
                "warning", "Assessment Access: Warning"), False)
        return ("not_tested", self._ASSESSMENT_TRUST_STATES.get(
            "not_tested", "Assessment Access: Not tested"), False)

    def _monitoring_ts(self, value: Any) -> int | None:
        if value is None:
            return None
        try:
            return int(value)
        except (TypeError, ValueError):
            pass
        # ISO-ish strings — best-effort parse without dragging in dateutil.
        try:
            from datetime import datetime
            s = str(value).replace("Z", "+00:00")
            return int(datetime.fromisoformat(s).timestamp())
        except Exception:
            return None

    def _clients_list_paginated(self, params: dict[str, list[str]]) -> None:
        """Handler for GET /api/clients/list."""
        page = self._qs_int(params, "page") or 1
        page_size = self._qs_int(params, "page_size") or 50
        result = self.server.state.database.list_clients_paginated(
            q=self._qs_str(params, "q"),
            page=page,
            page_size=page_size,
        )
        self._json_response({"ok": True, **result})

    def _users_list_paginated(self, params: dict[str, list[str]]) -> None:
        """Handler for GET /api/users/list."""
        page = self._qs_int(params, "page") or 1
        page_size = self._qs_int(params, "page_size") or 50
        active_raw = self._qs_str(params, "is_active")
        is_active: bool | None
        if active_raw in ("1", "true", "yes"):
            is_active = True
        elif active_raw in ("0", "false", "no"):
            is_active = False
        else:
            is_active = None
        result = self.server.state.database.list_users_paginated(
            q=self._qs_str(params, "q"),
            role=self._qs_str(params, "role"),
            is_active=is_active,
            page=page,
            page_size=page_size,
        )
        self._json_response({"ok": True, **result})

    def _alerts_list_paginated(
        self, user: dict[str, Any], params: dict[str, list[str]],
    ) -> None:
        """Handler for GET /api/alerts/list. Cross-asset, paginated.
        Tenant isolation enforced by list_alerts_paginated via the
        owning asset."""
        page = self._qs_int(params, "page") or 1
        page_size = self._qs_int(params, "page_size") or 50
        include_dismissed = (self._qs_str(params, "include_dismissed") or "0") == "1"
        result = self.server.state.database.list_alerts_paginated(
            viewer_user_id=user.get("user_id") or user.get("id"),
            viewer_role=user.get("role"),
            severity=self._qs_str(params, "severity"),
            alert_type=self._qs_str(params, "alert_type"),
            include_dismissed=include_dismissed,
            q=self._qs_str(params, "q"),
            page=page,
            page_size=page_size,
        )
        self._json_response({"ok": True, **result})

    def _platform_onboard(self) -> None:
        if not self._require_super_admin():
            return
        body = self._read_json_body()
        name = (body.get("name") or "").strip()
        email = (body.get("email") or "").strip()
        role = (body.get("role") or "admin").strip().lower()
        if not name or not email:
            self._json_error("missing_fields",
                             "Company contact name and email are required.",
                             category="validation", phase="request")
            return
        if role not in ("admin", "analyst", "developer", "viewer"):
            self._json_error("invalid_role", "Role not allowed for tenants.",
                             category="validation", phase="request")
            return
        # Strong, human-typeable temporary password the operator can hand
        # off in a secure channel; tenant should change it on first login.
        temp_password = secrets.token_urlsafe(12)
        try:
            user = self.server.state.database.create_user(
                name, email, temp_password, role=role,
            )
        except Exception as exc:
            self._json_error("create_failed", str(exc),
                             category="validation", phase="request")
            return
        if not user:
            self._json_error("email_in_use",
                             "A user with that email already exists.",
                             category="validation", phase="request")
            return
        self._audit("platform.onboard", "user", str(user.get("id") or ""),
                    {"email": email, "role": role})
        self._json_response({
            "ok": True,
            "user": user,
            "temp_password": temp_password,
            "instructions": (
                "Share this password with the tenant over a secure "
                "channel. Tell them to sign in and immediately change "
                "it via Account → Change password."
            ),
        })

    def _platform_tenant_action(self, raw_id: str, action: str) -> None:
        if not self._require_super_admin():
            return
        try:
            uid = int(raw_id)
        except (TypeError, ValueError):
            self._json_error("invalid_id", "Invalid tenant id",
                             category="validation", phase="request")
            return
        # Block self-targeting so the platform operator can't lock
        # themselves out or wipe their own audit trail by accident.
        if self._current_user and int(self._current_user.get("user_id") or 0) == uid:
            self._json_error("cannot_target_self",
                             "You cannot perform this action on your own account.",
                             category="validation", phase="request")
            return
        target = self.server.state.database.get_user_by_id(uid)
        if not target:
            self._json_error("not_found", "Tenant not found",
                             category="not_found", phase="request",
                             status=HTTPStatus.NOT_FOUND)
            return
        # Never let one super_admin nuke another super_admin via this
        # surface — those changes go through the regular user routes.
        if (target.get("role") or "") == "super_admin":
            self._json_error("forbidden",
                             "Use the Team page to manage super_admin accounts.",
                             category="auth", phase="request",
                             status=HTTPStatus.FORBIDDEN)
            return
        db = self.server.state.database
        if action == "suspend":
            ok = db.set_user_active(uid, False)
            self._audit("platform.suspend", "user", str(uid),
                        {"email": target.get("email")})
            self._json_response({"ok": bool(ok), "is_active": False})
            return
        if action == "reactivate":
            ok = db.set_user_active(uid, True)
            self._audit("platform.reactivate", "user", str(uid),
                        {"email": target.get("email")})
            self._json_response({"ok": bool(ok), "is_active": True})
            return
        if action == "purge":
            body = self._read_json_body()
            confirm = (body.get("confirm_email") or "").strip().lower()
            if confirm != (target.get("email") or "").lower():
                self._json_error(
                    "confirm_required",
                    "Type the tenant's email exactly to confirm purge.",
                    category="validation", phase="request",
                )
                return
            counts = db.purge_tenant(uid)
            self._audit("platform.purge", "user", str(uid),
                        {"email": target.get("email"), "counts": counts})
            self._json_response({"ok": True, "deleted": counts})
            return
        self._json_error("unknown_action", "Unknown tenant action",
                         category="validation", phase="request")

    def _update_user(self, path: str) -> None:
        if not self._require_permission("user.manage"):
            return
        try:
            user_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_id", "Invalid user id", category="validation", phase="request")
            return
        body = self._read_json_body()
        name = body.get("name")
        role = body.get("role")
        password = body.get("password")
        if role and role not in self.server.state.database.VALID_ROLES:
            self._json_error("invalid_role", f"Role must be one of: {', '.join(self.server.state.database.VALID_ROLES)}", category="validation", phase="request")
            return
        # Privilege-escalation guard: only an existing super_admin may
        # grant the super_admin role, or modify a user who is already
        # super_admin. A per-tenant `admin` (who has user.manage) must
        # not be able to promote themselves or demote a platform
        # operator. See tenant-isolation hotfix notes.
        caller_role = (self._current_user or {}).get("role")
        target = self.server.state.database.get_user_by_id(user_id)
        target_role = (target or {}).get("role")
        if caller_role != "super_admin":
            if role == "super_admin" or target_role == "super_admin":
                self._log_auth_denied(f"users/{user_id}/update",
                                      reason="super_admin_required",
                                      user=self._current_user)
                self._json_error("forbidden",
                                 "Only a super_admin can manage super_admin accounts.",
                                 category="auth", phase="request",
                                 status=HTTPStatus.FORBIDDEN)
                return
        result = self.server.state.database.update_user(user_id, name=name, role=role, password=password)
        if not result:
            self._json_error("not_found", "User not found", status=HTTPStatus.NOT_FOUND)
            return
        self._audit("user.update", "user", str(user_id), {"name": name, "role": role})
        self._json_response({"ok": True, "user": result})

    def _delete_user(self, path: str) -> None:
        if not self._require_permission("user.manage"):
            return
        try:
            user_id = int(path.split("/")[3])
        except (ValueError, IndexError):
            self._json_error("invalid_id", "Invalid user id", category="validation", phase="request")
            return
        if self._current_user and self._current_user["user_id"] == user_id:
            self._json_error("cannot_delete_self", "Cannot delete your own account", category="validation", phase="request")
            return
        # Block deleting a super_admin unless caller is also super_admin.
        caller_role = (self._current_user or {}).get("role")
        target = self.server.state.database.get_user_by_id(user_id)
        if (target or {}).get("role") == "super_admin" and caller_role != "super_admin":
            self._log_auth_denied(f"users/{user_id}/delete",
                                  reason="super_admin_required",
                                  user=self._current_user)
            self._json_error("forbidden",
                             "Only a super_admin can delete a super_admin account.",
                             category="auth", phase="request",
                             status=HTTPStatus.FORBIDDEN)
            return
        if self.server.state.database.delete_user(user_id):
            self._audit("user.delete", "user", str(user_id))
            self._json_response({"ok": True})
        else:
            self._json_error("not_found", "User not found", status=HTTPStatus.NOT_FOUND)

    def _json_response_with_cookie(self, payload: Any, cookie: str, status: HTTPStatus = HTTPStatus.OK) -> None:
        encoded = json.dumps(with_contract_version(payload)).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(encoded)

    def _serve_static(self, raw_path: str) -> None:
        state = self.server.state
        requested = "index.html" if raw_path in {"", "/"} else raw_path.lstrip("/")
        target = (state.static_dir / requested).resolve()

        try:
            target.relative_to(state.static_dir.resolve())
        except ValueError:
            self._json_error("forbidden", "Forbidden", category="gating", phase="request", status=HTTPStatus.FORBIDDEN)
            return

        if not target.exists() or not target.is_file():
            self._json_error("not_found", "Not found", category="not_found", phase="request", status=HTTPStatus.NOT_FOUND)
            return

        mime_type, _ = mimetypes.guess_type(target.name)
        content = target.read_bytes()
        # Phase 13 — substitute the build marker into the served HTML so
        # the rendered Admin Console can show "Build: Phase 13 / <hash>"
        # and prove which commit a browser is actually running.
        if target.name == "index.html":
            content = content.replace(b"__SW_BUILD__", SW_BUILD_LABEL.encode("utf-8"))
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", mime_type or "application/octet-stream")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def _file_response(self, content: bytes, *, content_type: str, filename: str) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def _json_response(self, payload: Any, status: HTTPStatus = HTTPStatus.OK) -> None:
        encoded = json.dumps(with_contract_version(payload)).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def _json_error(
        self,
        code: str,
        message: str,
        *,
        category: str,
        phase: str,
        retryable: bool = False,
        details: dict[str, Any] | None = None,
        status: HTTPStatus | None = None,
    ) -> None:
        payload = error_payload(
            code,
            message,
            category=category,
            phase=phase,
            retryable=retryable,
            details=details,
        )
        self._json_response(payload, status or response_status_for_error(payload["error"]))

    @staticmethod
    def _parse_asset_id(raw_path: str, suffix: str | None = None) -> int | None:
        prefix = "/api/assets/"
        if not raw_path.startswith(prefix):
            return None
        value = raw_path[len(prefix) :]
        if suffix is not None:
            expected = f"/{suffix}"
            if not value.endswith(expected):
                return None
            value = value[: -len(expected)]
        try:
            return int(value)
        except ValueError:
            return None

    @staticmethod
    def _parse_scan_export_id(raw_path: str, suffix: str) -> int | None:
        prefix = "/api/scans/"
        if not raw_path.startswith(prefix) or not raw_path.endswith(f"/{suffix}"):
            return None
        value = raw_path[len(prefix) : -len(f"/{suffix}")]
        try:
            return int(value)
        except ValueError:
            return None


def create_server(
    config: AppConfig,
    database: Database,
    scan_manager: ScanManager,
    base_dir: Path,
    *,
    job_queue: Any = None,
) -> SiteWatchHTTPServer:
    import logging as _logging
    # Step 9 — instantiate the Active Defense engine. Pure-Python and
    # in-process; uses `database` for persistence so blocks survive a
    # restart.
    from sitewatch.active_defense import ActiveDefense
    state = AppState(
        config=config,
        database=database,
        scan_manager=scan_manager,
        verifier=AssetVerificationService(config),
        static_dir=(base_dir / "static").resolve(),
        job_queue=job_queue,
        logger=_logging.getLogger("sitewatch.http"),
        active_defense=ActiveDefense(database),
    )
    # Hydrate the in-memory allowlist from existing assets so scans for
    # previously-attested hosts keep working after a restart. Without
    # this, any host not in config.json's static allowlist would fail
    # the scan-time gating checks.
    try:
        for _asset in database.list_assets():
            for _field in ("root_hostname", "host"):
                _val = _asset.get(_field) if isinstance(_asset, dict) else None
                if _val:
                    config.allow_host_runtime(str(_val))
    except Exception as _exc:  # pragma: no cover - non-fatal startup hint
        _logging.getLogger("sitewatch.http").warning(
            "could not hydrate runtime allowlist from assets: %s", _exc
        )
    return SiteWatchHTTPServer((config.host, config.port), state)
