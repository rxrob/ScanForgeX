"""Step 9 — Active Defense Layer.

In-process IP/attack blocker for the SiteWatch HTTP server itself.

Honest scope:
  SiteWatch is **not** a reverse proxy in front of monitored assets, so this
  engine cannot literally block traffic to those assets. What it does:

    1. Protect SiteWatch's own HTTP surface (dashboard / API). Detects
       brute-force, scanner UAs, and noisy probing, and blocks the source IP
       with a TTL.
    2. Persist all block decisions and detection events so the dashboard can
       show "what's been blocked / what's attacking us right now".
    3. Provide a recommendation engine that translates existing scan
       findings into protection suggestions for the asset owner to apply on
       their own infrastructure.

The engine is pure Python, in-process, and persists to the SiteWatch SQLite
database. No external daemons (no real CrowdSec install). The detection
rules are intentionally simple and easy to read; we'd swap to a richer
external feed in a hosted deployment.
"""

from __future__ import annotations

import re
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .db import Database


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


# Scanner / pentesting tool UA fragments. Case-insensitive substring match.
# We block on first request — these are never legitimate user traffic on the
# SiteWatch dashboard.
SCANNER_UA_PATTERNS = (
    "nikto", "sqlmap", "nuclei", "nmap", "masscan", "wpscan",
    "acunetix", "nessus", "openvas", "qualys", "burp",
    "zgrab", "gobuster", "dirbuster", "feroxbuster", "ffuf",
)

# Path-probing — common attacker recon endpoints. Logged on every hit and
# escalated to a block after the burst threshold.
SUSPICIOUS_PATH_PATTERNS = (
    re.compile(r"^/\.env(\.|$)", re.I),
    re.compile(r"^/\.git(/|$)", re.I),
    re.compile(r"^/\.aws/", re.I),
    re.compile(r"^/wp-(admin|login|content|includes)(/|\.php)", re.I),
    re.compile(r"^/(phpmyadmin|pma|adminer)", re.I),
    re.compile(r"^/(backup|dump|database)\.(sql|zip|tar|gz)$", re.I),
    re.compile(r"^/(config|settings|secrets)\.(php|json|yml|yaml)$", re.I),
    re.compile(r"^/server-status\b", re.I),
    re.compile(r"^/actuator(/|$)", re.I),
    re.compile(r"^/\.well-known/security\.txt$", re.I),  # not malicious; explicitly allowed below
)

# Subset of the above we actually allow even though they "look" suspicious.
ALWAYS_ALLOW_PATHS = (
    "/.well-known/security.txt",
    "/.well-known/acme-challenge/",
)

# Static / polling paths that should never trigger detection (avoid lockouts
# from a tab that's been left open).
DETECTION_BYPASS_PREFIXES = (
    "/styles.css",
    "/app.js",
    "/favicon.ico",
    "/static/",
    "/assets/",
)

# Thresholds.
FAILED_LOGIN_WINDOW_SECONDS = 60
FAILED_LOGIN_THRESHOLD = 5
FAILED_LOGIN_BLOCK_TTL = 15 * 60  # 15 min

NOT_FOUND_WINDOW_SECONDS = 60
NOT_FOUND_THRESHOLD = 20
NOT_FOUND_BLOCK_TTL = 30 * 60

PROBE_WINDOW_SECONDS = 60
PROBE_THRESHOLD = 3
PROBE_BLOCK_TTL = 60 * 60

SCANNER_UA_BLOCK_TTL = 24 * 60 * 60  # 24h — scanners aren't ambiguous

# Cache refresh: every CACHE_TTL_SECONDS we re-read the active blocks from
# the database. Writes also invalidate the cache immediately.
CACHE_TTL_SECONDS = 30


@dataclass
class Decision:
    """Result of evaluating an inbound request."""

    blocked: bool
    reason: str = ""
    severity: str = "info"
    ttl_seconds: int = 0
    # When True, the caller should NOT log a `block_event` (e.g. a bypass
    # path on the SiteWatch dashboard itself). Used for static asset noise.
    skip_logging: bool = False


class ActiveDefense:
    """In-memory detection state + persistent block list.

    Thread-safe. One instance per server. Reads/writes through a `Database`
    handle for persistence; in-memory caches handle the hot lookup path so
    the engine adds ~microseconds per request when nothing is blocked.
    """

    def __init__(self, database: "Database") -> None:
        self.database = database
        self._lock = threading.Lock()

        # Per-IP rolling windows. We use deques of timestamps and prune on
        # write — avoids a background thread.
        self._failed_logins: dict[str, deque[float]] = defaultdict(deque)
        self._not_found: dict[str, deque[float]] = defaultdict(deque)
        self._probes: dict[str, deque[float]] = defaultdict(deque)

        # Cached block list (ip -> expires_at unix). Refreshed lazily.
        self._block_cache: dict[str, float] = {}
        self._cache_loaded_at: float = 0.0

        self._refresh_cache(force=True)

    # ------------------------------------------------------------------
    # Cache management
    # ------------------------------------------------------------------
    def _refresh_cache(self, *, force: bool = False) -> None:
        now = time.time()
        if not force and now - self._cache_loaded_at < CACHE_TTL_SECONDS:
            return
        rows = self.database.list_active_ip_blocks()
        new_cache: dict[str, float] = {}
        # An IP can have multiple active rows (e.g. one per source: manual +
        # auto). The effective expiry is the *latest* — the IP stays blocked
        # as long as any source still holds it. A permanent block (no
        # expires_at) wins outright.
        for r in rows:
            ip = r["ip"]
            exp_dt = _parse_iso(r.get("expires_at"))
            exp = exp_dt.timestamp() if exp_dt else float("inf")
            existing = new_cache.get(ip)
            if existing is None or exp > existing:
                new_cache[ip] = exp
        self._block_cache = new_cache
        self._cache_loaded_at = now

    def _invalidate_cache(self) -> None:
        self._cache_loaded_at = 0.0

    # ------------------------------------------------------------------
    # Hot path
    # ------------------------------------------------------------------
    def is_blocked(self, ip: str) -> tuple[bool, str]:
        """Cheap check used at request entry. Returns (blocked, reason)."""
        if not ip:
            return False, ""
        self._refresh_cache()
        exp = self._block_cache.get(ip)
        if exp is None:
            return False, ""
        if exp == float("inf") or exp > time.time():
            return True, "ip_in_blocklist"
        # Expired — purge from cache opportunistically; the DB still has the
        # row but the next refresh will drop it.
        self._block_cache.pop(ip, None)
        return False, ""

    def evaluate_request(
        self,
        ip: str,
        method: str,
        path: str,
        user_agent: str,
        *,
        is_authenticated: bool = False,
    ) -> Decision:
        """Decide whether to allow the request and update detection state."""
        if not ip:
            return Decision(blocked=False, skip_logging=True)

        # Cheap noise filter — never log polling/static traffic.
        if any(path.startswith(p) for p in DETECTION_BYPASS_PREFIXES):
            return Decision(blocked=False, skip_logging=True)

        # Authenticated dashboard sessions bypass *all* engine actions —
        # neither existing blocks, scanner-UA escalation, nor path probing
        # may lock out a user who has already proven a valid session. This
        # is the canonical recovery path: sign in from another tab/device,
        # then unblock yourself from the Protection page.
        if is_authenticated:
            return Decision(blocked=False, skip_logging=True)

        # Already-blocked IPs short-circuit before any new detection runs.
        blocked, _ = self.is_blocked(ip)
        if blocked:
            return Decision(
                blocked=True,
                reason="ip_in_blocklist",
                severity="medium",
                ttl_seconds=0,
            )

        ua_lower = (user_agent or "").lower()
        for sig in SCANNER_UA_PATTERNS:
            if sig in ua_lower:
                self.block_ip(
                    ip,
                    reason=f"scanner_ua:{sig}",
                    ttl_seconds=SCANNER_UA_BLOCK_TTL,
                    source="auto",
                )
                return Decision(
                    blocked=True,
                    reason=f"scanner_ua:{sig}",
                    severity="high",
                    ttl_seconds=SCANNER_UA_BLOCK_TTL,
                )

        # Path probing — these are recon endpoints. Don't block on a single
        # hit; legitimate misconfigurations could trip it (and bots that
        # spray /wp-admin once aren't worth a block). Threshold-based.
        if not any(path == p or path.startswith(p) for p in ALWAYS_ALLOW_PATHS):
            for pattern in SUSPICIOUS_PATH_PATTERNS:
                if pattern.search(path):
                    if self._record_window(self._probes, ip, PROBE_WINDOW_SECONDS) >= PROBE_THRESHOLD:
                        self.block_ip(
                            ip,
                            reason="path_probing",
                            ttl_seconds=PROBE_BLOCK_TTL,
                            source="auto",
                        )
                        return Decision(
                            blocked=True,
                            reason="path_probing",
                            severity="medium",
                            ttl_seconds=PROBE_BLOCK_TTL,
                        )
                    return Decision(
                        blocked=False,
                        reason="suspicious_path",
                        severity="low",
                    )
                    # not reached

        return Decision(blocked=False)

    # ------------------------------------------------------------------
    # Detection signal recorders
    # ------------------------------------------------------------------
    def record_failed_login(self, ip: str) -> Decision:
        """Called by the login handler on every bad credential."""
        if not ip:
            return Decision(blocked=False)
        hits = self._record_window(self._failed_logins, ip, FAILED_LOGIN_WINDOW_SECONDS)
        if hits >= FAILED_LOGIN_THRESHOLD:
            self.block_ip(
                ip,
                reason="brute_force_login",
                ttl_seconds=FAILED_LOGIN_BLOCK_TTL,
                source="auto",
            )
            self.log_event(
                ip=ip,
                path="/api/auth/login",
                method="POST",
                user_agent="",
                reason="brute_force_login",
                severity="high",
                blocked=True,
            )
            return Decision(
                blocked=True,
                reason="brute_force_login",
                severity="high",
                ttl_seconds=FAILED_LOGIN_BLOCK_TTL,
            )
        return Decision(blocked=False, reason="failed_login", severity="low")

    def record_response(
        self,
        ip: str,
        path: str,
        method: str,
        user_agent: str,
        status_code: int,
    ) -> None:
        """Called *after* a response is sent. Powers the 404-spam detector."""
        if not ip or status_code != 404:
            return
        if any(path.startswith(p) for p in DETECTION_BYPASS_PREFIXES):
            return
        hits = self._record_window(self._not_found, ip, NOT_FOUND_WINDOW_SECONDS)
        if hits >= NOT_FOUND_THRESHOLD:
            self.block_ip(
                ip,
                reason="enumeration_404_spam",
                ttl_seconds=NOT_FOUND_BLOCK_TTL,
                source="auto",
            )
            self.log_event(
                ip=ip,
                path=path,
                method=method,
                user_agent=user_agent,
                reason="enumeration_404_spam",
                severity="medium",
                blocked=True,
            )

    # ------------------------------------------------------------------
    # Block list management (persisted)
    # ------------------------------------------------------------------
    def block_ip(
        self,
        ip: str,
        *,
        reason: str,
        ttl_seconds: int,
        source: str = "manual",
    ) -> dict[str, Any] | None:
        """Insert or extend a block. Source `auto` vs `manual` so the UI can
        distinguish operator-set blocks from the engine's decisions."""
        if not ip:
            return None
        now = datetime.now(timezone.utc)
        expires = now + timedelta(seconds=ttl_seconds) if ttl_seconds > 0 else None
        row = self.database.upsert_ip_block(
            ip=ip,
            reason=reason,
            source=source,
            decision="block",
            created_at=now.isoformat(),
            last_seen_at=now.isoformat(),
            expires_at=expires.isoformat() if expires else None,
        )
        self._invalidate_cache()
        return row

    def unblock_ip(self, ip: str, *, source: str | None = None) -> int:
        n = self.database.remove_ip_block(ip, source=source)
        self._invalidate_cache()
        return n

    def unblock_by_id(self, block_id: int) -> bool:
        ok = self.database.remove_ip_block_by_id(block_id)
        if ok:
            self._invalidate_cache()
        return ok

    # ------------------------------------------------------------------
    # Event log
    # ------------------------------------------------------------------
    def log_event(
        self,
        *,
        ip: str,
        path: str,
        method: str,
        user_agent: str,
        reason: str,
        severity: str = "info",
        blocked: bool = False,
        asset_id: int | None = None,
    ) -> None:
        self.database.insert_block_event(
            ip=ip or "",
            path=path or "",
            method=method or "",
            user_agent=(user_agent or "")[:500],
            reason=reason or "",
            severity=severity,
            blocked=1 if blocked else 0,
            asset_id=asset_id,
            created_at=_utc_now_iso(),
        )

    # ------------------------------------------------------------------
    # Stats for the dashboard
    # ------------------------------------------------------------------
    def get_stats(self, *, window_hours: int = 24) -> dict[str, Any]:
        return self.database.get_protection_stats(window_hours=window_hours)

    def list_active_blocks(self) -> list[dict[str, Any]]:
        return self.database.list_active_ip_blocks()

    def list_recent_events(self, *, limit: int = 50) -> list[dict[str, Any]]:
        return self.database.list_block_events(limit=limit)

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------
    def _record_window(
        self,
        store: dict[str, deque[float]],
        ip: str,
        window_seconds: int,
    ) -> int:
        now = time.time()
        with self._lock:
            dq = store[ip]
            dq.append(now)
            cutoff = now - window_seconds
            while dq and dq[0] < cutoff:
                dq.popleft()
            return len(dq)


# =====================================================================
# Recommendation engine — finding -> protection suggestion
# =====================================================================
# Maps a finding category (or rule_id substring) to a protection action.
# Each entry: (predicate, suggestion_dict). Predicates are cheap string
# matches against the finding row; we evaluate them in order and dedupe by
# the suggestion's `key`.

_RECO_RULES: list[tuple[str, dict[str, Any]]] = [
    (
        "auth",
        {
            "key": "rate_limit_login",
            "title": "Add rate limiting to your login endpoint",
            "why": "We detected an authentication surface that's exposed to "
                   "unrestricted requests. Without rate limiting, attackers "
                   "can brute-force credentials.",
            "action": "Enforce per-IP login throttling (e.g. 5 attempts / "
                      "5 min) and consider MFA for privileged users.",
            "priority": "high",
        },
    ),
    (
        "admin",
        {
            "key": "restrict_admin",
            "title": "Restrict admin paths by IP allowlist",
            "why": "An administrative interface was found on a public path.",
            "action": "Bind /admin (or equivalent) to an internal network "
                      "or a VPN-only IP allowlist.",
            "priority": "high",
        },
    ),
    (
        "xss",
        {
            "key": "waf_xss",
            "title": "Deploy a WAF rule to filter cross-site scripting",
            "why": "An XSS vector was detected. A WAF blocks the most "
                   "common payload shapes while you ship the underlying fix.",
            "action": "Enable XSS rules in your WAF (Cloudflare Managed "
                      "Rules / AWS WAF Core / equivalent).",
            "priority": "medium",
        },
    ),
    (
        "sqli",
        {
            "key": "waf_sqli",
            "title": "Deploy a WAF rule to filter SQL injection",
            "why": "A SQL injection vector was detected.",
            "action": "Enable SQLi rules in your WAF and parameterize the "
                      "underlying query.",
            "priority": "high",
        },
    ),
    (
        "directory",
        {
            "key": "disable_dirlist",
            "title": "Disable directory listing",
            "why": "Directory listing exposes file structure and helps "
                   "attackers map your application.",
            "action": "Set `Options -Indexes` (Apache) or equivalent in "
                      "your reverse proxy.",
            "priority": "low",
        },
    ),
    (
        "cors",
        {
            "key": "tighten_cors",
            "title": "Tighten CORS allow-list",
            "why": "An overly permissive CORS policy was detected.",
            "action": "Restrict `Access-Control-Allow-Origin` to known "
                      "frontend origins; never use `*` with credentials.",
            "priority": "medium",
        },
    ),
    (
        "header",
        {
            "key": "security_headers",
            "title": "Add baseline security headers",
            "why": "Important security headers are missing or misconfigured.",
            "action": "Add `Strict-Transport-Security`, "
                      "`Content-Security-Policy`, `X-Content-Type-Options`, "
                      "and `Referrer-Policy` at your edge.",
            "priority": "medium",
        },
    ),
]


def derive_recommendations(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build the protection-recommendation list from open findings.

    Each suggestion is annotated with the finding ids that triggered it so
    the UI can deep-link back. Suggestions are deduped by key and sorted by
    priority then number-of-findings (more evidence = higher up).
    """
    by_key: dict[str, dict[str, Any]] = {}
    for f in findings:
        bag = " ".join([
            (f.get("category") or ""),
            (f.get("rule_id") or ""),
            (f.get("title") or ""),
        ]).lower()
        for needle, template in _RECO_RULES:
            if needle in bag:
                slot = by_key.setdefault(template["key"], {**template, "finding_ids": [], "count": 0})
                slot["finding_ids"].append(f.get("id"))
                slot["count"] += 1
    priority_rank = {"high": 0, "medium": 1, "low": 2}
    return sorted(
        by_key.values(),
        key=lambda s: (priority_rank.get(s.get("priority", "low"), 9), -s["count"]),
    )
