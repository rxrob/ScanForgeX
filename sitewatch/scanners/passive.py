from __future__ import annotations

import json
import re
import socket
import ssl
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urldefrag, urljoin, urlparse, urlunparse
from urllib.request import Request, urlopen

from sitewatch.assets import (
    UnsafeTargetError,
    assert_url_safe,
    safe_create_connection,
    safe_urlopen,
)
from sitewatch.config import AppConfig
from sitewatch.scanners.base import Scanner
from sitewatch.scanners import js_renderer
from sitewatch.scanners.identity import analyse_identity_surface
from sitewatch.scanners.models import (
    PageRecord,
    ScanArtifact,
    ScanError,
    ScanResult,
    ScannerExecutionError,
    UnifiedFinding as FindingRecord,
    finding_fingerprint,
    normalize_scan_result,
)


MAX_READ_BYTES = 512_000
TEXTUAL_TYPES = ("text/html", "text/plain", "application/xhtml+xml")
CERT_EXPIRY_WARNING_DAYS = 30


# ---------------------------------------------------------------------------
# HTML parser
# ---------------------------------------------------------------------------

class HtmlInventoryParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: set[str] = set()
        self.scripts: set[str] = set()
        self.passive_resources: set[str] = set()
        self.title_parts: list[str] = []
        self._capturing_title = False
        self.forms: list[dict[str, object]] = []
        self._current_form: dict[str, object] | None = None
        self.generator: str = ""
        self.framework_hints: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if tag == "a" and attr_map.get("href"):
            self.links.add(attr_map["href"])
        if tag == "script":
            src = attr_map.get("src")
            if src:
                self.scripts.add(src)
        if tag in {"img", "link", "source"} and attr_map.get("src"):
            self.passive_resources.add(attr_map["src"])
        if tag == "link" and attr_map.get("href"):
            self.passive_resources.add(attr_map["href"])
        if tag == "title":
            self._capturing_title = True
        if tag == "form":
            self._current_form = {
                "method": (attr_map.get("method") or "get").lower(),
                "action": attr_map.get("action") or "",
                "inputs": [],
                "has_password": False,
            }
        if tag == "input" and self._current_form is not None:
            input_type = (attr_map.get("type") or "text").lower()
            name = attr_map.get("name") or ""
            self._current_form["inputs"].append({"type": input_type, "name": name})
            if input_type == "password":
                self._current_form["has_password"] = True
        if tag == "meta":
            name = (attr_map.get("name") or "").lower()
            content = attr_map.get("content") or ""
            if name == "generator" and content:
                self.generator = content
        if tag in {"div", "main", "section", "app"}:
            for attr_name, attr_val in attrs:
                if attr_name.startswith("ng-version"):
                    self.framework_hints.append("Angular")
                elif attr_name.startswith("data-react") or attr_name == "data-reactroot":
                    self.framework_hints.append("React")

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._capturing_title = False
        if tag == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None

    def handle_data(self, data: str) -> None:
        if self._capturing_title:
            self.title_parts.append(data)

    @property
    def title(self) -> str:
        return " ".join(part.strip() for part in self.title_parts if part.strip())

    @property
    def all_resources(self) -> set[str]:
        return self.scripts | self.passive_resources


# ---------------------------------------------------------------------------
# Finding group tracker (cross-page deduplication)
# ---------------------------------------------------------------------------

@dataclass
class _FindingGroup:
    finding: FindingRecord
    urls: list[str] = field(default_factory=list)
    evidence_parts: list[str] = field(default_factory=list)
    evidence_set: set[str] = field(default_factory=set)

    def absorb(self, url: str, evidence: str) -> None:
        if url not in self.urls:
            self.urls.append(url)
        if evidence and evidence not in self.evidence_set:
            self.evidence_parts.append(evidence)
            self.evidence_set.add(evidence)


# ---------------------------------------------------------------------------
# Passive scanner
# ---------------------------------------------------------------------------

class PassiveScanner(Scanner):
    scanner_id = "builtin-passive"
    display_name = "Built-in Passive"
    description = "Passive crawler checks transport, headers, cookies, TLS, tech stack, mixed content, and coverage."
    safe_by_default = True

    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self.ssl_context = ssl.create_default_context()
        # Per-call header overrides (e.g. X-SiteWatch-Auth bypass token).
        # Stored on a threading.local so concurrent scans for different
        # tenants don't bleed each other's secrets — the registry shares
        # a single PassiveScanner instance across the worker pool.
        import threading as _threading
        self._call_state = _threading.local()

    def is_available(self) -> bool:
        return True

    def path_hint(self) -> str:
        return "builtin"

    def resolved_path(self) -> str:
        return "builtin"

    def mode_descriptions(self) -> dict[str, str]:
        return {
            "quick": "Passive crawl with header, transport, TLS, cookie, tech fingerprint, and content checks.",
        }

    def max_runtime_seconds(self, mode: str = "quick") -> int:
        return self.config.scan.passive_max_runtime_seconds

    def run(self, asset: dict[str, Any], mode: str = "quick",
            extra_headers: dict[str, str] | None = None) -> ScanResult:
        try:
            return self.scan(str(asset["base_url"]), mode=mode,
                             extra_headers=extra_headers)
        except RuntimeError as exc:
            raise ScannerExecutionError(
                str(exc),
                normalize_scan_result(
                    ScanResult(
                        scanner=self.scanner_id,
                        mode=mode,
                        errors=[
                            ScanError(
                                code="fetch_failed",
                                message=str(exc),
                                category="scanner",
                                phase="execution",
                            )
                        ],
                    ),
                    scanner=self.scanner_id,
                    mode=mode,
                ),
                code="fetch_failed",
                category="scanner",
                phase="execution",
            ) from exc

    def scan(self, base_url: str, mode: str = "quick",
             extra_headers: dict[str, str] | None = None) -> ScanResult:
        # Stash per-call extra headers on the thread-local so the
        # internal _fetch / _build_headers helpers below can read them
        # without needing the caller to plumb the dict through every
        # method. Cleared in `finally` so a later scan on the same
        # thread doesn't accidentally inherit a stale token.
        self._call_state.extra_headers = dict(extra_headers or {})
        try:
            return self._scan_impl(base_url, mode=mode)
        finally:
            self._call_state.extra_headers = {}

    def _build_headers(self) -> dict[str, str]:
        """Outbound HTTP headers for every request the scanner makes.

        Always includes the configured User-Agent; merges in any
        per-call extras (currently the X-SiteWatch-Auth bypass token).
        """
        headers = {"User-Agent": self.config.scan.user_agent}
        extra = getattr(self._call_state, "extra_headers", None) or {}
        for k, v in extra.items():
            if k and v:
                headers[str(k)] = str(v)
        return headers

    def _scan_impl(self, base_url: str, mode: str = "quick") -> ScanResult:
        normalized_base = self._normalize_url(base_url)
        base_parts = urlparse(normalized_base)
        origin = (base_parts.scheme, base_parts.netloc)

        pages: list[PageRecord] = []
        finding_groups: dict[str, _FindingGroup] = {}
        scan_log: list[dict[str, Any]] = []
        all_headers: dict[str, dict[str, str]] = {}
        all_endpoints: list[str] = []
        # Per-URL data captured for the identity-risk detector.
        static_forms_by_url: dict[str, list[dict[str, Any]]] = {}
        static_body_by_url: dict[str, str] = {}

        to_visit: deque[str] = deque([normalized_base])
        visited: set[str] = set()
        discovered: set[str] = {normalized_base}
        js_discovered_urls: set[str] = set()

        # ── Phase 1: Transport checks ──────────────────────────────────────
        if base_parts.scheme != "https":
            self._log_check(scan_log, "transport.insecure_http", "finding", 0)
            self._group(
                finding_groups,
                FindingRecord(
                    rule_id="transport.insecure_http",
                    title="Asset uses cleartext HTTP",
                    severity="critical",
                    url=normalized_base,
                    description=(
                        "The target is being assessed over cleartext HTTP. All data exchanged — "
                        "including session tokens, form submissions, and authentication — is "
                        "transmitted without encryption and is visible to any on-path observer."
                    ),
                    evidence=normalized_base,
                    recommendation=(
                        "Serve the application exclusively over HTTPS. Obtain a trusted TLS "
                        "certificate and redirect all HTTP requests to the HTTPS origin."
                    ),
                    scanner=self.scanner_id,
                    category="transport",
                    confidence="high",
                ),
                normalized_base,
                normalized_base,
            )
        else:
            # Check HTTP → HTTPS redirect
            t0 = time.monotonic()
            self._check_http_redirect(normalized_base, finding_groups, scan_log)
            # Check TLS certificate
            self._check_certificate(base_parts.hostname or "", finding_groups, scan_log)

        # ── Phase 2: Crawl ──────────────────────────────────────────────────
        while to_visit and len(visited) < self.config.scan.max_pages:
            current_url = to_visit.popleft()
            if current_url in visited:
                continue
            visited.add(current_url)
            all_endpoints.append(current_url)

            t0 = time.monotonic()
            try:
                response = self._fetch(current_url)
            except RuntimeError as exc:
                elapsed = int((time.monotonic() - t0) * 1000)
                self._log_check(scan_log, f"fetch:{current_url}", "error", elapsed, str(exc))
                continue
            elapsed = int((time.monotonic() - t0) * 1000)
            self._log_check(scan_log, f"fetch:{current_url}", "ok", elapsed)

            pages.append(
                PageRecord(
                    url=response["url"],
                    status_code=response["status_code"],
                    content_type=response["content_type"],
                    title=response["title"],
                    headers=response["headers"],
                )
            )
            all_headers[str(response["url"])] = dict(response["headers"])

            t1 = time.monotonic()
            self._analyze_headers(response, finding_groups, scan_log)
            self._analyze_html(response, finding_groups, scan_log)
            response_url = str(response["url"])
            forms = response.get("forms")
            if forms:
                form_list = list(forms)
                static_forms_by_url[response_url] = form_list
                # Also key by the originally requested URL so identity-risk
                # lookup finds evidence even when the page redirected.
                if current_url != response_url:
                    static_forms_by_url[current_url] = form_list
            body = response.get("body")
            if body:
                static_body_by_url[response_url] = body
                if current_url != response_url:
                    static_body_by_url[current_url] = body
            self._log_check(
                scan_log, f"analyze:{current_url}", "ok",
                int((time.monotonic() - t1) * 1000),
            )

            for link in response["links"]:
                candidate = self._normalize_url(urljoin(str(response["url"]), link))
                parsed = urlparse(candidate)
                if (
                    (parsed.scheme, parsed.netloc) == origin
                    and candidate not in visited
                    and candidate not in discovered
                ):
                    to_visit.append(candidate)
                    discovered.add(candidate)

        # ── Phase 2.5: JS-rendered crawling ────────────────────────────────
        js_render_result: js_renderer.JSRenderResult | None = None
        js_endpoints_added = 0
        js_api_routes: list[str] = []
        js_script_sources: list[str] = []
        js_forms: list[dict[str, object]] = []
        js_framework_signals: list[str] = []
        js_network_evidence: list[dict[str, Any]] = []

        if js_renderer.is_available() and pages:
            t0 = time.monotonic()
            try:
                render_urls = [p.url for p in pages[:self.config.scan.max_pages]]
                js_render_result = js_renderer.render_pages(
                    render_urls,
                    user_agent=self.config.scan.user_agent,
                    timeout_ms=min(self.config.scan.timeout_seconds * 1000, 15000),
                    allowed_origin=base_parts.hostname or "",
                    extra_headers=getattr(self._call_state, "extra_headers", None) or {},
                )
                elapsed_js = int((time.monotonic() - t0) * 1000)

                if js_render_result and not js_render_result.error:
                    for js_page in js_render_result.pages:
                        if js_page.error:
                            self._log_check(
                                scan_log, f"js_render:{js_page.url}",
                                "skip", js_page.duration_ms, js_page.error[:200],
                            )
                            continue

                        self._log_check(
                            scan_log, f"js_render:{js_page.url}",
                            "ok", js_page.duration_ms,
                            f"{js_page.dom_endpoint_count} DOM links, "
                            f"{len(js_page.api_calls)} API calls, "
                            f"{len(js_page.all_network)} network requests",
                        )

                        for link in js_page.links:
                            candidate = self._normalize_url(link)
                            parsed = urlparse(candidate)
                            if (
                                (parsed.scheme, parsed.netloc) == origin
                                and candidate not in visited
                                and candidate not in discovered
                            ):
                                to_visit.append(candidate)
                                discovered.add(candidate)
                                js_discovered_urls.add(candidate)
                                js_endpoints_added += 1

                        js_api_routes.extend(
                            exc.request.url for exc in js_page.api_calls
                        )
                        js_script_sources.extend(js_page.scripts)
                        js_forms.extend(js_page.forms)
                        js_framework_signals.extend(js_page.framework_signals)

                        for exc in js_page.api_calls:
                            js_network_evidence.append(
                                js_renderer.exchange_to_dict(exc)
                            )
                        for exc in js_page.all_network:
                            if exc.request.resource_type == "script":
                                js_network_evidence.append(
                                    js_renderer.exchange_to_dict(exc)
                                )

                    self._log_check(
                        scan_log, "js_render.summary", "ok", elapsed_js,
                        f"rendered {len(js_render_result.pages)} pages, "
                        f"discovered {js_endpoints_added} new endpoints, "
                        f"{len(js_api_routes)} API calls intercepted",
                    )
                else:
                    note = (js_render_result.error if js_render_result else "unknown error")
                    self._log_check(scan_log, "js_render", "skip", elapsed_js, note or "")
            except Exception as exc:
                elapsed_js = int((time.monotonic() - t0) * 1000)
                self._log_check(scan_log, "js_render", "error", elapsed_js, str(exc)[:200])
        else:
            if not js_renderer.is_available():
                self._log_check(scan_log, "js_render", "skip", 0, "Playwright/Chromium not available")

        # ── Phase 2.6: Crawl JS-discovered endpoints ──────────────────────
        while to_visit and len(visited) < self.config.scan.max_pages:
            current_url = to_visit.popleft()
            if current_url in visited:
                continue
            visited.add(current_url)
            all_endpoints.append(current_url)

            t0 = time.monotonic()
            try:
                response = self._fetch(current_url)
            except RuntimeError as exc:
                elapsed = int((time.monotonic() - t0) * 1000)
                self._log_check(scan_log, f"fetch:{current_url}", "error", elapsed, str(exc))
                continue
            elapsed = int((time.monotonic() - t0) * 1000)
            self._log_check(scan_log, f"fetch:{current_url}", "ok", elapsed)

            pages.append(
                PageRecord(
                    url=response["url"],
                    status_code=response["status_code"],
                    content_type=response["content_type"],
                    title=response["title"],
                    headers=response["headers"],
                )
            )
            all_headers[str(response["url"])] = dict(response["headers"])

            t1 = time.monotonic()
            self._analyze_headers(response, finding_groups, scan_log)
            self._analyze_html(response, finding_groups, scan_log)
            response_url = str(response["url"])
            forms = response.get("forms")
            if forms:
                form_list = list(forms)
                static_forms_by_url[response_url] = form_list
                if current_url != response_url:
                    static_forms_by_url[current_url] = form_list
            body = response.get("body")
            if body:
                static_body_by_url[response_url] = body
                if current_url != response_url:
                    static_body_by_url[current_url] = body
            self._log_check(
                scan_log, f"analyze:{current_url}", "ok",
                int((time.monotonic() - t1) * 1000),
            )

        # ── Phase 3: Post-crawl checks ─────────────────────────────────────
        t0 = time.monotonic()
        self._check_security_txt(normalized_base, finding_groups, scan_log)
        self._check_tech_fingerprinting(pages, all_headers, finding_groups, scan_log)

        if js_framework_signals:
            self._check_js_framework_signals(
                js_framework_signals, pages, finding_groups, scan_log,
            )

        # ── Phase 4: Finalize findings with evidence capture ───────────────
        evidence_map = self._build_evidence_map(all_headers, js_network_evidence)
        findings = self._finalize_findings(finding_groups, evidence_map=evidence_map)

        # ── Phase 4.5: Identity-risk analysis ──────────────────────────────
        js_forms_by_url: dict[str, list[dict[str, Any]]] = {}
        js_body_by_url: dict[str, str] = {}
        if js_render_result and js_render_result.pages:
            for js_page in js_render_result.pages:
                page_url = self._normalize_url(js_page.final_url or js_page.url)
                if js_page.forms:
                    js_forms_by_url[page_url] = list(js_page.forms)
                if js_page.rendered_html_snippet:
                    js_body_by_url[page_url] = js_page.rendered_html_snippet
        try:
            identity_analysis = analyse_identity_surface(
                base_url=normalized_base,
                endpoints=all_endpoints,
                static_forms_by_url=static_forms_by_url,
                static_body_by_url=static_body_by_url,
                js_forms_by_url=js_forms_by_url,
                js_body_by_url=js_body_by_url,
                js_discovered_urls=js_discovered_urls,
            )
            findings.extend(identity_analysis.findings)
            self._log_check(
                scan_log, "identity.analysis", "ok", 0,
                f"{len(identity_analysis.surfaces)} surfaces, "
                f"{len(identity_analysis.findings)} findings",
            )
        except Exception as exc:  # noqa: BLE001 — never let identity analysis kill a scan
            identity_analysis = None
            self._log_check(scan_log, "identity.analysis", "error", 0, str(exc)[:200])

        # ── Phase 5: Build artifacts ───────────────────────────────────────
        skipped_count = len(discovered) - len(visited)
        coverage_artifact = self._build_coverage_artifact(
            normalized_base, pages, visited, discovered, all_endpoints
        )
        js_available = js_renderer.is_available()
        limitations_artifact = self._build_limitations_artifact(js_available=js_available)
        scan_log_artifact = self._build_scan_log_artifact(scan_log)
        raw_data_artifact = self._build_raw_data_artifact(all_headers, all_endpoints)
        endpoint_inventory_artifact = self._build_endpoint_inventory_artifact(
            all_endpoints, js_api_routes, js_script_sources, js_forms,
            js_framework_signals, pages, js_render_result,
        )
        summary = {
            "seed_url": normalized_base,
            "page_count": len(pages),
            "finding_count": len(findings),
            "pages_discovered": len(discovered),
            "pages_skipped": skipped_count,
            "js_renderer_available": js_available,
            "js_endpoints_discovered": js_endpoints_added,
            "js_api_calls_intercepted": len(js_api_routes),
            "urls": [page.url for page in pages],
        }
        summary_artifact = ScanArtifact(
            scanner=self.scanner_id,
            artifact_type="summary",
            label="passive-summary",
            content_type="application/json",
            body=json.dumps(summary, indent=2, sort_keys=True),
            metadata=summary,
        )

        artifacts = [
            summary_artifact,
            coverage_artifact,
            limitations_artifact,
            scan_log_artifact,
            raw_data_artifact,
            endpoint_inventory_artifact,
        ]

        if identity_analysis is not None:
            identity_summary_payload = identity_analysis.summary
            artifacts.append(
                ScanArtifact(
                    scanner=self.scanner_id,
                    artifact_type="identity-summary",
                    label="identity-summary",
                    content_type="application/json",
                    body=json.dumps(identity_summary_payload, indent=2, sort_keys=True),
                    metadata=identity_summary_payload,
                )
            )

        return normalize_scan_result(
            ScanResult(
                scanner=self.scanner_id,
                mode=mode,
                pages=pages,
                findings=findings,
                artifacts=artifacts,
            ),
            scanner=self.scanner_id,
            mode=mode,
        )

    # ── Transport helpers ─────────────────────────────────────────────────

    def _check_http_redirect(
        self,
        https_url: str,
        finding_groups: dict[str, _FindingGroup],
        scan_log: list[dict[str, Any]],
    ) -> None:
        parts = urlparse(https_url)
        http_url = urlunparse(("http", parts.netloc, parts.path or "/", "", "", ""))
        t0 = time.monotonic()
        try:
            req = Request(
                http_url,
                headers=self._build_headers(),
            )
            with safe_urlopen(req, timeout=6) as resp:
                final_url = resp.geturl()
                redirected_to_https = final_url.startswith("https://")
                elapsed = int((time.monotonic() - t0) * 1000)
                if redirected_to_https:
                    self._log_check(scan_log, "transport.http_redirect", "ok", elapsed)
                else:
                    self._log_check(scan_log, "transport.http_redirect", "finding", elapsed)
                    self._group(
                        finding_groups,
                        FindingRecord(
                            rule_id="transport.no_https_redirect",
                            title="HTTP does not redirect to HTTPS",
                            severity="high",
                            url=http_url,
                            description=(
                                f"An HTTP request to {http_url} was served without redirecting "
                                "to HTTPS. Users who navigate to the HTTP origin will receive "
                                "an unencrypted response rather than being sent to the secure site."
                            ),
                            evidence=f"HTTP 200 at {final_url} (no upgrade redirect)",
                            recommendation=(
                                "Configure the server to return a permanent 301 redirect from "
                                "http:// to https:// for all requests."
                            ),
                            scanner=self.scanner_id,
                            category="transport",
                            confidence="high",
                        ),
                        http_url,
                        final_url,
                    )
        except HTTPError as exc:
            elapsed = int((time.monotonic() - t0) * 1000)
            if exc.code in {301, 302, 307, 308}:
                location = exc.headers.get("Location", "")
                if location.startswith("https://"):
                    self._log_check(scan_log, "transport.http_redirect", "ok", elapsed)
                    return
            self._log_check(scan_log, "transport.http_redirect", "finding", elapsed)
            self._group(
                finding_groups,
                FindingRecord(
                    rule_id="transport.no_https_redirect",
                    title="HTTP does not redirect to HTTPS",
                    severity="high",
                    url=http_url,
                    description=(
                        f"HTTP request to {http_url} did not result in a redirect to HTTPS "
                        f"(received HTTP {exc.code})."
                    ),
                    evidence=f"HTTP {exc.code} — no upgrade",
                    recommendation=(
                        "Configure the server to issue a permanent 301 redirect from HTTP to HTTPS."
                    ),
                    scanner=self.scanner_id,
                    category="transport",
                    confidence="high",
                ),
                http_url,
                f"HTTP {exc.code}",
            )
        except Exception as exc:
            elapsed = int((time.monotonic() - t0) * 1000)
            self._log_check(scan_log, "transport.http_redirect", "skip", elapsed, str(exc))

    def _check_certificate(
        self,
        hostname: str,
        finding_groups: dict[str, _FindingGroup],
        scan_log: list[dict[str, Any]],
    ) -> None:
        if not hostname:
            return
        t0 = time.monotonic()
        try:
            ctx = ssl.create_default_context()
            with safe_create_connection((hostname, 443), timeout=6) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
            elapsed = int((time.monotonic() - t0) * 1000)
            if not cert:
                self._log_check(scan_log, "tls.certificate", "finding", elapsed)
                self._group(
                    finding_groups,
                    FindingRecord(
                        rule_id="tls.no_certificate",
                        title="TLS certificate not presented",
                        severity="critical",
                        url=f"https://{hostname}",
                        description="The server did not present a TLS certificate during the handshake.",
                        evidence="No certificate returned",
                        recommendation="Install a valid TLS certificate from a trusted CA.",
                        scanner=self.scanner_id,
                        category="tls",
                        confidence="high",
                    ),
                    f"https://{hostname}",
                    "no certificate",
                )
                return
            # Check expiry
            not_after_str = cert.get("notAfter", "")
            not_before_str = cert.get("notBefore", "")
            issuer_pairs = cert.get("issuer", ())
            issuer = ""
            for group in issuer_pairs:
                if isinstance(group, tuple):
                    for item in (group if isinstance(group[0], tuple) else [group]):
                        if len(item) == 2 and item[0] == "organizationName":
                            issuer = str(item[1])
                            break
                if issuer:
                    break
            subject_pairs = cert.get("subject", ())
            cn = hostname
            for group in subject_pairs:
                if isinstance(group, tuple):
                    for item in (group if isinstance(group[0], tuple) else [group]):
                        if len(item) == 2 and item[0] == "commonName":
                            cn = str(item[1])
                            break
                if cn != hostname:
                    break
            not_after: datetime | None = None
            if not_after_str:
                try:
                    not_after = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=timezone.utc
                    )
                except ValueError:
                    pass
            days_remaining: int | None = None
            if not_after:
                now = datetime.now(timezone.utc)
                days_remaining = (not_after - now).days
                if days_remaining < 0:
                    self._log_check(scan_log, "tls.certificate", "finding", elapsed)
                    self._group(
                        finding_groups,
                        FindingRecord(
                            rule_id="tls.certificate_expired",
                            title="TLS certificate has expired",
                            severity="critical",
                            url=f"https://{hostname}",
                            description=(
                                f"The TLS certificate for {cn} expired {abs(days_remaining)} days ago "
                                f"({not_after_str}). Browsers will display security warnings and may "
                                "refuse to connect."
                            ),
                            evidence=f"notAfter: {not_after_str} · issuer: {issuer or 'unknown'}",
                            recommendation="Renew the TLS certificate immediately.",
                            scanner=self.scanner_id,
                            category="tls",
                            confidence="high",
                            metadata={"days_remaining": days_remaining, "not_after": not_after_str},
                        ),
                        f"https://{hostname}",
                        f"Expired {not_after_str}",
                    )
                elif days_remaining <= CERT_EXPIRY_WARNING_DAYS:
                    self._log_check(scan_log, "tls.certificate", "finding", elapsed)
                    self._group(
                        finding_groups,
                        FindingRecord(
                            rule_id="tls.certificate_expiring_soon",
                            title="TLS certificate expiring soon",
                            severity="medium",
                            url=f"https://{hostname}",
                            description=(
                                f"The TLS certificate for {cn} expires in {days_remaining} days "
                                f"({not_after_str}). Failure to renew before expiry will cause "
                                "browser trust errors."
                            ),
                            evidence=f"notAfter: {not_after_str} · {days_remaining} days remaining · issuer: {issuer or 'unknown'}",
                            recommendation=f"Renew the TLS certificate before {not_after_str}.",
                            scanner=self.scanner_id,
                            category="tls",
                            confidence="high",
                            metadata={"days_remaining": days_remaining, "not_after": not_after_str},
                        ),
                        f"https://{hostname}",
                        f"{days_remaining} days remaining",
                    )
                else:
                    self._log_check(scan_log, "tls.certificate", "ok", elapsed)
            else:
                self._log_check(scan_log, "tls.certificate", "ok", elapsed)
        except ssl.SSLCertVerificationError as exc:
            elapsed = int((time.monotonic() - t0) * 1000)
            self._log_check(scan_log, "tls.certificate", "finding", elapsed, str(exc))
            self._group(
                finding_groups,
                FindingRecord(
                    rule_id="tls.certificate_invalid",
                    title="TLS certificate verification failed",
                    severity="critical",
                    url=f"https://{hostname}",
                    description=(
                        "The TLS certificate presented by the server could not be verified. "
                        "This may indicate a self-signed certificate, expired certificate, "
                        "or name mismatch."
                    ),
                    evidence=str(exc),
                    recommendation="Replace with a certificate from a publicly trusted CA.",
                    scanner=self.scanner_id,
                    category="tls",
                    confidence="high",
                ),
                f"https://{hostname}",
                str(exc),
            )
        except Exception as exc:
            elapsed = int((time.monotonic() - t0) * 1000)
            self._log_check(scan_log, "tls.certificate", "skip", elapsed, str(exc))

    # ── Header analysis ───────────────────────────────────────────────────

    def _analyze_headers(
        self,
        response: dict[str, Any],
        finding_groups: dict[str, _FindingGroup],
        scan_log: list[dict[str, Any]],
    ) -> None:
        url = str(response["url"])
        headers = {key.lower(): str(value) for key, value in dict(response["headers"]).items()}
        is_https = urlparse(url).scheme == "https"

        # HSTS — upgraded to high since it guards against downgrade attacks
        if is_https and "strict-transport-security" not in headers:
            self._group(
                finding_groups,
                FindingRecord(
                    rule_id="header.missing_hsts",
                    title="Missing HTTP Strict Transport Security (HSTS)",
                    severity="high",
                    url=url,
                    description=(
                        "HTTPS responses should include a Strict-Transport-Security header. "
                        "Without it, browsers cannot be instructed to refuse future HTTP "
                        "connections, leaving users vulnerable to SSL-stripping attacks."
                    ),
                    evidence="Strict-Transport-Security header absent",
                    recommendation=(
                        "Add Strict-Transport-Security: max-age=31536000; includeSubDomains "
                        "once all subdomains are served over HTTPS."
                    ),
                    scanner=self.scanner_id,
                    category="headers",
                    confidence="high",
                ),
                url,
                "header absent",
            )

        missing_headers = [
            (
                "content-security-policy",
                "header.missing_csp",
                "Missing Content-Security-Policy",
                "high",
                "high",
                "Define a Content-Security-Policy restricting script, style, frame, and connect sources.",
                "header absent",
            ),
            (
                "x-frame-options",
                "header.missing_xfo",
                "Missing X-Frame-Options",
                "medium",
                "medium",
                "Return X-Frame-Options: DENY or SAMEORIGIN, or use CSP frame-ancestors instead.",
                "header absent",
            ),
            (
                "x-content-type-options",
                "header.missing_xcto",
                "Missing X-Content-Type-Options",
                "medium",
                "medium",
                "Return X-Content-Type-Options: nosniff for all responses serving executable content types.",
                "header absent",
            ),
            (
                "referrer-policy",
                "header.missing_referrer_policy",
                "Missing Referrer-Policy",
                "low",
                "medium",
                "Set Referrer-Policy: strict-origin-when-cross-origin to reduce cross-site disclosure.",
                "header absent",
            ),
        ]
        for header_name, rule_id, title, severity, confidence, recommendation, evidence in missing_headers:
            if header_name not in headers:
                self._group(
                    finding_groups,
                    FindingRecord(
                        rule_id=rule_id,
                        title=title,
                        severity=severity,
                        url=url,
                        description=f"{title} on responses from this origin.",
                        evidence=evidence,
                        recommendation=recommendation,
                        scanner=self.scanner_id,
                        category="headers",
                        confidence=confidence,
                    ),
                    url,
                    evidence,
                )

        # Server / stack disclosure
        if "server" in headers:
            server_val = headers["server"]
            self._group(
                finding_groups,
                FindingRecord(
                    rule_id="info.server_banner",
                    title="Server header discloses platform",
                    severity="info",
                    url=url,
                    description=(
                        "The Server response header reveals the web server software and "
                        "potentially its version. Attackers use this to identify CVEs "
                        "that may apply to the target."
                    ),
                    evidence=server_val,
                    recommendation="Suppress or generalize the Server header in your web server configuration.",
                    scanner=self.scanner_id,
                    category="fingerprinting",
                    confidence="high",
                ),
                url,
                server_val,
            )

        if "x-powered-by" in headers:
            self._group(
                finding_groups,
                FindingRecord(
                    rule_id="info.powered_by_banner",
                    title="X-Powered-By header discloses technology stack",
                    severity="info",
                    url=url,
                    description=(
                        "The X-Powered-By header leaks backend framework details. "
                        "This header is not needed by clients and adds unnecessary attack surface."
                    ),
                    evidence=headers["x-powered-by"],
                    recommendation="Remove the X-Powered-By header from all responses.",
                    scanner=self.scanner_id,
                    category="fingerprinting",
                    confidence="high",
                ),
                url,
                headers["x-powered-by"],
            )

        # Cookie security
        raw_set_cookie = headers.get("set-cookie", "")
        for cookie_line in raw_set_cookie.splitlines():
            normalized_cookie = cookie_line.lower()
            cookie_name = cookie_line.split("=", 1)[0].strip()
            if not cookie_name:
                continue

            if is_https and "secure" not in normalized_cookie:
                self._group(
                    finding_groups,
                    FindingRecord(
                        rule_id="cookie.missing_secure",
                        title="Cookie missing Secure flag",
                        severity="medium",
                        url=url,
                        description=(
                            "Cookies set without the Secure flag may be transmitted over "
                            "cleartext HTTP. Even on HTTPS pages, future requests to HTTP "
                            "endpoints could expose the cookie."
                        ),
                        evidence=cookie_name,
                        recommendation="Set the Secure attribute on all cookies that should only travel over HTTPS.",
                        scanner=self.scanner_id,
                        category="cookies",
                        confidence="high",
                    ),
                    url,
                    cookie_name,
                )
            if "httponly" not in normalized_cookie:
                self._group(
                    finding_groups,
                    FindingRecord(
                        rule_id="cookie.missing_httponly",
                        title="Cookie missing HttpOnly flag",
                        severity="medium",
                        url=url,
                        description=(
                            "Cookies without the HttpOnly flag are accessible to JavaScript. "
                            "An XSS vulnerability could allow an attacker to steal these cookies."
                        ),
                        evidence=cookie_name,
                        recommendation="Set the HttpOnly flag on session and authentication cookies.",
                        scanner=self.scanner_id,
                        category="cookies",
                        confidence="high",
                    ),
                    url,
                    cookie_name,
                )
            if "samesite" not in normalized_cookie:
                self._group(
                    finding_groups,
                    FindingRecord(
                        rule_id="cookie.missing_samesite",
                        title="Cookie missing SameSite attribute",
                        severity="low",
                        url=url,
                        description=(
                            "Cookies without a SameSite attribute may be sent with "
                            "cross-site requests, increasing CSRF exposure."
                        ),
                        evidence=cookie_name,
                        recommendation="Set SameSite=Lax or SameSite=Strict for cookies that do not require third-party use.",
                        scanner=self.scanner_id,
                        category="cookies",
                        confidence="medium",
                    ),
                    url,
                    cookie_name,
                )

    # ── HTML analysis ─────────────────────────────────────────────────────

    def _analyze_html(
        self,
        response: dict[str, Any],
        finding_groups: dict[str, _FindingGroup],
        scan_log: list[dict[str, Any]],
    ) -> None:
        url = str(response["url"])
        body = str(response["body"])
        title = str(response["title"])
        forms = list(response["forms"])
        scripts: set[str] = {str(item) for item in response.get("scripts", set())}
        passive_resources: set[str] = {str(item) for item in response.get("passive_resources", set())}

        if title.lower().startswith("index of /"):
            self._group(
                finding_groups,
                FindingRecord(
                    rule_id="content.directory_listing",
                    title="Directory listing exposed",
                    severity="medium",
                    url=url,
                    description=(
                        "A page title beginning with 'Index of /' is a common signature of "
                        "web server directory indexing. Exposed directory listings reveal the "
                        "file structure and can expose sensitive files."
                    ),
                    evidence=title,
                    recommendation="Disable directory auto-indexing in the web server configuration.",
                    scanner=self.scanner_id,
                    category="content-exposure",
                    confidence="high",
                ),
                url,
                title,
            )

        is_https = urlparse(url).scheme == "https"
        if is_https:
            # Active mixed content — scripts and iframes served over HTTP (high risk)
            active_insecure = [s for s in scripts if s.strip().startswith("http://")]
            if active_insecure:
                self._group(
                    finding_groups,
                    FindingRecord(
                        rule_id="content.mixed_content_active",
                        title="Active mixed content — script loaded over HTTP",
                        severity="high",
                        url=url,
                        description=(
                            "This HTTPS page loads scripts over cleartext HTTP. An on-path "
                            "attacker can intercept and modify these scripts, compromising the "
                            "entire page — this is the most severe form of mixed content."
                        ),
                        evidence=", ".join(sorted(active_insecure)[:5]),
                        recommendation="Serve all scripts and active resources over HTTPS.",
                        scanner=self.scanner_id,
                        category="content-exposure",
                        confidence="high",
                    ),
                    url,
                    ", ".join(sorted(active_insecure)[:3]),
                )

            # Passive mixed content — images, stylesheets (medium risk)
            passive_insecure = [r for r in passive_resources if r.strip().startswith("http://")]
            if passive_insecure:
                self._group(
                    finding_groups,
                    FindingRecord(
                        rule_id="content.mixed_content_passive",
                        title="Passive mixed content — resource loaded over HTTP",
                        severity="medium",
                        url=url,
                        description=(
                            "This HTTPS page loads passive resources (images, stylesheets, or "
                            "media) over cleartext HTTP. While less severe than active mixed "
                            "content, these resources can still be modified by an on-path attacker."
                        ),
                        evidence=", ".join(sorted(passive_insecure)[:5]),
                        recommendation="Serve all page resources over HTTPS.",
                        scanner=self.scanner_id,
                        category="content-exposure",
                        confidence="medium",
                    ),
                    url,
                    ", ".join(sorted(passive_insecure)[:3]),
                )

        # Form analysis
        for form in forms:
            action = str(form["action"] or "")
            method = str(form["method"] or "get").lower()
            has_password = bool(form["has_password"])
            if not has_password:
                continue

            resolved_action = self._normalize_url(urljoin(url, action)) if action else url
            if urlparse(url).scheme != "https" or urlparse(resolved_action).scheme != "https":
                self._group(
                    finding_groups,
                    FindingRecord(
                        rule_id="form.password_over_http",
                        title="Password form delivered or submitted over HTTP",
                        severity="high",
                        url=url,
                        description=(
                            "A form containing a password field is either delivered over HTTP "
                            "or submits credentials to an HTTP endpoint."
                        ),
                        evidence=resolved_action,
                        recommendation="Serve login forms over HTTPS and ensure action targets also use HTTPS.",
                        scanner=self.scanner_id,
                        category="forms",
                        confidence="high",
                    ),
                    url,
                    resolved_action,
                )

            if method == "get":
                self._group(
                    finding_groups,
                    FindingRecord(
                        rule_id="form.password_get_method",
                        title="Password form uses GET method",
                        severity="high",
                        url=url,
                        description=(
                            "Submitting credentials via GET appends them to the URL, "
                            "exposing passwords in server logs, browser history, and referrer headers."
                        ),
                        evidence=resolved_action,
                        recommendation="Change password-bearing forms to use POST.",
                        scanner=self.scanner_id,
                        category="forms",
                        confidence="high",
                    ),
                    url,
                    resolved_action,
                )

        # Inline HTTP refs
        if re.search(r'(?:src|href|action|url)\s*[=:]\s*["\']http://', body, re.IGNORECASE):
            if is_https:
                self._group(
                    finding_groups,
                    FindingRecord(
                        rule_id="content.http_reference",
                        title="Cleartext HTTP reference in page source",
                        severity="low",
                        url=url,
                        description=(
                            "The page source contains inline HTTP references in src, href, "
                            "or action attributes. These may load insecure resources or "
                            "reveal HTTP-only endpoints."
                        ),
                        evidence="Literal http:// in src/href/action attribute",
                        recommendation="Replace all cleartext HTTP references with HTTPS equivalents.",
                        scanner=self.scanner_id,
                        category="content-exposure",
                        confidence="medium",
                    ),
                    url,
                    "inline http:// attribute reference",
                )

    # ── security.txt ─────────────────────────────────────────────────────

    def _check_security_txt(
        self,
        base_url: str,
        finding_groups: dict[str, _FindingGroup],
        scan_log: list[dict[str, Any]],
    ) -> None:
        base_parts = urlparse(base_url)
        target = urlunparse((base_parts.scheme, base_parts.netloc, "/.well-known/security.txt", "", "", ""))
        t0 = time.monotonic()
        try:
            response = self._fetch(target)
            elapsed = int((time.monotonic() - t0) * 1000)
            if int(response["status_code"] or 0) >= 400:
                self._log_check(scan_log, "metadata.security_txt", "finding", elapsed)
                self._group(
                    finding_groups,
                    FindingRecord(
                        rule_id="metadata.missing_security_txt",
                        title="security.txt not found",
                        severity="low",
                        url=target,
                        description=(
                            "The /.well-known/security.txt endpoint is not present. "
                            "This file signals responsible-disclosure preferences and contact channels."
                        ),
                        evidence=f"HTTP {response['status_code']}",
                        recommendation="Publish /.well-known/security.txt with a contact address and policy URL.",
                        scanner=self.scanner_id,
                        category="metadata",
                        confidence="high",
                    ),
                    target,
                    f"HTTP {response['status_code']}",
                )
            else:
                self._log_check(scan_log, "metadata.security_txt", "ok", elapsed)
        except RuntimeError as exc:
            elapsed = int((time.monotonic() - t0) * 1000)
            self._log_check(scan_log, "metadata.security_txt", "skip", elapsed, str(exc))

    # ── Tech fingerprinting ───────────────────────────────────────────────

    def _check_tech_fingerprinting(
        self,
        pages: list[PageRecord],
        all_headers: dict[str, dict[str, str]],
        finding_groups: dict[str, _FindingGroup],
        scan_log: list[dict[str, Any]],
    ) -> None:
        if not pages:
            return
        t0 = time.monotonic()

        detected: dict[str, list[str]] = {}

        # Aggregate headers from all pages
        flat_headers: dict[str, str] = {}
        for page_headers in all_headers.values():
            for k, v in page_headers.items():
                flat_headers.setdefault(k.lower(), v)

        # Hosting / CDN from headers
        if "cf-ray" in flat_headers or flat_headers.get("server", "").lower() == "cloudflare":
            detected.setdefault("Cloudflare", []).append("CF-Ray header or Server: cloudflare")
        if any("cloudfront" in str(v).lower() for k, v in flat_headers.items() if "via" in k or "x-amz-cf" in k):
            detected.setdefault("AWS CloudFront", []).append("Via/x-amz-cf-id header")
        if any(k.startswith("x-vercel") for k in flat_headers):
            detected.setdefault("Vercel", []).append("x-vercel-* header")
        if any(k.startswith("x-netlify") for k in flat_headers) or flat_headers.get("server", "").lower() == "netlify":
            detected.setdefault("Netlify", []).append("x-netlify-* / Server: Netlify header")
        if any(k.startswith("x-fastly") for k in flat_headers):
            detected.setdefault("Fastly", []).append("x-fastly-* header")
        if any("akamai" in str(v).lower() for v in flat_headers.values()):
            detected.setdefault("Akamai", []).append("Akamai reference in headers")
        if "fly-request-id" in flat_headers:
            detected.setdefault("Fly.io", []).append("fly-request-id header")

        # Server software
        server_val = flat_headers.get("server", "")
        for sname in ("nginx", "apache", "IIS", "Caddy", "LiteSpeed", "gunicorn", "waitress"):
            if sname.lower() in server_val.lower():
                detected.setdefault(sname, []).append(f"Server: {server_val}")

        # X-Powered-By tech
        powered_by = flat_headers.get("x-powered-by", "")
        for tech in ("PHP", "Express", "Next.js", "ASP.NET", "Rails"):
            if tech.lower() in powered_by.lower():
                detected.setdefault(tech, []).append(f"X-Powered-By: {powered_by}")

        # Report each detected technology as an info finding
        for tech_name, clues in detected.items():
            self._group(
                finding_groups,
                FindingRecord(
                    rule_id=f"info.tech_{tech_name.lower().replace(' ', '_').replace('.', '_')}",
                    title=f"Technology identified: {tech_name}",
                    severity="info",
                    url=pages[0].url,
                    description=(
                        f"The scan identified {tech_name} in use based on observable signals. "
                        "This is informational and does not indicate a vulnerability, but "
                        "helps scope the attack surface."
                    ),
                    evidence="; ".join(clues[:3]),
                    recommendation="Keep all identified platforms and dependencies patched and up to date.",
                    scanner=self.scanner_id,
                    category="fingerprinting",
                    confidence="medium",
                ),
                pages[0].url,
                "; ".join(clues[:2]),
            )

        elapsed = int((time.monotonic() - t0) * 1000)
        self._log_check(scan_log, "fingerprinting", "ok", elapsed)

    # ── Finding group helpers ─────────────────────────────────────────────

    def _group(
        self,
        groups: dict[str, _FindingGroup],
        finding: FindingRecord,
        url: str,
        evidence: str,
    ) -> None:
        if not finding.confidence:
            finding.confidence = "high" if finding.severity in {"critical", "high"} else "medium"
        if not finding.remediation:
            finding.remediation = finding.recommendation

        rule_id = finding.rule_id
        if rule_id in groups:
            groups[rule_id].absorb(url, evidence)
        else:
            fingerprint = finding_fingerprint(
                scanner=finding.scanner or self.scanner_id,
                rule_id=rule_id,
                url=url,
                title=finding.title,
                category=finding.category,
                metadata=finding.metadata,
            )
            finding.fingerprint = fingerprint
            groups[rule_id] = _FindingGroup(
                finding=finding,
                urls=[url],
                evidence_parts=[evidence] if evidence else [],
                evidence_set={evidence} if evidence else set(),
            )

    def _check_js_framework_signals(
        self,
        signals: list[str],
        pages: list[PageRecord],
        finding_groups: dict[str, _FindingGroup],
        scan_log: list[dict[str, Any]],
    ) -> None:
        if not pages:
            return
        t0 = time.monotonic()
        seen: set[str] = set()
        for framework in signals:
            if framework in seen:
                continue
            seen.add(framework)
            self._group(
                finding_groups,
                FindingRecord(
                    rule_id=f"info.jsframework_{framework.lower().replace('.', '_').replace(' ', '_')}",
                    title=f"JavaScript framework detected: {framework}",
                    severity="info",
                    url=pages[0].url,
                    description=(
                        f"The JS renderer identified {framework} in the rendered DOM. "
                        "This indicates the site uses client-side rendering and may "
                        "expose additional endpoints through JavaScript routing."
                    ),
                    evidence=f"Detected via rendered DOM inspection: {framework}",
                    recommendation="Keep all client-side frameworks and dependencies up to date.",
                    scanner=self.scanner_id,
                    category="fingerprinting",
                    confidence="high",
                ),
                pages[0].url,
                f"JS framework: {framework}",
            )
        elapsed = int((time.monotonic() - t0) * 1000)
        self._log_check(scan_log, "js_framework_detection", "ok", elapsed)

    @staticmethod
    def _build_evidence_map(
        all_headers: dict[str, dict[str, str]],
        js_network_evidence: list[dict[str, Any]],
    ) -> dict[str, dict[str, Any]]:
        evidence: dict[str, dict[str, Any]] = {}
        for url, headers in all_headers.items():
            evidence[url] = {
                "response_headers": dict(headers),
                "captured_from": "static_fetch",
                "sources": ["static_fetch"],
            }
        for exc_dict in js_network_evidence:
            req_url = exc_dict.get("request", {}).get("url", "")
            if not req_url:
                continue
            if req_url in evidence:
                existing = evidence[req_url]
                if "js_renderer" not in existing.get("sources", []):
                    existing["sources"].append("js_renderer")
                    existing["captured_from"] = "both"
                    existing["js_evidence"] = exc_dict
            else:
                evidence[req_url] = {
                    "captured_from": "js_renderer",
                    "sources": ["js_renderer"],
                    **exc_dict,
                }
        return evidence

    def _finalize_findings(self, groups: dict[str, _FindingGroup], *, evidence_map: dict[str, dict[str, Any]] | None = None) -> list[FindingRecord]:
        results: list[FindingRecord] = []
        for _rule_id, entry in groups.items():
            f = entry.finding
            count = len(entry.urls)
            urls = entry.urls
            parts = entry.evidence_parts

            if count > 1:
                evidence = (
                    ", ".join(parts[:3])
                    + (f" … (+{len(parts) - 3} more)" if len(parts) > 3 else "")
                ) if parts else ""
                description = f"{f.description} (observed across {count} pages)"
            else:
                evidence = parts[0] if parts else ""
                description = f.description

            finding_metadata = {
                **f.metadata,
                "page_count_affected": count,
                "pages_affected": urls[:10],
                # Full deduplicated evidence list + count, used by the UI to
                # render dedup-aware titles ("3 cookies missing Secure flag")
                # and an expandable "show all" panel.
                "evidence_items": list(parts),
                "evidence_count": len(parts),
            }

            if evidence_map:
                captures = []
                for finding_url in urls[:5]:
                    if finding_url in evidence_map:
                        capture = evidence_map[finding_url]
                        captures.append({
                            "url": finding_url,
                            "source": capture.get("captured_from", "unknown"),
                            "response_headers": {
                                k: v for k, v in list(
                                    capture.get("response_headers", capture.get("response", {}).get("headers", {})
                                ).items())[:15]
                            },
                            "status_code": capture.get("response", {}).get("status"),
                        })
                if captures:
                    finding_metadata["evidence_captures"] = captures

            results.append(
                FindingRecord(
                    rule_id=f.rule_id,
                    title=f.title,
                    severity=f.severity,
                    url=urls[0],
                    description=description,
                    evidence=evidence,
                    recommendation=f.recommendation,
                    source=f.source,
                    status=f.status,
                    scanner=f.scanner,
                    category=f.category,
                    metadata=finding_metadata,
                    confidence=f.confidence,
                    fingerprint=f.fingerprint,
                    remediation=f.remediation,
                )
            )
        return results

    # ── Artifact builders ─────────────────────────────────────────────────

    def _build_coverage_artifact(
        self,
        seed_url: str,
        pages: list[PageRecord],
        visited: set[str],
        discovered: set[str],
        endpoints: list[str],
    ) -> ScanArtifact:
        total_discovered = len(discovered)
        total_visited = len(visited)
        skipped = max(0, total_discovered - total_visited)
        coverage_pct = round(100 * total_visited / total_discovered) if total_discovered else 100
        data: dict[str, Any] = {
            "seed_url": seed_url,
            "pages_scanned": total_visited,
            "pages_discovered": total_discovered,
            "pages_skipped": skipped,
            "coverage_percent": coverage_pct,
            "endpoints_found": len(endpoints),
            "scan_depth": self.config.scan.max_pages,
            "endpoints": endpoints[:50],
        }
        return ScanArtifact(
            scanner=self.scanner_id,
            artifact_type="coverage",
            label="scan-coverage",
            content_type="application/json",
            body=json.dumps(data, indent=2, sort_keys=True),
            metadata=data,
        )

    def _build_limitations_artifact(self, *, js_available: bool = False) -> ScanArtifact:
        limitations = [
            "No authentication or session-based testing — only publicly accessible pages are scanned.",
            "No form submission — forms are detected and analysed structurally, but never submitted.",
            "No brute-force or credential stuffing — no login attempts are made.",
            "No active exploitation — findings are based on observed headers, structure, and content only.",
        ]
        if js_available:
            limitations.append(
                "JavaScript rendering is enabled — the DOM is evaluated after client-side execution, "
                "and network requests (XHR/fetch) are intercepted for endpoint discovery."
            )
        else:
            limitations.append(
                "No JavaScript execution — client-side rendering is not evaluated (static HTML only). "
                "Install Playwright and Chromium to enable JS-rendered crawling."
            )
        limitations.extend([
            "No port scanning — only the standard HTTP/HTTPS ports are probed.",
            "No DNS analysis — domain records, MX, or SPF are not evaluated.",
            "No WAF bypass testing — requests are standard HTTP GET requests from a single IP.",
            "Crawl depth is capped — pages beyond the configured depth limit are not visited.",
        ])
        body_lines = ["SCAN LIMITATIONS", "=" * 40, ""]
        body_lines += [f"• {item}" for item in limitations]
        body_lines += [
            "",
            "These limitations are intentional. This scanner is designed for safe,",
            "non-destructive passive assessment of authorized targets only.",
        ]
        data = {"limitations": limitations}
        return ScanArtifact(
            scanner=self.scanner_id,
            artifact_type="limitations",
            label="scan-limitations",
            content_type="text/plain",
            body="\n".join(body_lines),
            metadata=data,
        )

    def _build_scan_log_artifact(self, scan_log: list[dict[str, Any]]) -> ScanArtifact:
        total_checks = len(scan_log)
        passed = sum(1 for e in scan_log if e["status"] == "ok")
        findings = sum(1 for e in scan_log if e["status"] == "finding")
        errors = sum(1 for e in scan_log if e["status"] == "error")
        skipped = sum(1 for e in scan_log if e["status"] == "skip")
        total_ms = sum(e.get("duration_ms", 0) for e in scan_log)
        data: dict[str, Any] = {
            "total_checks": total_checks,
            "passed": passed,
            "findings": findings,
            "errors": errors,
            "skipped": skipped,
            "total_duration_ms": total_ms,
            "entries": scan_log,
        }
        lines = [f"SCAN LOG — {total_checks} checks · {total_ms}ms total", ""]
        for entry in scan_log:
            status = entry["status"].upper().ljust(8)
            duration = f"{entry.get('duration_ms', 0)}ms".rjust(6)
            note = f"  # {entry['note']}" if entry.get("note") else ""
            lines.append(f"[{status}] {duration}  {entry['check']}{note}")
        return ScanArtifact(
            scanner=self.scanner_id,
            artifact_type="scan-log",
            label="scan-log",
            content_type="text/plain",
            body="\n".join(lines),
            metadata=data,
        )

    def _build_raw_data_artifact(
        self,
        all_headers: dict[str, dict[str, str]],
        endpoints: list[str],
    ) -> ScanArtifact:
        data: dict[str, Any] = {
            "endpoints": endpoints,
            "headers_by_page": all_headers,
        }
        body_parts = ["RAW SCAN DATA", "=" * 40, "", "ENDPOINTS", "-" * 20]
        for ep in endpoints:
            body_parts.append(f"  {ep}")
        body_parts += ["", "RESPONSE HEADERS BY PAGE", "-" * 20]
        for url, headers in all_headers.items():
            body_parts.append(f"\n[{url}]")
            for k, v in sorted(headers.items()):
                body_parts.append(f"  {k}: {v}")
        return ScanArtifact(
            scanner=self.scanner_id,
            artifact_type="raw-data",
            label="raw-headers-and-endpoints",
            content_type="text/plain",
            body="\n".join(body_parts),
            metadata=data,
        )

    def _build_endpoint_inventory_artifact(
        self,
        all_endpoints: list[str],
        js_api_routes: list[str],
        js_script_sources: list[str],
        js_forms: list[dict[str, object]],
        js_framework_signals: list[str],
        pages: list[PageRecord],
        js_render_result: js_renderer.JSRenderResult | None,
    ) -> ScanArtifact:
        unique_api = list(dict.fromkeys(js_api_routes))
        unique_scripts = list(dict.fromkeys(js_script_sources))
        unique_frameworks = list(dict.fromkeys(js_framework_signals))

        inventory: dict[str, Any] = {
            "static_endpoints": all_endpoints,
            "static_endpoint_count": len(all_endpoints),
            "js_api_routes": unique_api[:100],
            "js_api_route_count": len(unique_api),
            "js_script_sources": unique_scripts[:100],
            "js_script_count": len(unique_scripts),
            "js_forms": js_forms[:50],
            "js_form_count": len(js_forms),
            "js_frameworks_detected": unique_frameworks,
            "js_renderer_used": js_render_result is not None,
        }

        if js_render_result:
            inventory["js_total_network_requests"] = js_render_result.total_network_requests
            inventory["js_total_duration_ms"] = js_render_result.total_duration_ms
            inventory["js_pages_rendered"] = len(js_render_result.pages)

        body_parts = ["ENDPOINT INVENTORY", "=" * 40, ""]
        body_parts.append(f"Static endpoints: {len(all_endpoints)}")
        for ep in all_endpoints:
            body_parts.append(f"  {ep}")

        if unique_api:
            body_parts += ["", f"JS API routes discovered: {len(unique_api)}", "-" * 20]
            for api in unique_api[:50]:
                body_parts.append(f"  {api}")

        if unique_scripts:
            body_parts += ["", f"External scripts loaded: {len(unique_scripts)}", "-" * 20]
            for src in unique_scripts[:30]:
                body_parts.append(f"  {src}")

        if js_forms:
            body_parts += ["", f"Forms detected: {len(js_forms)}", "-" * 20]
            for form in js_forms[:20]:
                method = form.get("method", "get")
                action = form.get("action", "(none)")
                has_pw = " [LOGIN FORM]" if form.get("has_password") else ""
                body_parts.append(f"  {method.upper()} {action}{has_pw}")

        if unique_frameworks:
            body_parts += ["", "Frameworks detected:", "-" * 20]
            for fw in unique_frameworks:
                body_parts.append(f"  • {fw}")

        return ScanArtifact(
            scanner=self.scanner_id,
            artifact_type="endpoint-inventory",
            label="endpoint-inventory",
            content_type="text/plain",
            body="\n".join(body_parts),
            metadata=inventory,
        )

    # ── Fetch helper ──────────────────────────────────────────────────────

    def _fetch(self, url: str) -> dict[str, Any]:
        request = Request(url, headers=self._build_headers())
        try:
            with safe_urlopen(
                request,
                timeout=self.config.scan.timeout_seconds,
                context=self.ssl_context,
            ) as response:
                final_url = self._normalize_url(response.geturl())
                content_type = response.headers.get_content_type()
                raw_body = response.read(MAX_READ_BYTES)
                body = raw_body.decode("utf-8", errors="replace") if self._is_textual(content_type) else ""
                headers = {key: value for key, value in response.headers.items()}
                set_cookies = response.headers.get_all("Set-Cookie") or []
                if set_cookies:
                    headers["Set-Cookie"] = "\n".join(set_cookies)
                parser = HtmlInventoryParser()
                if "html" in content_type:
                    parser.feed(body)
                return {
                    "url": final_url,
                    "status_code": response.status,
                    "content_type": content_type,
                    "headers": headers,
                    "body": body,
                    "links": parser.links,
                    "scripts": parser.scripts,
                    "passive_resources": parser.passive_resources,
                    "resources": parser.all_resources,
                    "forms": parser.forms,
                    "title": parser.title,
                    "generator": parser.generator,
                    "framework_hints": parser.framework_hints,
                }
        except HTTPError as exc:
            body = exc.read(MAX_READ_BYTES).decode("utf-8", errors="replace")
            return {
                "url": self._normalize_url(exc.geturl() or url),
                "status_code": exc.code,
                "content_type": exc.headers.get_content_type(),
                "headers": {key: value for key, value in exc.headers.items()},
                "body": body,
                "links": set(),
                "scripts": set(),
                "passive_resources": set(),
                "resources": set(),
                "forms": [],
                "title": "",
                "generator": "",
                "framework_hints": [],
            }
        except URLError as exc:
            raise RuntimeError(f"Unable to fetch {url}: {exc.reason}") from exc
        except UnsafeTargetError as exc:
            raise RuntimeError(f"Refusing to fetch {url}: {exc}") from exc

    # ── Utilities ─────────────────────────────────────────────────────────

    @staticmethod
    def _log_check(
        scan_log: list[dict[str, Any]],
        check: str,
        status: str,
        duration_ms: int,
        note: str = "",
    ) -> None:
        entry: dict[str, Any] = {"check": check, "status": status, "duration_ms": duration_ms}
        if note:
            entry["note"] = note[:200]
        scan_log.append(entry)

    @staticmethod
    def _normalize_url(raw: str) -> str:
        url, _ = urldefrag(raw.strip())
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        netloc = host
        if parsed.port:
            netloc = f"{host}:{parsed.port}"
        path = parsed.path or "/"
        return parsed.scheme + "://" + netloc + path + (
            ("?" + parsed.query) if parsed.query else ""
        )

    @staticmethod
    def _is_textual(content_type: str) -> bool:
        return any(content_type.startswith(t) for t in TEXTUAL_TYPES)
