from __future__ import annotations

import json
import re
import ssl
from collections import deque
from html import unescape
from html.parser import HTMLParser
from typing import Any, Iterable
from urllib.error import HTTPError, URLError
from urllib.parse import urldefrag, urljoin, urlparse, urlunparse
from urllib.request import Request, urlopen

from sitewatch.config import AppConfig
from sitewatch.scanners.base import Scanner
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


class HtmlInventoryParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: set[str] = set()
        self.resources: set[str] = set()
        self.title_parts: list[str] = []
        self._capturing_title = False
        self.forms: list[dict[str, object]] = []
        self._current_form: dict[str, object] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if tag == "a" and attr_map.get("href"):
            self.links.add(attr_map["href"])
        if tag in {"script", "img"} and attr_map.get("src"):
            self.resources.add(attr_map["src"])
        if tag == "link" and attr_map.get("href"):
            self.resources.add(attr_map["href"])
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


class PassiveScanner(Scanner):
    scanner_id = "builtin-passive"
    display_name = "Built-in Passive"
    description = "Passive crawler checks transport, headers, cookies, forms, and a few exposure patterns."
    safe_by_default = True

    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self.ssl_context = ssl.create_default_context()

    def is_available(self) -> bool:
        return True

    def path_hint(self) -> str:
        return "builtin"

    def resolved_path(self) -> str:
        return "builtin"

    def mode_descriptions(self) -> dict[str, str]:
        return {
            "quick": "Passive crawl of the target with built-in header, form, and content checks.",
        }

    def max_runtime_seconds(self, mode: str = "quick") -> int:
        return self.config.scan.passive_max_runtime_seconds

    def run(self, asset: dict[str, Any], mode: str = "quick") -> ScanResult:
        try:
            return self.scan(str(asset["base_url"]), mode=mode)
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

    def scan(self, base_url: str, mode: str = "quick") -> ScanResult:
        normalized_base = self._normalize_url(base_url)
        base_parts = urlparse(normalized_base)
        origin = (base_parts.scheme, base_parts.netloc)

        pages: list[PageRecord] = []
        findings: list[FindingRecord] = []
        seen_fingerprints: set[str] = set()
        to_visit: deque[str] = deque([normalized_base])
        visited: set[str] = set()

        if base_parts.scheme != "https":
            self._add_finding(
                findings,
                seen_fingerprints,
                FindingRecord(
                    rule_id="transport.insecure_http",
                    title="Asset uses HTTP",
                    severity="high",
                    url=normalized_base,
                    description="The target is being assessed over cleartext HTTP, which exposes credentials and session data to interception.",
                    evidence=normalized_base,
                    recommendation="Serve the application over HTTPS and redirect all cleartext requests to the secure origin.",
                    scanner=self.scanner_id,
                    category="transport",
                ),
            )

        while to_visit and len(visited) < self.config.scan.max_pages:
            current_url = to_visit.popleft()
            if current_url in visited:
                continue
            visited.add(current_url)

            response = self._fetch(current_url)
            pages.append(
                PageRecord(
                    url=response["url"],
                    status_code=response["status_code"],
                    content_type=response["content_type"],
                    title=response["title"],
                    headers=response["headers"],
                )
            )

            self._analyze_headers(response, findings, seen_fingerprints)
            self._analyze_html(response, findings, seen_fingerprints)

            for link in response["links"]:
                candidate = self._normalize_url(urljoin(response["url"], link))
                parsed = urlparse(candidate)
                if (parsed.scheme, parsed.netloc) == origin and candidate not in visited:
                    to_visit.append(candidate)

        self._check_security_txt(normalized_base, findings, seen_fingerprints)
        summary = {
            "seed_url": normalized_base,
            "page_count": len(pages),
            "finding_count": len(findings),
            "urls": [page.url for page in pages],
        }
        return normalize_scan_result(
            ScanResult(
                scanner=self.scanner_id,
                mode=mode,
                pages=pages,
                findings=findings,
                artifacts=[
                    ScanArtifact(
                        scanner=self.scanner_id,
                        artifact_type="summary",
                        label="passive-summary",
                        content_type="application/json",
                        body=json.dumps(summary, indent=2, sort_keys=True),
                        metadata=summary,
                    )
                ],
            ),
            scanner=self.scanner_id,
            mode=mode,
        )

    def _fetch(self, url: str) -> dict[str, object]:
        request = Request(url, headers={"User-Agent": self.config.scan.user_agent})

        try:
            with urlopen(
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
                    "resources": parser.resources,
                    "forms": parser.forms,
                    "title": parser.title,
                }
        except HTTPError as exc:
            body = exc.read(MAX_READ_BYTES).decode("utf-8", errors="replace")
            return {
                "url": self._normalize_url(exc.geturl()),
                "status_code": exc.code,
                "content_type": exc.headers.get_content_type(),
                "headers": {key: value for key, value in exc.headers.items()},
                "body": body,
                "links": set(),
                "resources": set(),
                "forms": [],
                "title": "",
            }
        except URLError as exc:
            raise RuntimeError(f"Unable to fetch {url}: {exc.reason}") from exc

    def _analyze_headers(
        self,
        response: dict[str, object],
        findings: list[FindingRecord],
        seen: set[str],
    ) -> None:
        url = str(response["url"])
        headers = {key.lower(): value for key, value in dict(response["headers"]).items()}
        is_https = urlparse(url).scheme == "https"

        if is_https and "strict-transport-security" not in headers:
            self._add_finding(
                findings,
                seen,
                FindingRecord(
                    rule_id="header.missing_hsts",
                    title="Missing HSTS header",
                    severity="medium",
                    url=url,
                    description="HTTPS responses should advertise HTTP Strict Transport Security to reduce downgrade and cookie-stripping risk.",
                    evidence="Strict-Transport-Security header was not present.",
                    recommendation="Add a Strict-Transport-Security header with a long max-age and includeSubDomains once the site is fully HTTPS.",
                    scanner=self.scanner_id,
                    category="headers",
                ),
            )

        missing_headers = [
            (
                "content-security-policy",
                "header.missing_csp",
                "Missing Content-Security-Policy",
                "medium",
                "Define a Content-Security-Policy that restricts script, style, frame, and connect sources.",
            ),
            (
                "x-frame-options",
                "header.missing_xfo",
                "Missing X-Frame-Options",
                "low",
                "Return X-Frame-Options or use a CSP frame-ancestors directive to defend against clickjacking.",
            ),
            (
                "x-content-type-options",
                "header.missing_xcto",
                "Missing X-Content-Type-Options",
                "low",
                "Return X-Content-Type-Options: nosniff for responses that contain executable content types.",
            ),
            (
                "referrer-policy",
                "header.missing_referrer_policy",
                "Missing Referrer-Policy",
                "low",
                "Set a Referrer-Policy such as strict-origin-when-cross-origin to reduce cross-site disclosure.",
            ),
        ]
        for header_name, rule_id, title, severity, recommendation in missing_headers:
            if header_name not in headers:
                self._add_finding(
                    findings,
                    seen,
                    FindingRecord(
                        rule_id=rule_id,
                        title=title,
                        severity=severity,
                        url=url,
                        description=f"{title} was identified on a crawled response.",
                        evidence=f"{header_name} header was not present.",
                        recommendation=recommendation,
                        scanner=self.scanner_id,
                        category="headers",
                    ),
                )

        if "server" in headers:
            self._add_finding(
                findings,
                seen,
                FindingRecord(
                    rule_id="info.server_banner",
                    title="Server banner disclosed",
                    severity="info",
                    url=url,
                    description="Server version banners can help attackers fingerprint the platform and narrow exploit choices.",
                    evidence=headers["server"],
                    recommendation="Suppress or generalize the Server header where practical.",
                    scanner=self.scanner_id,
                    category="fingerprinting",
                ),
            )

        if "x-powered-by" in headers:
            self._add_finding(
                findings,
                seen,
                FindingRecord(
                    rule_id="info.powered_by_banner",
                    title="Technology stack banner disclosed",
                    severity="info",
                    url=url,
                    description="The X-Powered-By header leaks implementation details that are rarely needed by clients.",
                    evidence=headers["x-powered-by"],
                    recommendation="Remove the X-Powered-By header or replace it with a neutral value.",
                    scanner=self.scanner_id,
                    category="fingerprinting",
                ),
            )

        raw_set_cookie = headers.get("set-cookie", "")
        for cookie_line in raw_set_cookie.splitlines():
            normalized = cookie_line.lower()
            cookie_name = cookie_line.split("=", 1)[0].strip()
            if is_https and "secure" not in normalized:
                self._add_finding(
                    findings,
                    seen,
                    FindingRecord(
                        rule_id="cookie.missing_secure",
                        title="Cookie missing Secure flag",
                        severity="medium",
                        url=url,
                        description="Cookies sent over HTTPS should use the Secure flag to prevent accidental cleartext transmission.",
                        evidence=cookie_name,
                        recommendation="Set the Secure attribute on sensitive cookies and avoid issuing them over HTTP.",
                        scanner=self.scanner_id,
                        category="cookies",
                    ),
                )
            if "httponly" not in normalized:
                self._add_finding(
                    findings,
                    seen,
                    FindingRecord(
                        rule_id="cookie.missing_httponly",
                        title="Cookie missing HttpOnly flag",
                        severity="medium",
                        url=url,
                        description="HttpOnly reduces the risk of session theft via client-side script access.",
                        evidence=cookie_name,
                        recommendation="Set the HttpOnly flag on session and authentication cookies.",
                        scanner=self.scanner_id,
                        category="cookies",
                    ),
                )
            if "samesite" not in normalized:
                self._add_finding(
                    findings,
                    seen,
                    FindingRecord(
                        rule_id="cookie.missing_samesite",
                        title="Cookie missing SameSite attribute",
                        severity="low",
                        url=url,
                        description="SameSite helps constrain cookies during cross-site requests and can reduce CSRF exposure.",
                        evidence=cookie_name,
                        recommendation="Set SameSite=Lax or SameSite=Strict for cookies that do not require third-party use.",
                        scanner=self.scanner_id,
                        category="cookies",
                    ),
                )

    def _analyze_html(
        self,
        response: dict[str, object],
        findings: list[FindingRecord],
        seen: set[str],
    ) -> None:
        url = str(response["url"])
        body = str(response["body"])
        title = str(response["title"])
        forms = list(response["forms"])
        resources = {str(item) for item in response["resources"]}

        if title.lower().startswith("index of /"):
            self._add_finding(
                findings,
                seen,
                FindingRecord(
                    rule_id="content.directory_listing",
                    title="Potential directory listing",
                    severity="medium",
                    url=url,
                    description="A page title that begins with 'Index of /' is a common directory listing signature.",
                    evidence=title,
                    recommendation="Disable auto-indexing and provide an explicit application response for directory paths.",
                    scanner=self.scanner_id,
                    category="content-exposure",
                ),
            )

        if urlparse(url).scheme == "https":
            insecure_references = [
                resource for resource in resources if resource.strip().startswith("http://")
            ]
            if insecure_references:
                self._add_finding(
                    findings,
                    seen,
                    FindingRecord(
                        rule_id="content.mixed_content",
                        title="Mixed content reference detected",
                        severity="medium",
                        url=url,
                        description="The HTML references insecure HTTP resources while the page itself is served over HTTPS.",
                        evidence=", ".join(sorted(insecure_references)[:5]),
                        recommendation="Serve referenced assets over HTTPS or remove them from the page.",
                        scanner=self.scanner_id,
                        category="content-exposure",
                    ),
                )

        for form in forms:
            action = str(form["action"] or "")
            method = str(form["method"] or "get").lower()
            has_password = bool(form["has_password"])
            if not has_password:
                continue

            resolved_action = self._normalize_url(urljoin(url, action)) if action else url
            if urlparse(url).scheme != "https" or urlparse(resolved_action).scheme != "https":
                self._add_finding(
                    findings,
                    seen,
                    FindingRecord(
                        rule_id="form.password_over_http",
                        title="Password form submits over HTTP",
                        severity="high",
                        url=url,
                        description="A form containing a password field appears to be delivered or submitted over HTTP.",
                        evidence=resolved_action,
                        recommendation="Serve login forms over HTTPS and ensure their action targets also use HTTPS.",
                        scanner=self.scanner_id,
                        category="forms",
                    ),
                )

            if method == "get":
                self._add_finding(
                    findings,
                    seen,
                    FindingRecord(
                        rule_id="form.password_get_method",
                        title="Password form uses GET",
                        severity="high",
                        url=url,
                        description="Submitting passwords with GET can expose credentials in logs, browser history, and intermediary devices.",
                        evidence=resolved_action,
                        recommendation="Change password-bearing forms to POST and ensure credentials are handled only over HTTPS.",
                        scanner=self.scanner_id,
                        category="forms",
                    ),
                )

        if re.search(r"http://[^\"'\s>]+", body, re.IGNORECASE) and urlparse(url).scheme == "https":
            self._add_finding(
                findings,
                seen,
                FindingRecord(
                    rule_id="content.http_reference",
                    title="HTTP reference found in HTML body",
                    severity="low",
                    url=url,
                    description="The response body contains at least one cleartext HTTP reference.",
                    evidence="Literal http:// reference present in HTML.",
                    recommendation="Review embedded content and replace cleartext references with HTTPS equivalents.",
                    scanner=self.scanner_id,
                    category="content-exposure",
                ),
            )

    def _check_security_txt(
        self,
        base_url: str,
        findings: list[FindingRecord],
        seen: set[str],
    ) -> None:
        base_parts = urlparse(base_url)
        target = urlunparse((base_parts.scheme, base_parts.netloc, "/.well-known/security.txt", "", "", ""))

        try:
            response = self._fetch(target)
        except RuntimeError:
            return

        if int(response["status_code"] or 0) >= 400:
            self._add_finding(
                findings,
                seen,
                FindingRecord(
                    rule_id="metadata.missing_security_txt",
                    title="security.txt not found",
                    severity="low",
                    url=target,
                    description="Publishing a security.txt file makes it easier for external researchers to disclose issues responsibly.",
                    evidence=f"HTTP {response['status_code']}",
                    recommendation="Publish /.well-known/security.txt with a monitored contact channel and disclosure preferences.",
                    scanner=self.scanner_id,
                    category="metadata",
                ),
            )

    @staticmethod
    def _add_finding(
        findings: list[FindingRecord],
        seen: set[str],
        finding: FindingRecord,
    ) -> None:
        if not finding.confidence:
            finding.confidence = "high" if finding.severity in {"critical", "high"} else "medium"
        if not finding.remediation:
            finding.remediation = finding.recommendation
        fingerprint = finding_fingerprint(
            scanner=finding.scanner or "builtin-passive",
            rule_id=finding.rule_id,
            url=finding.url,
            title=finding.title,
            category=finding.category,
            metadata=finding.metadata,
        )
        finding.fingerprint = fingerprint
        if fingerprint in seen:
            return
        seen.add(fingerprint)
        findings.append(finding)

    @staticmethod
    def _is_textual(content_type: str) -> bool:
        return any(content_type.startswith(prefix) for prefix in TEXTUAL_TYPES)

    @staticmethod
    def _normalize_url(url: str) -> str:
        stripped, _fragment = urldefrag(url.strip())
        parts = urlparse(stripped)
        path = parts.path or "/"
        return urlunparse(
            (
                parts.scheme.lower(),
                parts.netloc.lower(),
                path,
                "",
                parts.query,
                "",
            )
        )
