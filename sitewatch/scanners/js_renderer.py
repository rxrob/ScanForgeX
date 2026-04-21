from __future__ import annotations

import json
import logging
import os
import shutil
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

logger = logging.getLogger("sitewatch.js_renderer")

_CHROMIUM_PATH: str | None = None


def _find_chromium() -> str | None:
    global _CHROMIUM_PATH
    if _CHROMIUM_PATH is not None:
        return _CHROMIUM_PATH or None

    env_path = os.environ.get("PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH", "").strip()
    if env_path and os.path.isfile(env_path):
        _CHROMIUM_PATH = env_path
        return _CHROMIUM_PATH

    for candidate in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        found = shutil.which(candidate)
        if found:
            _CHROMIUM_PATH = found
            return _CHROMIUM_PATH

    _CHROMIUM_PATH = ""
    return None


def is_available() -> bool:
    try:
        from playwright.sync_api import sync_playwright  # noqa: F401
    except ImportError:
        return False
    return _find_chromium() is not None


@dataclass
class NetworkRequest:
    url: str
    method: str
    resource_type: str
    headers: dict[str, str] = field(default_factory=dict)
    post_data: str | None = None


@dataclass
class NetworkResponse:
    url: str
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body_snippet: str = ""
    content_type: str = ""


@dataclass
class NetworkExchange:
    request: NetworkRequest
    response: NetworkResponse | None = None


@dataclass
class JSRenderedPage:
    url: str
    final_url: str
    title: str
    status_code: int | None
    content_type: str
    response_headers: dict[str, str] = field(default_factory=dict)
    links: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    forms: list[dict[str, Any]] = field(default_factory=list)
    api_calls: list[NetworkExchange] = field(default_factory=list)
    all_network: list[NetworkExchange] = field(default_factory=list)
    framework_signals: list[str] = field(default_factory=list)
    dom_endpoint_count: int = 0
    rendered_html_snippet: str = ""
    error: str | None = None
    duration_ms: int = 0


@dataclass
class JSRenderResult:
    pages: list[JSRenderedPage] = field(default_factory=list)
    discovered_endpoints: list[str] = field(default_factory=list)
    api_endpoints: list[str] = field(default_factory=list)
    script_sources: list[str] = field(default_factory=list)
    total_network_requests: int = 0
    total_duration_ms: int = 0
    browser_available: bool = True
    error: str | None = None


BODY_SNIPPET_MAX = 2000
MAX_NETWORK_CAPTURES = 500
API_RESOURCE_TYPES = {"xhr", "fetch"}
INTERESTING_RESOURCE_TYPES = {"xhr", "fetch", "script", "stylesheet", "document", "websocket"}


def render_pages(
    urls: list[str],
    *,
    user_agent: str = "",
    timeout_ms: int = 15000,
    wait_until: str = "networkidle",
    allowed_origin: str = "",
    extra_headers: dict[str, str] | None = None,
) -> JSRenderResult:
    if not is_available():
        return JSRenderResult(browser_available=False, error="Playwright or Chromium not available")

    from playwright.sync_api import sync_playwright, TimeoutError as PWTimeout

    chromium_path = _find_chromium()
    result = JSRenderResult()
    total_t0 = time.monotonic()

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                executable_path=chromium_path,
                args=["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"],
            )
            context = browser.new_context(
                user_agent=user_agent or None,
                ignore_https_errors=False,
                service_workers="block",
                extra_http_headers={k: v for k, v in (extra_headers or {}).items() if k and v} or None,
            )

            # Install the SSRF guard at the BROWSING-CONTEXT scope so it
            # covers every request from every page in this context — including
            # popup first-navigations and any other origin a page-scoped route
            # would miss. Per-page guards still get installed below as a
            # defense-in-depth fallback.
            from sitewatch.assets import UnsafeTargetError, assert_url_safe

            def _ctx_route_guard(route: Any, request: Any) -> None:
                try:
                    assert_url_safe(request.url)
                except UnsafeTargetError:
                    try:
                        route.abort("blockedbyclient")
                    except Exception:
                        pass
                    return
                except Exception:
                    try:
                        route.abort("failed")
                    except Exception:
                        pass
                    return
                try:
                    route.continue_()
                except Exception:
                    pass

            try:
                context.route("**/*", _ctx_route_guard)
            except Exception as exc:
                logger.warning("Failed to install context-level SSRF guard: %s", exc)
                # Fail closed — refuse to render anything if we can't gate
                # outbound requests. Wrap the close calls so a teardown
                # error can't mask the precise fail-closed signal.
                result.error = f"unsafe-target: context guard install failed: {exc}"
                result.browser_available = True
                try:
                    context.close()
                except Exception:
                    pass
                try:
                    browser.close()
                except Exception:
                    pass
                return result

            # Best-effort WebSocket guard. Playwright's `route_web_socket`
            # API only exists on newer versions; on older builds we silently
            # skip (HTTP/HTTPS subrequests are still gated by the route guard
            # above, and outbound TCP from the headless browser is the
            # primary concern). When available, this blocks `ws://`/`wss://`
            # egress to private/metadata addresses just like HTTP requests.
            ws_route_fn = getattr(context, "route_web_socket", None)
            if callable(ws_route_fn):
                def _ws_guard(ws_route: Any) -> None:
                    try:
                        target_url = getattr(ws_route, "url", "") or ""
                        try:
                            assert_url_safe(target_url)
                        except UnsafeTargetError:
                            try:
                                ws_route.close()
                            except Exception:
                                pass
                            return
                        except Exception:
                            try:
                                ws_route.close()
                            except Exception:
                                pass
                            return
                        try:
                            ws_route.connect_to_server()
                        except Exception:
                            pass
                    except Exception:
                        pass
                try:
                    ws_route_fn("**/*", _ws_guard)
                except Exception as exc:
                    logger.debug("WebSocket guard install skipped: %s", exc)

            for url in urls:
                page_result = _render_single_page(
                    context, url,
                    timeout_ms=timeout_ms,
                    wait_until=wait_until,
                    allowed_origin=allowed_origin,
                )
                result.pages.append(page_result)
                result.total_network_requests += len(page_result.all_network)

            context.close()
            browser.close()
    except Exception as exc:
        logger.warning("JS renderer error: %s", exc)
        result.error = str(exc)
        result.browser_available = True

    result.total_duration_ms = int((time.monotonic() - total_t0) * 1000)

    seen_endpoints: set[str] = set()
    seen_api: set[str] = set()
    seen_scripts: set[str] = set()

    for pg in result.pages:
        for link in pg.links:
            if link not in seen_endpoints:
                seen_endpoints.add(link)
                result.discovered_endpoints.append(link)
        for exc in pg.api_calls:
            api_url = exc.request.url.split("?")[0]
            if api_url not in seen_api:
                seen_api.add(api_url)
                result.api_endpoints.append(api_url)
        for src in pg.scripts:
            if src not in seen_scripts:
                seen_scripts.add(src)
                result.script_sources.append(src)

    return result


def _render_single_page(
    context: Any,
    url: str,
    *,
    timeout_ms: int,
    wait_until: str,
    allowed_origin: str,
) -> JSRenderedPage:
    from playwright.sync_api import TimeoutError as PWTimeout

    t0 = time.monotonic()
    page = context.new_page()
    network_log: list[NetworkExchange] = []
    api_log: list[NetworkExchange] = []
    main_response_data: dict[str, Any] = {}

    parsed_origin = urlparse(url)
    origin_host = parsed_origin.hostname or ""

    def _on_response(response: Any) -> None:
        try:
            req = response.request
            resource_type = req.resource_type
            if resource_type not in INTERESTING_RESOURCE_TYPES:
                return
            if len(network_log) >= MAX_NETWORK_CAPTURES:
                return

            req_headers = {}
            try:
                req_headers = dict(req.headers)
            except Exception:
                pass

            resp_headers = {}
            try:
                resp_headers = dict(response.headers)
            except Exception:
                pass

            body_snippet = ""
            content_type = resp_headers.get("content-type", "")
            if resource_type in API_RESOURCE_TYPES:
                try:
                    raw = response.body()
                    text = raw.decode("utf-8", errors="replace")[:BODY_SNIPPET_MAX]
                    body_snippet = text
                except Exception:
                    pass

            exchange = NetworkExchange(
                request=NetworkRequest(
                    url=req.url,
                    method=req.method,
                    resource_type=resource_type,
                    headers=_truncate_headers(req_headers),
                    post_data=_safe_post_data(req),
                ),
                response=NetworkResponse(
                    url=response.url,
                    status=response.status,
                    headers=_truncate_headers(resp_headers),
                    body_snippet=body_snippet,
                    content_type=content_type,
                ),
            )

            if len(network_log) < MAX_NETWORK_CAPTURES:
                network_log.append(exchange)
            if resource_type in API_RESOURCE_TYPES:
                api_log.append(exchange)
        except Exception:
            pass

    page.on("response", _on_response)

    rendered_page = JSRenderedPage(url=url, final_url=url, title="", status_code=None, content_type="")

    # Validate the target host before letting Playwright dial it, AND install
    # a request router so every subsequent navigation, redirect hop, and
    # JS-driven fetch is re-validated. Without the router, a public URL
    # that 30x-redirects to 169.254.169.254 (cloud metadata) or an RFC1918
    # address would still be dialed by the headless browser, bypassing the
    # urllib fetch-time guard.
    from sitewatch.assets import UnsafeTargetError, assert_url_safe
    try:
        assert_url_safe(url)
    except UnsafeTargetError as exc:
        rendered_page.status_code = -1
        rendered_page.error = f"unsafe-target: {exc}"
        try:
            page.close()
        except Exception:
            pass
        return rendered_page

    blocked_targets: list[str] = []

    def _route_guard(route: Any, request: Any) -> None:
        try:
            assert_url_safe(request.url)
        except UnsafeTargetError as exc:
            if len(blocked_targets) < 10:
                blocked_targets.append(f"{request.url} ({exc})")
            try:
                route.abort("blockedbyclient")
            except Exception:
                pass
            return
        except Exception:
            # Validation should never crash the scan; fall through to the
            # request being aborted defensively if anything is malformed.
            try:
                route.abort("failed")
            except Exception:
                pass
            return
        try:
            route.continue_()
        except Exception:
            pass

    try:
        page.route("**/*", _route_guard)
    except Exception:
        # If routing can't be installed for any reason, fail closed: the
        # initial preflight already passed but we lose redirect/in-page
        # protection, so refuse the render rather than dial blind.
        rendered_page.status_code = -1
        rendered_page.error = "unsafe-target: could not install request guard"
        try:
            page.close()
        except Exception:
            pass
        return rendered_page

    try:
        response = page.goto(url, wait_until=wait_until, timeout=timeout_ms)
        if response:
            rendered_page.final_url = response.url
            rendered_page.status_code = response.status
            try:
                rendered_page.response_headers = dict(response.headers)
            except Exception:
                pass
            rendered_page.content_type = rendered_page.response_headers.get("content-type", "")

        rendered_page.title = page.title() or ""

        rendered_page.links = _extract_links(page, origin_host, allowed_origin)
        rendered_page.scripts = _extract_scripts(page)
        rendered_page.forms = _extract_forms(page)
        rendered_page.framework_signals = _detect_frameworks(page)
        rendered_page.dom_endpoint_count = len(rendered_page.links)

        try:
            snippet = page.content()[:BODY_SNIPPET_MAX]
            rendered_page.rendered_html_snippet = snippet
        except Exception:
            pass

    except PWTimeout:
        rendered_page.error = f"Page load timed out after {timeout_ms}ms"
        logger.warning("JS render timeout for %s", url)
    except Exception as exc:
        rendered_page.error = str(exc)
        logger.warning("JS render error for %s: %s", url, exc)

    rendered_page.all_network = network_log
    rendered_page.api_calls = api_log
    rendered_page.duration_ms = int((time.monotonic() - t0) * 1000)

    try:
        page.close()
    except Exception:
        pass
    return rendered_page


def _extract_links(page: Any, origin_host: str, allowed_origin: str) -> list[str]:
    try:
        raw_links = page.eval_on_selector_all(
            "a[href], area[href]",
            """els => els.map(e => e.href).filter(h => h && h.startsWith('http'))"""
        )
        seen: set[str] = set()
        result: list[str] = []
        for link in raw_links:
            link = str(link).split("#")[0]
            if not link or link in seen:
                continue
            parsed = urlparse(link)
            host = parsed.hostname or ""
            if host == origin_host or (allowed_origin and host.endswith(f".{allowed_origin}")):
                seen.add(link)
                result.append(link)
        return result[:500]
    except Exception:
        return []


def _extract_scripts(page: Any) -> list[str]:
    try:
        return page.eval_on_selector_all(
            "script[src]",
            "els => els.map(e => e.src).filter(s => s && s.startsWith('http'))"
        )[:200]
    except Exception:
        return []


def _extract_forms(page: Any) -> list[dict[str, Any]]:
    try:
        return page.evaluate("""() => {
            return Array.from(document.querySelectorAll('form')).slice(0, 50).map(form => ({
                method: (form.method || 'get').toLowerCase(),
                action: form.action || '',
                has_password: !!form.querySelector('input[type=password]'),
                input_count: form.querySelectorAll('input, select, textarea').length,
                inputs: Array.from(form.querySelectorAll('input')).slice(0, 20).map(i => ({
                    type: (i.type || 'text').toLowerCase(),
                    name: i.name || '',
                })),
            }));
        }""")
    except Exception:
        return []


def _detect_frameworks(page: Any) -> list[str]:
    try:
        return page.evaluate("""() => {
            const signals = [];
            if (document.querySelector('[data-reactroot], [data-react-helmet], #__next'))
                signals.push('React');
            if (document.querySelector('[ng-version], [_nghost], [_ngcontent]'))
                signals.push('Angular');
            if (document.querySelector('[data-v-], #__nuxt, #__vue'))
                signals.push('Vue');
            if (document.querySelector('[data-svelte-h], .s-')
                || document.querySelector('script[type="svelte"]'))
                signals.push('Svelte');
            if (window.__NEXT_DATA__) signals.push('Next.js');
            if (window.__NUXT__) signals.push('Nuxt');
            if (window.__remixContext) signals.push('Remix');
            if (document.querySelector('script[src*="gatsby"]')) signals.push('Gatsby');
            if (window.jQuery || window.$?.fn?.jquery) signals.push('jQuery');
            return signals;
        }""")
    except Exception:
        return []


def _truncate_headers(headers: dict[str, str], max_val: int = 500) -> dict[str, str]:
    return {k: v[:max_val] for k, v in list(headers.items())[:30]}


def _safe_post_data(req: Any) -> str | None:
    try:
        data = req.post_data
        if data:
            return str(data)[:BODY_SNIPPET_MAX]
    except Exception:
        pass
    return None


def exchange_to_dict(exc: NetworkExchange) -> dict[str, Any]:
    d: dict[str, Any] = {
        "request": {
            "url": exc.request.url,
            "method": exc.request.method,
            "resource_type": exc.request.resource_type,
        },
    }
    if exc.request.headers:
        d["request"]["headers"] = exc.request.headers
    if exc.request.post_data:
        d["request"]["post_data"] = exc.request.post_data
    if exc.response:
        d["response"] = {
            "url": exc.response.url,
            "status": exc.response.status,
            "content_type": exc.response.content_type,
        }
        if exc.response.headers:
            d["response"]["headers"] = exc.response.headers
        if exc.response.body_snippet:
            d["response"]["body_snippet"] = exc.response.body_snippet
    return d
