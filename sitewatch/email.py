"""Minimal Resend HTTP client.

Resend has a tiny REST API (`POST https://api.resend.com/emails`) that
takes a Bearer API key, so we don't pull in a third-party SDK — fewer
moving parts, no transitive deps, easier to audit. The same module is
the single place to swap providers later (SMTP, SendGrid, SES) without
touching the call sites.

Configuration is via environment variables only:

  RESEND_API_KEY        required for live sending; if missing, the send
                        function logs a warning and returns False so
                        the caller can branch (e.g. password-reset
                        requests still return 200 to avoid leaking
                        which emails are registered).
  EMAIL_FROM            verified from-address; defaults to
                        ``noreply@scanforgex.com`` because the user
                        verified the scanforgex.com domain in Resend.
  EMAIL_REPLY_TO        optional Reply-To header (e.g. support inbox).

`send_email()` is intentionally synchronous — the password-reset path
already runs inside an HTTP handler that the user is waiting on, and
Resend's API typically responds in under 200 ms. If we ever batch
notifications we can wrap this in a thread pool.
"""
from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.request

_logger = logging.getLogger(__name__)

RESEND_API_URL = "https://api.resend.com/emails"
DEFAULT_FROM = "SiteWatch <noreply@scanforgex.com>"


def _api_key() -> str:
    return (os.environ.get("RESEND_API_KEY") or "").strip()


def _from_address() -> str:
    return (os.environ.get("EMAIL_FROM") or DEFAULT_FROM).strip()


def email_enabled() -> bool:
    """True iff a Resend API key is configured.

    Used by callers that want to short-circuit cleanly (e.g. log a
    one-line warning) rather than attempt a send that will fail.
    """
    return bool(_api_key())


def send_email(
    *,
    to: str,
    subject: str,
    html: str,
    text: str | None = None,
    reply_to: str | None = None,
    headers: dict[str, str] | None = None,
    timeout_seconds: float = 10.0,
) -> bool:
    """Send a single transactional email via Resend.

    Returns True on success, False on any failure (missing key,
    network error, non-2xx response). All failures are logged but
    never raised — the caller should treat email as best-effort and
    keep its primary flow working.
    """
    api_key = _api_key()
    if not api_key:
        _logger.warning(
            "email.send_skipped reason=no_api_key to=%s subject=%r",
            to, subject,
        )
        return False

    payload: dict[str, object] = {
        "from": _from_address(),
        "to": [to],
        "subject": subject,
        "html": html,
    }
    if text:
        payload["text"] = text
    reply = (reply_to or os.environ.get("EMAIL_REPLY_TO") or "").strip()
    if reply:
        payload["reply_to"] = [reply]
    # Custom headers — used by transactional callers to set
    # Auto-Submitted, X-Entity-Ref-ID, etc. so receivers (Gmail in
    # particular) classify the message as system mail and bundle
    # repeated sends correctly. Only string values are forwarded.
    if headers:
        clean_headers = {
            str(k): str(v) for k, v in headers.items()
            if k and v is not None
        }
        if clean_headers:
            payload["headers"] = clean_headers

    req = urllib.request.Request(
        RESEND_API_URL,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            # Resend sits behind Cloudflare; the default
            # "Python-urllib/3.x" User-Agent trips bot management
            # and returns 403 / Cloudflare error 1010. Send a normal
            # client UA so the request is recognised as a legit API
            # call rather than a scraper.
            "User-Agent": "SiteWatch/1.0 (+https://scanforgex.com)",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            status = resp.status
            body = resp.read().decode("utf-8", errors="replace")
            if 200 <= status < 300:
                _logger.info(
                    "email.send_ok to=%s subject=%r status=%d",
                    to, subject, status,
                )
                return True
            _logger.warning(
                "email.send_failed to=%s subject=%r status=%d body=%s",
                to, subject, status, body[:500],
            )
            return False
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        _logger.warning(
            "email.send_http_error to=%s subject=%r status=%d body=%s",
            to, subject, exc.code, body[:500],
        )
        return False
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        _logger.warning(
            "email.send_network_error to=%s subject=%r err=%s",
            to, subject, exc,
        )
        return False
