"""Alert delivery engine — sends notifications to Slack, Teams, and generic webhooks."""

from __future__ import annotations

import ipaddress
import json
import logging
import socket
import sqlite3
import threading
import urllib.request
import urllib.error
from datetime import datetime, timedelta, timezone
from typing import Any, TYPE_CHECKING
from urllib.parse import urlparse

if TYPE_CHECKING:
    from sitewatch.db import Database

logger = logging.getLogger("sitewatch.notifier")

SEVERITY_EMOJI = {
    "critical": "\U0001f6a8",
    "high": "\u26a0\ufe0f",
    "medium": "\U0001f7e1",
    "low": "\U0001f535",
    "info": "\u2139\ufe0f",
}

MAX_RETRIES = 3
RETRY_DELAYS_MINUTES = [1, 5, 15]


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_safe_url(url: str) -> tuple[bool, str]:
    try:
        parsed = urlparse(url)
    except Exception:
        return False, "Invalid URL"

    if parsed.scheme != "https":
        return False, "URL must use HTTPS"

    hostname = parsed.hostname
    if not hostname:
        return False, "No hostname in URL"

    try:
        addrs = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror:
        return False, f"Cannot resolve hostname: {hostname}"

    for _, _, _, _, sockaddr in addrs:
        ip_str = sockaddr[0]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return False, f"Blocked: {hostname} resolves to private/reserved address {ip_str}"

    return True, ""


def _parse_metadata(alert: dict[str, Any]) -> dict[str, Any]:
    try:
        raw = alert.get("metadata_json") or "{}"
        return json.loads(raw) if isinstance(raw, str) else (raw or {})
    except Exception:
        return {}


def _build_action_links(alert: dict[str, Any], metadata: dict[str, Any]) -> list[str]:
    import os
    base_url = os.environ.get("REPLIT_DEV_DOMAIN", "")
    if base_url and not base_url.startswith("http"):
        base_url = f"https://{base_url}"
    links = []
    alert_type = alert.get("alert_type", "")
    finding_id = metadata.get("finding_id")
    scan_id = alert.get("scan_id")

    if finding_id and base_url:
        links.append(f"<{base_url}/#finding:{finding_id}|Review finding>")
    if scan_id and base_url:
        links.append(f"<{base_url}/#scan:{scan_id}|View scan>")
    if alert_type in ("stale_critical", "stale_high") and finding_id and base_url:
        links.append(f"<{base_url}/#finding:{finding_id}|Assign finding>")
    if alert_type == "finding_fixed" and finding_id and base_url:
        links.append(f"<{base_url}/#finding:{finding_id}|Verify fix>")
    ticket_url = metadata.get("ticket_url", "")
    if ticket_url:
        links.append(f"<{ticket_url}|Open ticket>")
    return links


def _build_context_fields(alert: dict[str, Any], metadata: dict[str, Any]) -> list[str]:
    fields = []
    assignee = metadata.get("assignee_name") or metadata.get("assignee", "")
    if assignee:
        fields.append(f"*Owner:* {assignee}")
    assignee_email = metadata.get("assignee_email", "")
    if assignee_email and not assignee:
        fields.append(f"*Owner:* {assignee_email}")
    actor = metadata.get("actor_name", "")
    if actor:
        fields.append(f"*Changed by:* {actor}")
    status = metadata.get("remediation_status") or metadata.get("new_status", "")
    if status:
        fields.append(f"*Status:* {status}")
    stale = metadata.get("is_stale")
    if stale:
        days = metadata.get("stale_days", 0)
        fields.append(f"*Stale:* {days} days overdue")
    asset = metadata.get("asset_name") or metadata.get("asset_url", "")
    if asset:
        fields.append(f"*Asset:* {asset}")
    ticket_key = metadata.get("ticket_key", "")
    if ticket_key:
        fields.append(f"*Ticket:* {ticket_key}")
    return fields


def _format_slack_payload(alert: dict[str, Any]) -> dict[str, Any]:
    emoji = SEVERITY_EMOJI.get(alert.get("severity", "info"), "\u2139\ufe0f")
    sev = (alert.get("severity") or "info").upper()
    title = alert.get("title", "SiteWatch Alert")
    message = alert.get("message", "")
    alert_type = (alert.get("alert_type") or "").replace("_", " ").title()
    metadata = _parse_metadata(alert)

    blocks = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": f"{emoji} SiteWatch: {title}", "emoji": True},
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Severity:* {sev}"},
                {"type": "mrkdwn", "text": f"*Type:* {alert_type}"},
            ],
        },
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": message},
        },
    ]

    ctx_fields = _build_context_fields(alert, metadata)
    if ctx_fields:
        blocks.append({
            "type": "section",
            "fields": [{"type": "mrkdwn", "text": f} for f in ctx_fields[:10]],
        })

    finding_titles = metadata.get("finding_titles", [])
    if finding_titles:
        items = "\n".join(f"\u2022 {t}" for t in finding_titles[:5])
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn", "text": f"*Top findings:*\n{items}"},
        })

    action_links = _build_action_links(alert, metadata)
    if action_links:
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn", "text": " | ".join(action_links)},
        })

    return {"blocks": blocks, "text": f"{emoji} {title}"}


def _format_teams_payload(alert: dict[str, Any]) -> dict[str, Any]:
    emoji = SEVERITY_EMOJI.get(alert.get("severity", "info"), "\u2139\ufe0f")
    sev = (alert.get("severity") or "info").upper()
    title = alert.get("title", "SiteWatch Alert")
    message = alert.get("message", "")
    alert_type = (alert.get("alert_type") or "").replace("_", " ").title()
    metadata = _parse_metadata(alert)

    color = {
        "critical": "FF0000",
        "high": "FF6600",
        "medium": "FFAA00",
        "low": "3366FF",
        "info": "888888",
    }.get(alert.get("severity", "info"), "888888")

    facts = [
        {"name": "Severity", "value": sev},
        {"name": "Type", "value": alert_type},
    ]
    ctx_fields = _build_context_fields(alert, metadata)
    for f in ctx_fields:
        clean = f.replace("*", "")
        parts = clean.split(":", 1)
        if len(parts) == 2:
            facts.append({"name": parts[0].strip(), "value": parts[1].strip()})

    import os
    base_url = os.environ.get("REPLIT_DEV_DOMAIN", "")
    if base_url and not base_url.startswith("http"):
        base_url = f"https://{base_url}"
    actions = []
    finding_id = metadata.get("finding_id")
    if finding_id and base_url:
        actions.append({"@type": "OpenUri", "name": "Review Finding", "targets": [{"os": "default", "uri": f"{base_url}/#finding:{finding_id}"}]})
    scan_id = alert.get("scan_id")
    if scan_id and base_url:
        actions.append({"@type": "OpenUri", "name": "View Scan", "targets": [{"os": "default", "uri": f"{base_url}/#scan:{scan_id}"}]})
    ticket_url = metadata.get("ticket_url", "")
    if ticket_url:
        actions.append({"@type": "OpenUri", "name": "Open Ticket", "targets": [{"os": "default", "uri": ticket_url}]})

    card: dict[str, Any] = {
        "@type": "MessageCard",
        "@context": "http://schema.org/extensions",
        "themeColor": color,
        "summary": f"{emoji} SiteWatch: {title}",
        "sections": [
            {
                "activityTitle": f"{emoji} SiteWatch: {title}",
                "facts": facts,
                "text": message,
                "markdown": True,
            }
        ],
    }
    if actions:
        card["potentialAction"] = actions
    return card


def _format_webhook_payload(alert: dict[str, Any]) -> dict[str, Any]:
    metadata = _parse_metadata(alert)
    import os
    base_url = os.environ.get("REPLIT_DEV_DOMAIN", "")
    if base_url and not base_url.startswith("http"):
        base_url = f"https://{base_url}"

    finding_id = metadata.get("finding_id")
    actions = {}
    if finding_id and base_url:
        actions["review_finding"] = f"{base_url}/#finding:{finding_id}"
    scan_id = alert.get("scan_id")
    if scan_id and base_url:
        actions["view_scan"] = f"{base_url}/#scan:{scan_id}"
    ticket_url = metadata.get("ticket_url", "")
    if ticket_url:
        actions["open_ticket"] = ticket_url

    return {
        "event": "sitewatch.alert",
        "alert_id": alert.get("id"),
        "alert_type": alert.get("alert_type"),
        "severity": alert.get("severity"),
        "title": alert.get("title"),
        "message": alert.get("message"),
        "scan_id": alert.get("scan_id"),
        "asset_id": alert.get("asset_id"),
        "metadata": metadata,
        "actions": actions,
        "context": {
            "assignee": metadata.get("assignee_name", ""),
            "status": metadata.get("remediation_status") or metadata.get("new_status", ""),
            "is_stale": metadata.get("is_stale", False),
            "stale_days": metadata.get("stale_days", 0),
            "ticket_key": metadata.get("ticket_key", ""),
        },
        "created_at": alert.get("created_at"),
    }


def _send_http(url: str, payload: dict[str, Any], headers: dict[str, str] | None = None, timeout: int = 10) -> tuple[int, str]:
    data = json.dumps(payload).encode("utf-8")
    hdrs = {"Content-Type": "application/json", "User-Agent": "SiteWatch/1.0"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")[:2000]
            return resp.status, body
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", errors="replace")[:2000]
        except Exception:
            pass
        return e.code, body
    except urllib.error.URLError as e:
        return 0, str(e.reason)[:2000]
    except Exception as e:
        return 0, str(e)[:2000]


def deliver_to_channel(
    db: "Database",
    alert: dict[str, Any],
    channel: dict[str, Any],
    attempt: int = 1,
    existing_log_id: int | None = None,
) -> bool:
    alert_id = int(alert["id"])
    channel_id = int(channel["id"])
    ch_type = channel.get("channel_type") or channel.get("ch_type", "")
    config = channel.get("config", {})

    if ch_type == "slack":
        url = config.get("webhook_url", "")
        payload = _format_slack_payload(alert)
    elif ch_type == "teams":
        url = config.get("webhook_url", "")
        payload = _format_teams_payload(alert)
    elif ch_type == "webhook":
        url = config.get("url", "")
        payload = _format_webhook_payload(alert)
    else:
        if existing_log_id:
            db.update_delivery_log(existing_log_id, "failed", response_body=f"Unknown channel type: {ch_type}", attempt_number=attempt)
        else:
            db.log_delivery(alert_id, channel_id, ch_type, "failed", response_body=f"Unknown channel type: {ch_type}", attempt_number=attempt)
        return False

    if not url:
        if existing_log_id:
            db.update_delivery_log(existing_log_id, "failed", response_body="No URL configured", attempt_number=attempt)
        else:
            db.log_delivery(alert_id, channel_id, ch_type, "failed", response_body="No URL configured", attempt_number=attempt)
        return False

    safe, reason = _is_safe_url(url)
    if not safe:
        msg = f"URL blocked: {reason}"
        if existing_log_id:
            db.update_delivery_log(existing_log_id, "failed", response_body=msg, attempt_number=attempt)
        else:
            db.log_delivery(alert_id, channel_id, ch_type, "failed", response_body=msg, attempt_number=attempt)
        return False

    extra_hdrs = config.get("headers") if ch_type == "webhook" else None
    status_code, body = _send_http(url, payload, headers=extra_hdrs)

    success = 200 <= status_code < 300
    if success:
        if existing_log_id:
            db.update_delivery_log(existing_log_id, "sent", response_code=status_code, response_body=body, attempt_number=attempt)
        else:
            db.log_delivery(alert_id, channel_id, ch_type, "sent", response_code=status_code, response_body=body, attempt_number=attempt)
        logger.info("alert %d delivered to channel %d (%s) status=%d", alert_id, channel_id, ch_type, status_code)
        return True

    if attempt < MAX_RETRIES:
        delay = RETRY_DELAYS_MINUTES[min(attempt - 1, len(RETRY_DELAYS_MINUTES) - 1)]
        next_retry = (datetime.now(timezone.utc) + timedelta(minutes=delay)).strftime("%Y-%m-%dT%H:%M:%SZ")
        if existing_log_id:
            db.update_delivery_log(existing_log_id, "retrying", response_code=status_code, response_body=body, attempt_number=attempt, next_retry_at=next_retry)
        else:
            db.log_delivery(alert_id, channel_id, ch_type, "retrying", response_code=status_code, response_body=body, attempt_number=attempt, next_retry_at=next_retry)
        logger.warning("[NOTIFY_RETRY] alert %d delivery to channel %d failed (attempt %d), retry at %s", alert_id, channel_id, attempt, next_retry)
    else:
        if existing_log_id:
            db.update_delivery_log(existing_log_id, "failed", response_code=status_code, response_body=body, attempt_number=attempt)
        else:
            db.log_delivery(alert_id, channel_id, ch_type, "failed", response_code=status_code, response_body=body, attempt_number=attempt)
        logger.error("[NOTIFY_FAILED] alert %d delivery to channel %d permanently failed after %d attempts", alert_id, channel_id, attempt)

    return False


def dispatch_alert(db: "Database", alert_id: int) -> list[int]:
    # Defensive teardown guard. dispatch_alert is normally invoked from
    # a daemon background thread (see dispatch_alert_async) which can
    # outlive the request that triggered it. During unit tests the
    # owning TemporaryDirectory may unlink the SQLite file before the
    # thread fires, producing a noisy `sqlite3.OperationalError: unable
    # to open database file` (or `database is locked` on Windows). Treat
    # any sqlite-side failure as "the DB is gone, nothing to dispatch"
    # and return cleanly rather than letting an unhandled exception
    # bubble out of the daemon thread and pollute test output.
    try:
        with db._connect() as conn:
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    except sqlite3.Error as exc:
        logger.warning(
            "[NOTIFY_SKIPPED] alert %d dispatch skipped — database unavailable (%s)",
            alert_id,
            exc.__class__.__name__,
        )
        return []
    if not row:
        return []

    alert = dict(row)
    alert_type = alert.get("alert_type", "")
    severity = alert.get("severity", "info")

    try:
        channels = db.match_channels_for_alert(alert_type, severity)
    except sqlite3.Error as exc:
        logger.warning(
            "[NOTIFY_SKIPPED] alert %d channel match skipped — database unavailable (%s)",
            alert_id,
            exc.__class__.__name__,
        )
        return []
    if not channels:
        return []

    delivered_ids: list[int] = []
    for ch in channels:
        try:
            success = deliver_to_channel(db, alert, ch)
        except sqlite3.Error as exc:
            logger.warning(
                "[NOTIFY_SKIPPED] alert %d delivery to channel %s aborted — database unavailable (%s)",
                alert_id,
                ch.get("id"),
                exc.__class__.__name__,
            )
            break
        if success:
            delivered_ids.append(int(ch["id"]))

    return delivered_ids


def dispatch_alert_async(db: "Database", alert_id: int) -> None:
    t = threading.Thread(target=dispatch_alert, args=(db, alert_id), daemon=True, name=f"notify-alert-{alert_id}")
    t.start()


def retry_failed_deliveries(db: "Database") -> int:
    pending = db.get_pending_retries()
    if not pending:
        return 0

    retried = 0
    for entry in pending:
        log_id = entry["id"]
        alert_id = entry["alert_id"]
        channel_id = entry["channel_id"]
        attempt = entry.get("attempt_number", 1) + 1

        with db._connect() as conn:
            alert_row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not alert_row:
            db.update_delivery_log(log_id, "failed", response_body="Alert no longer exists")
            continue
        alert = dict(alert_row)

        ch_raw = db.get_notification_channel_raw(channel_id)
        if not ch_raw:
            db.update_delivery_log(log_id, "failed", response_body="Channel no longer exists")
            continue

        deliver_to_channel(db, alert, ch_raw, attempt=attempt, existing_log_id=log_id)
        retried += 1

    return retried


def send_test_message(db: "Database", channel_id: int) -> tuple[bool, str]:
    ch = db.get_notification_channel_raw(channel_id)
    if not ch:
        return False, "Channel not found"

    ch_type = ch.get("channel_type", "")
    config = ch.get("config", {})

    if ch_type == "slack":
        url = config.get("webhook_url", "")
    elif ch_type == "teams":
        url = config.get("webhook_url", "")
    elif ch_type == "webhook":
        url = config.get("url", "")
    else:
        return False, f"Unknown channel type: {ch_type}"

    if not url:
        return False, "No URL configured"

    safe, reason = _is_safe_url(url)
    if not safe:
        return False, f"URL blocked: {reason}"

    test_alert: dict[str, Any] = {
        "id": 0,
        "alert_type": "test",
        "severity": "info",
        "title": "Test notification from SiteWatch",
        "message": "This is a test message to verify your notification channel is configured correctly.",
        "scan_id": 0,
        "asset_id": 0,
        "metadata_json": "{}",
        "created_at": _utc_now(),
    }

    if ch_type == "slack":
        payload = _format_slack_payload(test_alert)
    elif ch_type == "teams":
        payload = _format_teams_payload(test_alert)
    else:
        payload = _format_webhook_payload(test_alert)

    extra_hdrs = config.get("headers") if ch_type == "webhook" else None
    status_code, body = _send_http(url, payload, headers=extra_hdrs)
    success = 200 <= status_code < 300
    return success, f"HTTP {status_code}: {body[:200]}" if not success else "Message sent successfully"
