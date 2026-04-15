from __future__ import annotations

import json
import re
from html import unescape
from typing import Any

from sitewatch.scanners.models import UnifiedFinding as FindingRecord
from sitewatch.scanners.models import finding_fingerprint


class ZapReportError(ValueError):
    """Raised when the provided ZAP report is not in a supported JSON shape."""


def parse_zap_report(report_json: str) -> list[FindingRecord]:
    try:
        payload = json.loads(report_json)
    except json.JSONDecodeError as exc:
        raise ZapReportError("The supplied ZAP report is not valid JSON.") from exc

    findings: list[FindingRecord] = []
    seen: set[str] = set()

    if isinstance(payload, dict) and "site" in payload:
        _parse_site_report(payload["site"], findings, seen)
    elif isinstance(payload, dict) and "alerts" in payload:
        _parse_alert_feed(payload["alerts"], findings, seen)
    else:
        raise ZapReportError("Unsupported ZAP JSON structure. Expected a ZAP report or alert feed export.")

    return findings


def _parse_site_report(
    site_entries: Any,
    findings: list[FindingRecord],
    seen: set[str],
) -> None:
    sites = site_entries if isinstance(site_entries, list) else [site_entries]
    for site in sites:
        site_url = site.get("@name") or site.get("name") or ""
        alerts = site.get("alerts") or []
        alerts = alerts if isinstance(alerts, list) else [alerts]
        for alert in alerts:
            title = alert.get("alert") or "ZAP finding"
            severity = _severity_from_risk(
                alert.get("riskdesc") or alert.get("riskcode") or alert.get("risk")
            )
            description = _clean_text(alert.get("desc") or "")
            recommendation = _clean_text(alert.get("solution") or "Review and remediate the underlying ZAP alert.")
            other_info = _clean_text(alert.get("otherinfo") or "")
            rule_id = f"zap.{alert.get('pluginid') or title.lower().replace(' ', '_')}"
            instances = alert.get("instances") or []
            if not instances:
                _add_zap_finding(
                    findings,
                    seen,
                    FindingRecord(
                        rule_id=rule_id,
                        title=title,
                        severity=severity,
                        url=site_url,
                        description=description,
                        evidence=other_info,
                        recommendation=recommendation,
                        source="zap-report",
                        scanner="zap-report",
                        category="zap",
                        metadata={
                            "pluginid": alert.get("pluginid"),
                            "fingerprint_context": {"location": site_url},
                        },
                        confidence="medium",
                        remediation=recommendation,
                    ),
                )
                continue

            for instance in instances:
                url = instance.get("uri") or instance.get("url") or site_url
                details = [
                    _clean_text(instance.get("method") or ""),
                    _clean_text(instance.get("param") or ""),
                    _clean_text(instance.get("attack") or ""),
                    other_info,
                ]
                evidence = " | ".join(part for part in details if part)
                _add_zap_finding(
                    findings,
                    seen,
                    FindingRecord(
                        rule_id=rule_id,
                        title=title,
                        severity=severity,
                        url=url,
                        description=description,
                        evidence=evidence,
                        recommendation=recommendation,
                        source="zap-report",
                        scanner="zap-report",
                        category="zap",
                        metadata={
                            "pluginid": alert.get("pluginid"),
                            "fingerprint_context": {
                                "location": url,
                                "parameter": instance.get("param") or "",
                            },
                        },
                        confidence="medium",
                        remediation=recommendation,
                    ),
                )


def _parse_alert_feed(
    alerts: Any,
    findings: list[FindingRecord],
    seen: set[str],
) -> None:
    entries = alerts if isinstance(alerts, list) else [alerts]
    for alert in entries:
        title = alert.get("alert") or alert.get("name") or "ZAP finding"
        severity = _severity_from_risk(
            alert.get("riskdesc") or alert.get("risk") or alert.get("riskcode")
        )
        url = alert.get("url") or alert.get("uri") or ""
        description = _clean_text(alert.get("description") or alert.get("desc") or "")
        recommendation = _clean_text(alert.get("solution") or "Review and remediate the underlying ZAP alert.")
        evidence = _clean_text(alert.get("evidence") or alert.get("other") or "")
        rule_id = f"zap.{alert.get('pluginid') or title.lower().replace(' ', '_')}"
        _add_zap_finding(
            findings,
            seen,
            FindingRecord(
                rule_id=rule_id,
                title=title,
                severity=severity,
                url=url,
                description=description,
                evidence=evidence,
                recommendation=recommendation,
                source="zap-report",
                scanner="zap-report",
                category="zap",
                metadata={
                    "pluginid": alert.get("pluginid"),
                    "fingerprint_context": {"location": url},
                },
                confidence="medium",
                remediation=recommendation,
            ),
        )


def _severity_from_risk(risk: Any) -> str:
    value = str(risk or "").lower()
    if "high" in value or value == "3":
        return "high"
    if "medium" in value or value == "2":
        return "medium"
    if "low" in value or value == "1":
        return "low"
    return "info"


def _clean_text(value: str) -> str:
    text = unescape(value)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def _add_zap_finding(
    findings: list[FindingRecord],
    seen: set[str],
    finding: FindingRecord,
) -> None:
    fingerprint = finding_fingerprint(
        scanner=finding.scanner or "zap-report",
        rule_id=finding.rule_id,
        url=finding.url,
        title=finding.title,
        category=finding.category,
        metadata=finding.metadata,
    )
    if not finding.remediation:
        finding.remediation = finding.recommendation
    finding.fingerprint = fingerprint
    if fingerprint in seen:
        return
    seen.add(fingerprint)
    findings.append(finding)
