from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit


CONTRACT_VERSION = "2026-04-15.engine.v1"
LEGACY_SCAN_CONTRACT_VERSION = "legacy_scan"
CONFIDENCE_LEVELS = {"low", "medium", "high"}


def normalize_confidence(value: Any, default: str = "medium") -> str:
    normalized = str(value or "").strip().lower()
    if normalized in CONFIDENCE_LEVELS:
        return normalized
    return default


def normalize_scan_contract_version(value: Any) -> str:
    normalized = str(value or "").strip()
    if normalized == CONTRACT_VERSION:
        return CONTRACT_VERSION
    return LEGACY_SCAN_CONTRACT_VERSION


def is_current_scan_contract_version(value: Any) -> bool:
    return normalize_scan_contract_version(value) == CONTRACT_VERSION


def canonicalize_url(value: Any) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    parsed = urlsplit(raw)
    host = parsed.hostname.lower() if parsed.hostname else ""
    netloc = host
    if parsed.port:
        netloc = f"{host}:{parsed.port}"
    path = parsed.path or "/"
    return urlunsplit((parsed.scheme.lower(), netloc, path, parsed.query, ""))


def finding_fingerprint(
    *,
    scanner: str,
    rule_id: str,
    url: str,
    title: str,
    category: str = "",
    metadata: dict[str, Any] | None = None,
) -> str:
    meta = dict(metadata or {})
    fingerprint_context = meta.get("fingerprint_context") or {}
    if not isinstance(fingerprint_context, dict):
        fingerprint_context = {}
    fingerprint_parts = [
        str(scanner or "").strip().lower(),
        str(rule_id or "").strip().lower(),
        canonicalize_url(url),
        str(category or "").strip().lower(),
        str(fingerprint_context.get("location") or "").strip().lower(),
        str(fingerprint_context.get("parameter") or "").strip().lower(),
        str(fingerprint_context.get("matcher") or "").strip().lower(),
        str(title or "").strip().lower(),
    ]
    digest = hashlib.sha256("\x1f".join(fingerprint_parts).encode("utf-8")).hexdigest()
    return digest[:24]


@dataclass(slots=True)
class PageRecord:
    url: str
    status_code: int | None
    content_type: str
    title: str
    headers: dict[str, str]


@dataclass(slots=True)
class UnifiedFinding:
    rule_id: str
    title: str
    severity: str
    url: str
    description: str
    evidence: str
    recommendation: str
    source: str = "builtin-passive"
    status: str = "open"
    scanner: str = "builtin-passive"
    category: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    confidence: str = "medium"
    fingerprint: str = ""
    remediation: str = ""
    first_seen: str | None = None
    last_seen: str | None = None
    observation_state: str = ""


@dataclass(slots=True)
class ScanArtifact:
    scanner: str
    artifact_type: str
    label: str
    content_type: str
    body: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ScanError:
    code: str
    message: str
    category: str = "scanner"
    phase: str = "execution"
    retryable: bool = False
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ScanLifecycleEvent:
    event_type: str
    message: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ScanResult:
    scanner: str = ""
    mode: str = "quick"
    pages: list[PageRecord] = field(default_factory=list)
    findings: list[UnifiedFinding] = field(default_factory=list)
    artifacts: list[ScanArtifact] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)
    lifecycle_events: list[ScanLifecycleEvent] = field(default_factory=list)
    contract_version: str = CONTRACT_VERSION


def error_artifact(scanner: str, error: ScanError | dict[str, Any]) -> ScanArtifact:
    payload = error if isinstance(error, dict) else {
        "code": error.code,
        "message": error.message,
        "category": error.category,
        "phase": error.phase,
        "retryable": error.retryable,
        "details": dict(error.details),
    }
    return ScanArtifact(
        scanner=scanner,
        artifact_type="error-details",
        label=f"{payload.get('code') or 'scanner-error'}",
        content_type="application/json",
        body=json.dumps(payload, sort_keys=True),
        metadata=payload,
    )


def normalize_finding(item: UnifiedFinding | dict[str, Any], *, scanner: str) -> UnifiedFinding:
    finding = dict(item) if isinstance(item, dict) else {
        "rule_id": item.rule_id,
        "title": item.title,
        "severity": item.severity,
        "url": item.url,
        "description": item.description,
        "evidence": item.evidence,
        "recommendation": item.recommendation,
        "source": item.source,
        "status": item.status,
        "scanner": item.scanner,
        "category": item.category,
        "metadata": dict(item.metadata),
        "confidence": item.confidence,
        "fingerprint": item.fingerprint,
        "remediation": item.remediation,
        "first_seen": item.first_seen,
        "last_seen": item.last_seen,
        "observation_state": item.observation_state,
    }
    metadata = dict(finding.get("metadata") or {})
    source_scanner = str(finding.get("scanner") or scanner or finding.get("source") or "builtin-passive")
    recommendation = str(finding.get("remediation") or finding.get("recommendation") or "").strip()
    fingerprint = str(finding.get("fingerprint") or "").strip() or finding_fingerprint(
        scanner=source_scanner,
        rule_id=str(finding.get("rule_id") or ""),
        url=str(finding.get("url") or ""),
        title=str(finding.get("title") or ""),
        category=str(finding.get("category") or ""),
        metadata=metadata,
    )
    return UnifiedFinding(
        rule_id=str(finding.get("rule_id") or ""),
        title=str(finding.get("title") or ""),
        severity=str(finding.get("severity") or "info"),
        url=str(finding.get("url") or ""),
        description=str(finding.get("description") or ""),
        evidence=str(finding.get("evidence") or ""),
        recommendation=recommendation,
        source=str(finding.get("source") or source_scanner),
        status=str(finding.get("status") or "open"),
        scanner=source_scanner,
        category=str(finding.get("category") or ""),
        metadata=metadata,
        confidence=normalize_confidence(finding.get("confidence")),
        fingerprint=fingerprint,
        remediation=recommendation,
        first_seen=finding.get("first_seen"),
        last_seen=finding.get("last_seen"),
        observation_state=str(finding.get("observation_state") or ""),
    )


def normalize_scan_result(result: ScanResult, *, scanner: str, mode: str) -> ScanResult:
    normalized_findings = [normalize_finding(finding, scanner=scanner) for finding in result.findings]
    normalized_artifacts = []
    for artifact in result.artifacts:
        item = artifact if isinstance(artifact, ScanArtifact) else ScanArtifact(**dict(artifact))
        normalized_artifacts.append(
            ScanArtifact(
                scanner=item.scanner or scanner,
                artifact_type=item.artifact_type,
                label=item.label,
                content_type=item.content_type,
                body=item.body,
                metadata=dict(item.metadata or {}),
            )
        )
    normalized_errors = []
    has_error_artifact = any(item.artifact_type == "error-details" for item in normalized_artifacts)
    for error in result.errors:
        item = error if isinstance(error, ScanError) else ScanError(**dict(error))
        normalized_errors.append(item)
        if not has_error_artifact:
            normalized_artifacts.append(error_artifact(scanner, item))
            has_error_artifact = True
    return ScanResult(
        scanner=result.scanner or scanner,
        mode=result.mode or mode,
        pages=list(result.pages),
        findings=normalized_findings,
        artifacts=normalized_artifacts,
        errors=normalized_errors,
        lifecycle_events=list(result.lifecycle_events),
        contract_version=CONTRACT_VERSION,
    )


class ScannerExecutionError(RuntimeError):
    def __init__(
        self,
        message: str,
        result: ScanResult | None = None,
        *,
        code: str = "scanner_execution_failed",
        category: str = "scanner",
        phase: str = "execution",
        retryable: bool = False,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.result = result
        self.code = code
        self.category = category
        self.phase = phase
        self.retryable = retryable
        self.details = dict(details or {})


class ScannerCancelledError(RuntimeError):
    """Raised when a scan is cancelled by an operator while running. The
    handler catches this and writes a clean `cancelled` terminal status."""

    def __init__(
        self,
        message: str = "Scan cancelled by operator",
        result: ScanResult | None = None,
        *,
        code: str = "scan_cancelled",
        category: str = "cancellation",
        phase: str = "execution",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.result = result
        self.code = code
        self.category = category
        self.phase = phase
        self.details = dict(details or {})


class ScannerSkippedError(RuntimeError):
    """Raised when a scanner cannot run due to a missing prerequisite
    (e.g. system dependency, template bundle) and should be reported as
    `skipped` rather than `failed`. Skipped scans do not generate failure
    alerts but must still record a clear, structured reason."""

    def __init__(
        self,
        message: str,
        result: ScanResult | None = None,
        *,
        code: str = "scanner_skipped",
        category: str = "prerequisite",
        phase: str = "preflight",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.result = result
        self.code = code
        self.category = category
        self.phase = phase
        self.details = dict(details or {})
