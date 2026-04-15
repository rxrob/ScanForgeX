from __future__ import annotations

from http import HTTPStatus
from typing import Any

from sitewatch.scanners.models import CONTRACT_VERSION


def structured_error(
    code: str,
    message: str,
    *,
    category: str,
    phase: str,
    retryable: bool = False,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "code": code,
        "message": message,
        "category": category,
        "phase": phase,
        "retryable": retryable,
        "details": dict(details or {}),
    }


def error_payload(
    code: str,
    message: str,
    *,
    category: str,
    phase: str,
    retryable: bool = False,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "contract_version": CONTRACT_VERSION,
        "ok": False,
        "error": structured_error(
            code,
            message,
            category=category,
            phase=phase,
            retryable=retryable,
            details=details,
        ),
    }


def response_status_for_error(error: dict[str, Any]) -> HTTPStatus:
    code = str(error.get("code") or "")
    category = str(error.get("category") or "")
    if category == "rate_limit":
        return HTTPStatus.TOO_MANY_REQUESTS
    if code == "duplicate_active_scan":
        return HTTPStatus.CONFLICT
    if category == "gating":
        return HTTPStatus.FORBIDDEN
    if category == "not_found":
        return HTTPStatus.NOT_FOUND
    return HTTPStatus.BAD_REQUEST


def with_contract_version(payload: Any) -> Any:
    if isinstance(payload, dict) and "contract_version" not in payload:
        enriched = dict(payload)
        enriched["contract_version"] = CONTRACT_VERSION
        return enriched
    return payload
