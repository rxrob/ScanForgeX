from __future__ import annotations

import json
import os
import subprocess
from typing import Any


AUTH_PROFILE_TYPES = {
    "bearer_token",
    "cookie_session",
    "custom_headers",
    "login_profile",
}
SECRET_BEARING_AUTH_PROFILE_TYPES = {
    "bearer_token",
    "cookie_session",
    "custom_headers",
}
AUTH_SECRET_KEY_ENV = "SITEWATCH_AUTH_SECRET_KEY"
AUTH_SECRET_STORAGE_PROVIDER = "openssl-aes-256-cbc-pbkdf2.v1"


def auth_secret_storage_status() -> dict[str, Any]:
    enabled = bool(os.environ.get(AUTH_SECRET_KEY_ENV, "").strip())
    return {
        "enabled": enabled,
        "provider": AUTH_SECRET_STORAGE_PROVIDER if enabled else "disabled",
        "env_var": AUTH_SECRET_KEY_ENV,
    }


def auth_profile_requires_secret_storage(profile_type: str) -> bool:
    return str(profile_type or "").strip().lower() in SECRET_BEARING_AUTH_PROFILE_TYPES


def auth_profile_summary(profile_type: str, settings: dict[str, Any] | None) -> dict[str, Any]:
    payload = dict(settings or {})
    normalized_type = str(profile_type or "").strip().lower()
    if normalized_type == "bearer_token":
        return {
            "header_name": payload.get("header_name", "Authorization"),
            "scheme": payload.get("scheme", "Bearer"),
            "has_secret": bool(payload.get("token")),
        }
    if normalized_type == "cookie_session":
        return {
            "cookie_names": sorted(str(name) for name in dict(payload.get("cookies") or {}).keys()),
            "has_secret": bool(payload.get("cookies")),
        }
    if normalized_type == "custom_headers":
        return {
            "header_names": sorted(str(name) for name in dict(payload.get("headers") or {}).keys()),
            "has_secret": bool(payload.get("headers")),
        }
    return {
        "login_url": payload.get("login_url", ""),
        "status": "placeholder",
        "has_secret": False,
    }


def auth_profile_storage_view(
    profile_type: str,
    *,
    settings_encrypted: bool,
    settings: dict[str, Any] | None = None,
) -> dict[str, Any]:
    wrapper = dict(settings or {})
    storage_status = auth_secret_storage_status()
    requires_secret_storage = auth_profile_requires_secret_storage(profile_type)
    encrypted = bool(settings_encrypted)
    provider = (
        str(wrapper.get("format") or "")
        if encrypted
        else ("plain-json" if requires_secret_storage else "n/a")
    ) or (AUTH_SECRET_STORAGE_PROVIDER if encrypted else ("plain-json" if requires_secret_storage else "n/a"))
    ready = True
    needs_migration = False
    if requires_secret_storage and encrypted and not storage_status["enabled"]:
        ready = False
    if requires_secret_storage and not encrypted:
        ready = False
        needs_migration = True
    return {
        "encrypted_at_rest": encrypted,
        "provider": provider,
        "ready": ready,
        "needs_migration": needs_migration,
    }


def protect_auth_profile_settings(profile_type: str, settings: dict[str, Any]) -> tuple[dict[str, Any], bool, dict[str, Any]]:
    normalized_type = str(profile_type or "").strip().lower()
    summary = auth_profile_summary(normalized_type, settings)
    if not auth_profile_requires_secret_storage(normalized_type):
        return dict(settings), False, summary
    return {
        "encrypted": True,
        "format": AUTH_SECRET_STORAGE_PROVIDER,
        "ciphertext": _encrypt_auth_settings(settings),
    }, True, summary


def reveal_auth_profile_settings(
    profile_type: str,
    stored_settings: dict[str, Any] | None,
    *,
    settings_encrypted: bool,
) -> dict[str, Any]:
    payload = dict(stored_settings or {})
    if not settings_encrypted:
        return payload
    if payload.get("format") != AUTH_SECRET_STORAGE_PROVIDER:
        raise ValueError("This auth profile uses an unsupported secret storage format.")
    ciphertext = str(payload.get("ciphertext") or "").strip()
    if not ciphertext:
        raise ValueError("This auth profile is missing encrypted secret material.")
    return _decrypt_auth_settings(ciphertext)


def normalize_auth_profile(profile_type: str, settings: dict[str, Any] | None) -> tuple[str, dict[str, Any]]:
    normalized_type = str(profile_type or "").strip().lower()
    if normalized_type not in AUTH_PROFILE_TYPES:
        raise ValueError("profile_type must be one of bearer_token, cookie_session, custom_headers, or login_profile.")

    payload = dict(settings or {})
    if normalized_type == "bearer_token":
        token = str(payload.get("token") or payload.get("bearer_token") or "").strip()
        if not token:
            raise ValueError("Bearer token profiles require a token value.")
        return normalized_type, {
            "header_name": str(payload.get("header_name") or "Authorization").strip() or "Authorization",
            "scheme": str(payload.get("scheme") or "Bearer").strip() or "Bearer",
            "token": token,
        }

    if normalized_type == "cookie_session":
        cookies = payload.get("cookies") or {}
        if not isinstance(cookies, dict) or not cookies:
            raise ValueError("Cookie session profiles require a cookies object.")
        normalized_cookies = {
            str(name).strip(): str(value).strip()
            for name, value in cookies.items()
            if str(name).strip() and str(value).strip()
        }
        if not normalized_cookies:
            raise ValueError("Cookie session profiles require at least one cookie name/value pair.")
        return normalized_type, {"cookies": normalized_cookies}

    if normalized_type == "custom_headers":
        headers = payload.get("headers") or {}
        if not isinstance(headers, dict) or not headers:
            raise ValueError("Custom header profiles require a headers object.")
        normalized_headers = {
            str(name).strip(): str(value).strip()
            for name, value in headers.items()
            if str(name).strip() and str(value).strip()
        }
        if not normalized_headers:
            raise ValueError("Custom header profiles require at least one header name/value pair.")
        return normalized_type, {"headers": normalized_headers}

    return normalized_type, {
        "login_url": str(payload.get("login_url") or "").strip(),
        "username_field": str(payload.get("username_field") or "").strip(),
        "password_field": str(payload.get("password_field") or "").strip(),
        "notes": str(payload.get("notes") or "Placeholder profile for future authenticated scanning.").strip(),
    }


def auth_profile_public_view(profile: dict[str, Any] | None) -> dict[str, Any] | None:
    if not profile:
        return None
    profile_type = str(profile.get("profile_type") or "")
    settings = dict(profile.get("settings") or {})
    summary = dict(profile.get("summary") or {}) or auth_profile_summary(profile_type, settings)
    return {
        "id": profile.get("id"),
        "name": profile.get("name"),
        "profile_type": profile_type,
        "summary": summary,
        "storage": auth_profile_storage_view(
            profile_type,
            settings_encrypted=bool(profile.get("settings_encrypted")),
            settings=settings,
        ),
        "created_at": profile.get("created_at"),
        "updated_at": profile.get("updated_at"),
    }


def _encrypt_auth_settings(settings: dict[str, Any]) -> str:
    secret = _auth_secret_key()
    encoded = json.dumps(settings, sort_keys=True).encode("utf-8")
    result = _run_openssl(encoded, secret=secret)
    return result.decode("utf-8").strip()


def _decrypt_auth_settings(ciphertext: str) -> dict[str, Any]:
    secret = _auth_secret_key()
    plaintext = _run_openssl(ciphertext.encode("utf-8"), secret=secret, decrypt=True)
    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError("This auth profile could not be decrypted into valid JSON settings.") from exc
    if not isinstance(payload, dict):
        raise ValueError("This auth profile decrypted to an unexpected settings shape.")
    return payload


def _run_openssl(payload: bytes, *, secret: str, decrypt: bool = False) -> bytes:
    command = [
        "openssl",
        "enc",
    ]
    if decrypt:
        command.append("-d")
    command.extend(
        [
            "-aes-256-cbc",
            "-pbkdf2",
            "-salt",
            "-a",
            "-pass",
            "env:SITEWATCH_OPENSSL_SECRET",
        ]
    )
    env = dict(os.environ)
    env["SITEWATCH_OPENSSL_SECRET"] = secret
    completed = subprocess.run(
        command,
        input=payload,
        capture_output=True,
        check=False,
        timeout=5,
        env=env,
    )
    if completed.returncode != 0:
        action = "decrypt" if decrypt else "encrypt"
        stderr = completed.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(f"Unable to {action} auth profile secrets securely: {stderr or 'OpenSSL failed.'}")
    return completed.stdout


def _auth_secret_key() -> str:
    secret = str(os.environ.get(AUTH_SECRET_KEY_ENV) or "").strip()
    if not secret:
        raise ValueError(
            "Secret-bearing auth profiles require the SITEWATCH_AUTH_SECRET_KEY environment variable."
        )
    return secret
