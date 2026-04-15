from __future__ import annotations

import ipaddress
import re
import secrets
from urllib.parse import urlparse


HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_hostname(raw_value: str) -> str:
    value = str(raw_value or "").strip()
    if not value:
        raise ValueError("A root domain or hostname is required.")

    candidate = value if "://" in value else f"//{value}"
    parsed = urlparse(candidate)
    hostname = (parsed.hostname or "").strip().rstrip(".").lower()
    if not hostname:
        raise ValueError("Unable to determine a hostname from the supplied value.")

    try:
        ascii_host = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("The supplied hostname is not valid IDNA.") from exc

    if _is_ip_address(ascii_host):
        return ascii_host

    labels = ascii_host.split(".")
    if len(ascii_host) > 253 or any(not HOSTNAME_LABEL_RE.match(label) for label in labels):
        raise ValueError("The supplied hostname is not valid.")
    return ascii_host


def default_base_url_for_host(hostname: str) -> str:
    if hostname == "localhost":
        return f"http://{hostname}"
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        return f"https://{hostname}"
    if address.is_loopback:
        return f"http://{hostname}"
    return f"https://{hostname}"


def host_within_scope(
    hostname: str | None,
    root_hostname: str | None,
    *,
    allow_subdomains: bool = True,
) -> bool:
    candidate = str(hostname or "").strip().lower().rstrip(".")
    scope = str(root_hostname or "").strip().lower().rstrip(".")
    if not candidate or not scope:
        return False
    if candidate == scope:
        return True
    if not allow_subdomains:
        return False
    if _is_ip_address(scope) or scope == "localhost":
        return False
    return candidate.endswith(f".{scope}")


def scope_label(hostname: str | None, *, allow_subdomains: bool) -> str:
    normalized = str(hostname or "").strip().lower().rstrip(".")
    if not normalized:
        return "Unknown scope"
    if allow_subdomains and normalized not in {"localhost"} and not _is_ip_address(normalized):
        return f"{normalized} and verified subdomains"
    return normalized


def generate_verification_token() -> str:
    return secrets.token_urlsafe(24)


def verification_status_label(status: str | None) -> str:
    normalized = str(status or "unverified").strip().lower()
    if normalized == "verified":
        return "Verified"
    if normalized == "failed":
        return "Verification failed"
    return "Unverified"


def _is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
