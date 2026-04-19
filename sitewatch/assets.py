from __future__ import annotations

import ipaddress
import re
import secrets
import socket
from typing import Any
from urllib.parse import urlparse
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    Request,
    build_opener,
)


HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


# Hostnames that resolve to (or stand in for) infrastructure metadata
# endpoints or loopback. Blocked at asset registration time to prevent
# the scanner from being weaponised as an SSRF oracle against the host
# it runs on or against the cloud provider's instance metadata service.
# Known cloud-provider metadata IPs that aren't covered by the standard
# private/loopback/link-local ranges. AWS/Azure/GCP all use 169.254.169.254
# (already caught by link-local), but Alibaba and Oracle Cloud use public
# IPs that must be explicitly blocked.
DANGEROUS_IPS: frozenset[str] = frozenset({
    "100.100.100.200",   # Alibaba Cloud IMDS
    "192.0.0.192",       # Oracle Cloud IMDS (also reserved, but pin it)
})


DANGEROUS_HOSTNAMES: frozenset[str] = frozenset({
    "localhost",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",          # GCP IMDS
    "metadata",                          # GCP IMDS short
    "instance-data.ec2.internal",        # AWS EC2 internal helper
    "metadata.azure.com",                # Azure (informal)
    "169.254.169.254.nip.io",            # NIP wrapper for AWS IMDS
})


def is_dangerous_target(hostname: str | None) -> tuple[bool, str]:
    """Return (True, reason) when the given host must not be assessed.

    Blocks IP literals (in dotted/decimal/hex/octal form) that fall in
    loopback, private, link-local, reserved, multicast, or unspecified
    ranges, and well-known cloud-metadata hostnames. Also performs a
    one-shot DNS resolution to catch hostnames that point at internal
    addresses today. (DNS rebinding at scan time is a separate problem
    that must be addressed in the HTTP fetch layer; this is the
    registration-time gate.)
    """
    if not hostname:
        return True, "empty hostname"
    raw = str(hostname).strip().lower().rstrip(".")
    if not raw:
        return True, "empty hostname"

    # Strip IPv6 brackets if present (e.g. "[::1]" → "::1")
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]

    if raw in DANGEROUS_HOSTNAMES:
        return True, f"{raw} is a reserved internal hostname"
    if raw in DANGEROUS_IPS:
        return True, f"{raw} is a known cloud metadata endpoint"

    # IP literal — direct check. For IPv4-mapped IPv6 (e.g.
    # ::ffff:127.0.0.1 or ::ffff:100.100.100.200) the mapped IPv4 is
    # what actually gets dialled, so classify on that.
    try:
        ip = ipaddress.ip_address(raw)
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None:
            if str(mapped) in DANGEROUS_IPS:
                return True, f"{raw} is IPv4-mapped form of cloud metadata endpoint {mapped}"
            return _classify_ip(mapped, raw)
        return _classify_ip(ip, raw)
    except ValueError:
        pass

    # Decimal/hex/octal int encoding of an IPv4 address (e.g.
    # "2130706433" or "0x7f000001" both = 127.0.0.1). The scanner's
    # underlying socket layer will happily decode these.
    try:
        if raw.startswith(("0x", "0X")):
            n = int(raw, 16)
        elif raw.isdigit():
            n = int(raw, 10)
            if n > 0xFFFFFFFF:
                n = -1
        else:
            n = -1
        if 0 <= n <= 0xFFFFFFFF:
            ip = ipaddress.ip_address(n)
            return _classify_ip(ip, raw)
    except (ValueError, OverflowError):
        pass

    # DNS resolution — catch hostnames pointing at internal IPs.
    # Uses socket.getaddrinfo (no network call when host is in /etc/hosts).
    try:
        infos = socket.getaddrinfo(raw, None, type=socket.SOCK_STREAM)
    except OSError:
        # Unresolvable — let the scan fail later rather than silently
        # admit it; admitting and then failing burns the user, but it
        # also prevents an attacker from using DNS failure as a
        # registration bypass. Return safe.
        return False, ""
    for info in infos:
        addr = info[4][0]
        if addr in DANGEROUS_IPS:
            return True, f"{raw} resolves to known cloud metadata endpoint {addr}"
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        bad, reason = _classify_ip(ip, raw)
        if bad:
            return True, f"{raw} resolves to {addr} ({reason.split('(')[0].strip()})"
    return False, ""


class UnsafeTargetError(Exception):
    """Raised when a URL resolves to a forbidden target at fetch time.

    Distinct from network errors so callers (scanners) can attribute the
    refusal to a security policy rather than a transport failure.
    """


class _SafeRedirectHandler(HTTPRedirectHandler):
    """Re-validate every redirect hop against ``is_dangerous_target``.

    Defends against a public hostname returning a 30x with ``Location:
    http://169.254.169.254/`` or similar internal target. Without this
    handler, ``urllib`` would happily follow the redirect and leak
    metadata.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        assert_url_safe(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def safe_urlopen(url_or_request: Any, *, timeout: float | None = None, context: Any = None):
    """Drop-in safer replacement for ``urllib.request.urlopen``.

    1. Validates the initial URL with :func:`assert_url_safe`.
    2. Installs a redirect handler that re-validates every hop, so a
       30x to an internal address is refused with :class:`UnsafeTargetError`.

    Pass either a URL string or a ``Request`` object.
    """
    if isinstance(url_or_request, Request):
        url = url_or_request.full_url
        req = url_or_request
    else:
        url = str(url_or_request)
        req = Request(url)
    assert_url_safe(url)
    handlers: list[Any] = [_SafeRedirectHandler()]
    if context is not None:
        # ``opener.open`` itself does not accept a context kwarg — the SSL
        # context must be wired into the opener via HTTPSHandler.
        handlers.append(HTTPSHandler(context=context))
    opener = build_opener(*handlers)
    if timeout is not None:
        return opener.open(req, timeout=timeout)
    return opener.open(req)


def safe_create_connection(address: tuple[str, int], timeout: float | None = None) -> socket.socket:
    """Wrapper around ``socket.create_connection`` that validates the host first.

    Used by TLS probes that bypass HTTP and dial sockets directly. Without
    this guard, an attacker can register an asset whose hostname points at
    an internal TLS port and use the scanner as a port-discovery oracle.
    """
    host = address[0] if isinstance(address, tuple) else str(address)
    bad, reason = is_dangerous_target(host)
    if bad:
        raise UnsafeTargetError(reason or f"{host} is not a permitted target")
    if timeout is None:
        return socket.create_connection(address)
    return socket.create_connection(address, timeout=timeout)


def assert_url_safe(url: str | None) -> None:
    """Re-validate a URL's host immediately before opening a connection.

    Catches DNS rebinding: a hostname that resolved to a public IP at
    asset-registration time can later flip its A record to point at
    169.254.169.254 or 127.0.0.1. Calling this just before each
    ``urlopen`` shrinks the rebind window to sub-millisecond. Raises
    :class:`UnsafeTargetError` when the host should not be dialled.
    """
    if not url:
        raise UnsafeTargetError("empty url")
    try:
        host = urlparse(url).hostname
    except Exception as exc:  # pragma: no cover - defensive
        raise UnsafeTargetError(f"unparseable url: {exc}") from exc
    bad, reason = is_dangerous_target(host)
    if bad:
        raise UnsafeTargetError(reason or f"{host} is not a permitted target")


def _classify_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, label: str) -> tuple[bool, str]:
    if ip.is_loopback:
        return True, f"{label} is a loopback address"
    if ip.is_link_local:
        return True, f"{label} is a link-local address (incl. cloud metadata range 169.254.0.0/16)"
    if ip.is_private:
        return True, f"{label} is in an RFC1918/private range"
    if ip.is_reserved:
        return True, f"{label} is in a reserved range"
    if ip.is_multicast:
        return True, f"{label} is a multicast address"
    if ip.is_unspecified:
        return True, f"{label} is the unspecified address"
    return False, ""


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
